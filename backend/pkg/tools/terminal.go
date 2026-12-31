package tools

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"pentagi/pkg/database"
	"pentagi/pkg/docker"
	"pentagi/pkg/evidence"
	obs "pentagi/pkg/observability"
	"pentagi/pkg/observability/langfuse"
	"pentagi/pkg/redact"
	"pentagi/pkg/scope"

	"github.com/docker/docker/api/types/container"
	"github.com/sirupsen/logrus"
)

// PrimaryTerminalNamePrefix is the prefix used for all primary terminal container names.
const PrimaryTerminalNamePrefix = "pentagi-terminal-"

const (
	maxExplicitExecCommandTimeout = 3 * time.Hour
	defaultExtraExecTimeout       = 5 * time.Second
	defaultQuickCheckTimeout      = 500 * time.Millisecond

	// ANSI terminal color codes (aligned with PentAGI UI palette)
	ansiColorInputCmd  = "\033[96m" // Bright Cyan - matches UI blue accents
	ansiColorSystemMsg = "\033[92m" // Bright Green - universal success/info
	ansiColorReset     = "\033[0m"  // Reset to default
	ansiLineTerminator = "\r\n"     // CRLF for terminal compatibility
)

type execResult struct {
	output   string
	exitCode int
	err      error
}

type terminal struct {
	userID             int64
	flowID             int64
	taskID             *int64
	subtaskID          *int64
	containerID        int64
	containerLID       string
	dockerClient       docker.DockerClient
	tlp                TermLogProvider
	defaultExecTimeout time.Duration
}

func NewTerminalTool(
	flowID int64,
	taskID, subtaskID *int64,
	containerID int64, containerLID string,
	dockerClient docker.DockerClient,
	tlp TermLogProvider,
	defaultExecTimeout time.Duration,
) Tool {
	return &terminal{
		flowID:             flowID,
		taskID:             taskID,
		subtaskID:          subtaskID,
		containerID:        containerID,
		containerLID:       containerLID,
		dockerClient:       dockerClient,
		tlp:                tlp,
		defaultExecTimeout: defaultExecTimeout,
	}
}

// NewTerminalToolForUser creates a terminal tool tagged with userID so lessons
// learned are strictly isolated per user (R3/#139).
func NewTerminalToolForUser(
	userID, flowID int64,
	taskID, subtaskID *int64,
	containerID int64, containerLID string,
	dockerClient docker.DockerClient,
	tlp TermLogProvider,
	defaultExecTimeout time.Duration,
) Tool {
	return &terminal{
		userID:             userID,
		flowID:             flowID,
		taskID:             taskID,
		subtaskID:          subtaskID,
		containerID:        containerID,
		containerLID:       containerLID,
		dockerClient:       dockerClient,
		tlp:                tlp,
		defaultExecTimeout: defaultExecTimeout,
	}
}

func (t *terminal) configuredExecTimeout() time.Duration {
	if t.defaultExecTimeout <= 0 || t.defaultExecTimeout > maxExplicitExecCommandTimeout {
		return maxExplicitExecCommandTimeout
	}
	return t.defaultExecTimeout
}

func (t *terminal) normalizeExecTimeout(timeout time.Duration) time.Duration {
	switch defaultExecTimeout := t.configuredExecTimeout() + defaultExtraExecTimeout; {
	case timeout > 0 && timeout <= defaultExecTimeout:
		return timeout
	default:
		return defaultExecTimeout
	}
}

func (t *terminal) wrapCommandResult(ctx context.Context, args json.RawMessage, name, result string, err error) (string, error) {
	ctx, observation := obs.Observer.NewObservation(ctx)
	if err != nil {
		observation.Event(
			langfuse.WithEventName("terminal tool error swallowed"),
			langfuse.WithEventInput(redact.Text(string(args))),
			langfuse.WithEventStatus(redact.Text(err.Error())),
			langfuse.WithEventLevel(langfuse.ObservationLevelWarning),
			langfuse.WithEventMetadata(langfuse.Metadata{
				"tool_name": name,
				"error":     redact.Text(err.Error()),
			}),
		)

		logrus.WithContext(ctx).WithError(err).WithFields(logrus.Fields{
			"tool":   name,
			"result": redact.Text(result[:min(len(result), 1000)]),
		}).Error("terminal tool failed")
		return fmt.Sprintf("terminal tool '%s' handled with error: %v", name, redact.Text(err.Error())), nil
	}
	return result, nil
}

func (t *terminal) Handle(ctx context.Context, name string, args json.RawMessage) (string, error) {
	if !t.IsAvailable() {
		return "", fmt.Errorf("terminal is not available")
	}

	logger := logrus.WithContext(ctx).WithFields(enrichLogrusFields(t.flowID, t.taskID, t.subtaskID, logrus.Fields{
		"tool": name,
		"args": redact.Text(string(args)),
	}))

	switch name {
	case TerminalToolName:
		var action TerminalAction
		if err := json.Unmarshal(args, &action); err != nil {
			logger.WithError(err).Error("failed to unmarshal terminal action")
			return "", fmt.Errorf("failed to unmarshal terminal action: %w", err)
		}
		if policy := scope.PolicyFromEnv(); policy.IsActive() {
			if err := policy.CheckCommand(action.Input); err != nil {
				_ = evidence.RecordScanRun(t.flowID, evidence.ScanRun{
					Tool:          "terminal",
					Stage:         "scope_check",
					Command:       action.Input,
					Status:        "skipped",
					ExitCode:      126,
					StderrSnippet: err.Error(),
				}, evidence.DefaultStore())
				return t.wrapCommandResult(ctx, args, name, "", err)
			}
		}
		timeout := t.normalizeExecTimeout(time.Duration(action.Timeout) * time.Second)
		if timeout > 0 {
			timeout += defaultExtraExecTimeout
		}
		result, err := t.ExecCommand(ctx, action.Cwd, action.Input, action.Detach.Bool(), timeout)
		return t.wrapCommandResult(ctx, args, name, result, err)
	case FileToolName:
		var action FileAction
		if err := json.Unmarshal(args, &action); err != nil {
			logger.WithError(err).Error("failed to unmarshal file action")
			return "", fmt.Errorf("failed to unmarshal file action: %w", err)
		}

		logger = logger.WithFields(logrus.Fields{
			"action": action.Action,
			"path":   action.Path,
		})

		switch action.Action {
		case ReadFile:
			result, err := t.ReadFile(ctx, t.flowID, action.Path)
			return t.wrapCommandResult(ctx, args, name, result, err)
		case WriteFile:
			result, err := t.WriteFile(ctx, t.flowID, action.Content, action.Path)
			return t.wrapCommandResult(ctx, args, name, result, err)
		default:
			logger.Error("unknown file action")
			return "", fmt.Errorf("unknown file action: %s", action.Action)
		}
	default:
		return "", fmt.Errorf("unknown tool: %s", name)
	}
}

func (t *terminal) recordExecutionOutcome(ctx context.Context, command, output string, exitCode int, duration time.Duration, err error) {
	store := evidence.DefaultStore()
	if strings.TrimSpace(output) != "" {
		if capErr := evidence.CaptureFromCommandOutput(t.flowID, command, output, store); capErr != nil {
			logrus.WithContext(ctx).WithError(capErr).Debug("failed to auto-capture command output into evidence store")
		}
	}
	if lessonErr := evidence.CaptureLessonForUser(t.userID, t.flowID, command, output, exitCode, err, store); lessonErr != nil {
		logrus.WithContext(ctx).WithError(lessonErr).Debug("failed to auto-capture lesson learned")
	}

	status := "completed"
	stderrSnippet := ""
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) || strings.Contains(strings.ToLower(err.Error()), "timeout") {
			status = "timed_out"
			if exitCode == 0 {
				exitCode = 124
			}
		} else {
			status = "failed"
		}
		stderrSnippet = err.Error()
	} else if exitCode != 0 {
		status = "failed"
		stderrSnippet = truncateString(output, 300)
	}

	toolName := firstCommandToken(command)
	if runErr := evidence.RecordScanRun(t.flowID, evidence.ScanRun{
		Tool:          toolName,
		Command:       command,
		Status:        status,
		ExitCode:      exitCode,
		DurationMs:    duration.Milliseconds(),
		StderrSnippet: stderrSnippet,
	}, store); runErr != nil {
		logrus.WithContext(ctx).WithError(runErr).Debug("failed to record scan run")
	}
}

func firstCommandToken(cmd string) string {
	for _, tok := range strings.Fields(cmd) {
		if strings.Contains(tok, "=") && !strings.HasPrefix(tok, "-") {
			continue
		}
		if tok == "sudo" || tok == "timeout" || tok == "env" || tok == "python3" || tok == "bash" || tok == "sh" {
			continue
		}
		if _, err := strconv.Atoi(tok); err == nil {
			continue
		}
		return filepath.Base(tok)
	}
	return "shell"
}

func (t *terminal) ExecCommand(
	ctx context.Context,
	cwd, command string,
	detach bool,
	timeout time.Duration,
) (string, error) {
	containerName := PrimaryTerminalName(t.flowID)
	startTime := time.Now()

	cmd := []string{
		"sh",
		"-c",
		command,
	}

	isRunning, err := t.dockerClient.IsContainerRunning(ctx, t.containerLID)
	if err != nil {
		return "", fmt.Errorf("runtime verification failed: %w", err)
	}
	if !isRunning {
		return "", fmt.Errorf("container runtime is not operational")
	}

	if cwd == "" {
		cwd = docker.WorkFolderPathInContainer
	}

	// Redact authentication headers, cookies, tokens, and URL passwords before logging (R3/#118/#135).
	styledCommand := fmt.Sprintf("%s $ %s%s%s%s", cwd, ansiColorInputCmd, redact.Text(command), ansiColorReset, ansiLineTerminator)
	_, err = t.tlp.PutMsg(ctx, database.TermlogTypeStdin, styledCommand, t.containerID, t.taskID, t.subtaskID)
	if err != nil {
		return "", fmt.Errorf("failed to put terminal log (stdin): %w", err)
	}

	timeout = t.normalizeExecTimeout(timeout)

	createResp, err := t.dockerClient.ContainerExecCreate(ctx, containerName, container.ExecOptions{
		Cmd:          cmd,
		AttachStdout: true,
		AttachStderr: true,
		WorkingDir:   cwd,
		Tty:          true,
	})
	if err != nil {
		return "", fmt.Errorf("failed to create exec process: %w", err)
	}

	if detach {
		resultChan := make(chan execResult, 1)
		detachedCtx := context.WithoutCancel(ctx)

		go func() {
			output, exitCode, execErr := t.getExecResult(detachedCtx, createResp.ID, timeout)
			// R12: Always capture background command results, exit codes, and lessons when done.
			t.recordExecutionOutcome(detachedCtx, command, output, exitCode, time.Since(startTime), execErr)
			resultChan <- execResult{output: output, exitCode: exitCode, err: execErr}
		}()

		select {
		case result := <-resultChan:
			if result.err != nil {
				return "", fmt.Errorf("command failed: %w: %s", result.err, result.output)
			}
			if result.output == "" {
				return fmt.Sprintf("Command completed in background with exit code %d", result.exitCode), nil
			}
			return result.output, nil
		case <-time.After(defaultQuickCheckTimeout):
			return fmt.Sprintf("Command started in background with timeout %s (still running); output and exit code will be captured on completion", timeout), nil
		}
	}

	output, exitCode, err := t.getExecResult(ctx, createResp.ID, timeout)
	t.recordExecutionOutcome(ctx, command, output, exitCode, time.Since(startTime), err)
	return output, err
}

func (t *terminal) getExecResult(ctx context.Context, id string, timeout time.Duration) (string, int, error) {
	if timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}

	resp, err := t.dockerClient.ContainerExecAttach(ctx, id, container.ExecAttachOptions{
		Tty: true,
	})
	if err != nil {
		return "", -1, fmt.Errorf("failed to attach to exec process: %w", err)
	}
	defer resp.Close()

	dst := bytes.Buffer{}
	errChan := make(chan error, 1)

	go func() {
		_, copyErr := io.Copy(&dst, resp.Reader)
		errChan <- copyErr
	}()

	select {
	case err := <-errChan:
		if err != nil && err != io.EOF {
			return "", -1, fmt.Errorf("failed to copy output: %w", err)
		}
	case <-ctx.Done():
		resp.Close()
		<-errChan

		partial := dst.String()
		suggestedTimeout := max(int(timeout.Seconds())-10, 10)
		// R12: Return partial output alongside timeout error so caller & evidence store retain it.
		return partial, 124, fmt.Errorf(
			"command execution timeout (%v). Partial output: %s. "+
				"HINT: If this is an interactive command (shell/REPL/listener), use detach=true. "+
				"For long batch commands, wrap with shell timeout utility: 'timeout %d <command>' to ensure clean completion",
			ctx.Err(),
			redact.Text(truncateString(partial, 500)),
			suggestedTimeout,
		)
	}

	inspect, err := t.dockerClient.ContainerExecInspect(ctx, id)
	if err != nil {
		return "", -1, fmt.Errorf("failed to inspect exec process: %w", err)
	}
	exitCode := inspect.ExitCode

	results := dst.String()
	// Redact secrets before persisting terminal stdout logs (R3/#118/#135).
	styledOutput := fmt.Sprintf("%s%s%s%s", ansiColorSystemMsg, redact.Text(results), ansiColorReset, ansiLineTerminator)
	_, err = t.tlp.PutMsg(ctx, database.TermlogTypeStdout, styledOutput, t.containerID, t.taskID, t.subtaskID)
	if err != nil {
		return "", exitCode, fmt.Errorf("failed to put terminal log (stdout): %w", err)
	}

	if results == "" {
		if exitCode == 0 {
			results = "Command completed successfully with exit code 0. No output produced (silent success)"
		} else {
			results = fmt.Sprintf("Command failed with exit code %d. No output produced.", exitCode)
		}
	} else if exitCode != 0 {
		results = fmt.Sprintf("%s\n[EXIT_CODE: %d]", results, exitCode)
	}

	return results, exitCode, nil
}

func (t *terminal) ReadFile(ctx context.Context, flowID int64, path string) (string, error) {
	containerName := PrimaryTerminalName(flowID)

	isRunning, err := t.dockerClient.IsContainerRunning(ctx, t.containerLID)
	if err != nil {
		return "", fmt.Errorf("runtime verification failed: %w", err)
	}
	if !isRunning {
		return "", fmt.Errorf("container runtime is not operational")
	}

	cwd := docker.WorkFolderPathInContainer
	escapedPath := strings.ReplaceAll(path, "'", "'\"'\"'")
	catCommand := fmt.Sprintf("cat '%s'", escapedPath)
	styledCommand := fmt.Sprintf("%s $ %s%s%s%s", cwd, ansiColorInputCmd, redact.Text(catCommand), ansiColorReset, ansiLineTerminator)
	_, err = t.tlp.PutMsg(ctx, database.TermlogTypeStdin, styledCommand, t.containerID, t.taskID, t.subtaskID)
	if err != nil {
		return "", fmt.Errorf("failed to put terminal log (read file cmd): %w", err)
	}

	reader, stats, err := t.dockerClient.CopyFromContainer(ctx, containerName, path)
	if err != nil {
		return "", fmt.Errorf("failed to copy file: %w", err)
	}
	defer reader.Close()

	var buffer strings.Builder
	tarReader := tar.NewReader(reader)
	for {
		tarHeader, err := tarReader.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return "", fmt.Errorf("failed to read tar header: %w", err)
		}

		if tarHeader.FileInfo().IsDir() {
			continue
		}

		if stats.Mode.IsDir() {
			buffer.WriteString("--------------------------------------------------\n")
			buffer.WriteString(
				fmt.Sprintf("'%s' file content (with size %d bytes) shown below:\n",
					tarHeader.Name, tarHeader.Size,
				),
			)
		}

		const maxReadFileSize int64 = 100 * 1024 * 1024 // 100 MB limit
		if tarHeader.Size > maxReadFileSize {
			return "", fmt.Errorf("file '%s' size %d exceeds maximum allowed size %d", tarHeader.Name, tarHeader.Size, maxReadFileSize)
		}
		if tarHeader.Size < 0 {
			return "", fmt.Errorf("file '%s' has invalid size %d", tarHeader.Name, tarHeader.Size)
		}

		fileContent := make([]byte, tarHeader.Size)
		if tarHeader.Size > 0 {
			if _, err = io.ReadFull(tarReader, fileContent); err != nil {
				return "", fmt.Errorf("failed to read file '%s' content: %w", tarHeader.Name, err)
			}
		}
		buffer.Write(fileContent)

		if stats.Mode.IsDir() {
			buffer.WriteString("\n\n")
		}
	}

	content := buffer.String()
	styledContent := fmt.Sprintf("%s%s%s%s", ansiColorSystemMsg, redact.Text(content), ansiColorReset, ansiLineTerminator)
	_, err = t.tlp.PutMsg(ctx, database.TermlogTypeStdout, styledContent, t.containerID, t.taskID, t.subtaskID)
	if err != nil {
		return "", fmt.Errorf("failed to put terminal log (read file content): %w", err)
	}

	return content, nil
}

func (t *terminal) WriteFile(ctx context.Context, flowID int64, content string, path string) (string, error) {
	containerName := PrimaryTerminalName(flowID)

	isRunning, err := t.dockerClient.IsContainerRunning(ctx, t.containerLID)
	if err != nil {
		return "", fmt.Errorf("container runtime check failed: %w", err)
	}
	if !isRunning {
		return "", fmt.Errorf("target container is not operational")
	}

	tarBuffer := &bytes.Buffer{}
	archiveWriter := tar.NewWriter(tarBuffer)
	defer archiveWriter.Close()

	filename := filepath.Base(path)
	fileDescriptor := &tar.Header{
		Name: filename,
		Mode: 0600,
		Size: int64(len(content)),
	}
	err = archiveWriter.WriteHeader(fileDescriptor)
	if err != nil {
		return "", fmt.Errorf("tar archive header generation failed: %w", err)
	}

	_, err = archiveWriter.Write([]byte(content))
	if err != nil {
		return "", fmt.Errorf("tar archive content serialization failed: %w", err)
	}

	err = archiveWriter.Close()
	if err != nil {
		return "", fmt.Errorf("failed to close tar writer: %w", err)
	}

	dir := filepath.Dir(path)
	err = t.dockerClient.CopyToContainer(ctx, containerName, dir, tarBuffer, container.CopyToContainerOptions{
		AllowOverwriteDirWithFile: true,
	})
	if err != nil {
		return "", fmt.Errorf("container file transfer failed: %w", err)
	}

	successMsg := fmt.Sprintf("File successfully saved to %s", path)
	styledMsg := fmt.Sprintf("%s%s%s%s", ansiColorSystemMsg, successMsg, ansiColorReset, ansiLineTerminator)
	_, err = t.tlp.PutMsg(ctx, database.TermlogTypeStdin, styledMsg, t.containerID, t.taskID, t.subtaskID)
	if err != nil {
		return "", fmt.Errorf("failed to put terminal log (write file cmd): %w", err)
	}

	return fmt.Sprintf("Successfully wrote %d bytes to %s", len(content), path), nil
}

func PrimaryTerminalName(flowID int64) string {
	return fmt.Sprintf("%s%d", PrimaryTerminalNamePrefix, flowID)
}

func (t *terminal) IsAvailable() bool {
	return t.dockerClient != nil
}

func truncateString(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen] + "... [truncated full size is " + strconv.Itoa(len(s)) + " bytes]"
}
