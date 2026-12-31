package evidence

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"pentagi/pkg/redact"
)

const (
	maxStoredLessons = 100
	lessonsFilename  = "lessons.json"
)

var (
	lessonsMu sync.Mutex

	lessonURLRe   = regexp.MustCompile(`(?i)https?://[^\s"'` + "`" + `<>)]+`)
	lessonIPv4Re  = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?\b`)
	flagErrRe     = regexp.MustCompile(`(?i)(flag provided but not defined:\s*[^\s\r\n]+|unknown option[^\r\n]{0,40}|unrecognized option[^\r\n]{0,40}|invalid option[^\r\n]{0,40})`)
	cmdNotFoundRe = regexp.MustCompile(`(?i)([\w./-]+):\s*(?:command )?not found`)
	wordRe        = regexp.MustCompile(`[a-z0-9][a-z0-9_.-]{2,}`)

	trackedSuccessTools = map[string]bool{
		"web-recon":          true,
		"web-browser":        true,
		"ocr-read":           true,
		"web-tls-check":      true,
		"web-api-audit":      true,
		"auth-diff":          true,
		"auth-session-audit": true,
		"deep-web-audit":     true,
		"vuln-verify":        true,
		"whitebox-scan":      true,
		"infra-audit":        true,
		"mobile-audit":       true,
		"web-probes":         true,
		"tech-fuzz":          true,
		"httpx":              true,
		"katana":             true,
		"nuclei":             true,
		"dalfox":             true,
		"sqlmap":             true,
		"naabu":              true,
		"nmap":               true,
		"nikto":              true,
		"whatweb":            true,
		"testssl.sh":         true,
		"gowitness":          true,
		"trufflehog":         true,
		"kr":                 true,
		"gau":                true,
		"waybackurls":        true,
		"schemathesis":       true,
		"semgrep":            true,
		"osv-scanner":        true,
		"trivy":              true,
		"checkov":            true,
	}
)

// Lesson represents a compact, target-anonymized, cross-flow operational lesson
// learned from a command failure or genuinely successful (exit code 0) tool call.
type Lesson struct {
	Key       string    `json:"key"`
	Kind      string    `json:"kind"` // "failure" or "success"
	Tool      string    `json:"tool"`
	FlowID    int64     `json:"flow_id"`
	Summary   string    `json:"summary"`
	Command   string    `json:"command,omitempty"`
	Tags      []string  `json:"tags,omitempty"`
	Count     int       `json:"count"`
	UpdatedAt time.Time `json:"updated_at"`
}

func lessonsPathForUser(store *Store, userID int64) string {
	if userID > 0 {
		return filepath.Join(store.baseDir, fmt.Sprintf("lessons-user-%d.json", userID))
	}
	return filepath.Join(store.baseDir, lessonsFilename)
}

func loadLessonsForUser(store *Store, userID int64) ([]Lesson, error) {
	if store == nil {
		return nil, fmt.Errorf("nil evidence store")
	}
	data, err := os.ReadFile(lessonsPathForUser(store, userID))
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var lessons []Lesson
	if err := json.Unmarshal(data, &lessons); err != nil {
		return nil, err
	}
	return lessons, nil
}

func saveLessonsForUser(store *Store, userID int64, lessons []Lesson) error {
	if err := os.MkdirAll(store.baseDir, 0o750); err != nil {
		return err
	}
	if len(lessons) > maxStoredLessons {
		sort.SliceStable(lessons, func(i, j int) bool {
			return lessons[i].UpdatedAt.After(lessons[j].UpdatedAt)
		})
		lessons = lessons[:maxStoredLessons]
	}
	data, err := json.MarshalIndent(lessons, "", "  ")
	if err != nil {
		return err
	}
	p := lessonsPathForUser(store, userID)
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, p)
}

// sanitizeLessonCommand redacts secrets AND strips target URLs/IPs so cross-flow
// operational lessons never contaminate a new assessment with another target's data.
func sanitizeLessonCommand(s string) string {
	out := redact.Text(s)
	out = lessonURLRe.ReplaceAllString(out, "<target_url>")
	out = lessonIPv4Re.ReplaceAllString(out, "<target_ip>")
	return out
}

func truncateStr(s string, maxLen int) string {
	s = strings.TrimSpace(strings.ReplaceAll(strings.ReplaceAll(s, "\r", " "), "\n", " "))
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen] + "..."
}

func extractLeadingTool(command string) string {
	for _, part := range strings.Fields(command) {
		if strings.Contains(part, "=") && !strings.HasPrefix(part, "-") {
			continue
		}
		if part == "sudo" || part == "timeout" || part == "env" || part == "python3" || part == "bash" || part == "sh" {
			continue
		}
		if _, err := fmt.Sscanf(part, "%d", new(int)); err == nil {
			continue
		}
		return filepath.Base(part)
	}
	return "shell"
}

func extractLessonTags(text string) []string {
	seen := make(map[string]struct{})
	var tags []string
	for _, tok := range wordRe.FindAllString(strings.ToLower(text), -1) {
		if len(tags) >= 10 {
			break
		}
		if _, ok := seen[tok]; ok {
			continue
		}
		seen[tok] = struct{}{}
		tags = append(tags, tok)
	}
	return tags
}

// CaptureLessonFromCommand preserves backwards compatibility; prefer CaptureLessonFromCommandWithExit
// so non-zero exit codes are never misinterpreted as successful runs.
func CaptureLessonFromCommand(flowID int64, command, output string, execErr error, store *Store) error {
	exitCode := 0
	if execErr != nil {
		exitCode = -1
	}
	return CaptureLessonFromCommandWithExit(flowID, command, output, exitCode, execErr, store)
}

// CaptureLessonFromCommandWithExit records a compact, anonymized operational lesson
// (global/legacy userID=0). Prefer CaptureLessonForUser to isolate lessons per user (R3/#139).
func CaptureLessonFromCommandWithExit(flowID int64, command, output string, exitCode int, execErr error, store *Store) error {
	return CaptureLessonForUser(0, flowID, command, output, exitCode, execErr, store)
}

// CaptureLessonForUser records a compact, secret-redacted, target-anonymized
// lesson scoped strictly to userID so one user's flows never contaminate another's.
func CaptureLessonForUser(userID, flowID int64, command, output string, exitCode int, execErr error, store *Store) error {
	if store == nil || strings.TrimSpace(command) == "" {
		return nil
	}

	tool := extractLeadingTool(command)
	cmdClean := truncateStr(sanitizeLessonCommand(command), 120)
	combined := output
	if execErr != nil {
		combined = execErr.Error() + "\n" + output
	}
	combinedLower := strings.ToLower(combined)

	var lesson *Lesson
	now := time.Now().UTC()
	failed := execErr != nil || exitCode != 0

	// 1. Capture high-signal failure lessons (never treat non-zero exit as success).
	switch {
	case flagErrRe.MatchString(combined):
		match := truncateStr(redact.Text(flagErrRe.FindString(combined)), 100)
		lesson = &Lesson{
			Key:       fmt.Sprintf("fail|flag|%s|%s", strings.ToLower(tool), strings.ToLower(match)),
			Kind:      "failure",
			Tool:      tool,
			FlowID:    flowID,
			Summary:   fmt.Sprintf("Avoid invalid flag with %s: %s", tool, match),
			Command:   cmdClean,
			UpdatedAt: now,
		}
	case failed && (strings.Contains(combinedLower, "timeout") || strings.Contains(combinedLower, "deadline exceeded") || exitCode == 124):
		lesson = &Lesson{
			Key:       fmt.Sprintf("fail|timeout|%s", strings.ToLower(tool)),
			Kind:      "failure",
			Tool:      tool,
			FlowID:    flowID,
			Summary:   fmt.Sprintf("%s timed out (exit %d); narrow scope, lower depth, or add explicit timeout", tool, exitCode),
			Command:   cmdClean,
			UpdatedAt: now,
		}
	case cmdNotFoundRe.MatchString(combined) || exitCode == 127:
		missing := tool
		if m := cmdNotFoundRe.FindStringSubmatch(combined); len(m) == 2 {
			missing = m[1]
		}
		lesson = &Lesson{
			Key:       fmt.Sprintf("fail|missing|%s", strings.ToLower(missing)),
			Kind:      "failure",
			Tool:      missing,
			FlowID:    flowID,
			Summary:   fmt.Sprintf("Tool %s was not found; check `which` or use an installed alternative", missing),
			Command:   cmdClean,
			UpdatedAt: now,
		}
	case strings.Contains(combinedLower, "ssl certificate problem") || strings.Contains(combinedLower, "certificate has expired") || strings.Contains(combinedLower, "certificate_verify_failed"):
		lesson = &Lesson{
			Key:       fmt.Sprintf("fail|ssl|%s", strings.ToLower(tool)),
			Kind:      "failure",
			Tool:      tool,
			FlowID:    flowID,
			Summary:   fmt.Sprintf("%s hit TLS certificate verification error; verify CA/cert first, or pass explicit --insecure only when authorized and log the exception", tool),
			Command:   cmdClean,
			UpdatedAt: now,
		}
	case failed:
		lesson = &Lesson{
			Key:       fmt.Sprintf("fail|exit|%s|%d", strings.ToLower(tool), exitCode),
			Kind:      "failure",
			Tool:      tool,
			FlowID:    flowID,
			Summary:   fmt.Sprintf("%s exited with non-zero status (%d); inspect stderr/flags before retrying", tool, exitCode),
			Command:   cmdClean,
			UpdatedAt: now,
		}
	case !failed && trackedSuccessTools[strings.ToLower(tool)] && len(strings.TrimSpace(output)) > 40:
		// 2. Record success ONLY when execErr == nil AND exitCode == 0.
		lesson = &Lesson{
			Key:       fmt.Sprintf("ok|%s|%s", strings.ToLower(tool), strings.ToLower(truncateStr(cmdClean, 40))),
			Kind:      "success",
			Tool:      tool,
			FlowID:    flowID,
			Summary:   fmt.Sprintf("%s succeeded cleanly (exit 0)", tool),
			Command:   cmdClean,
			UpdatedAt: now,
		}
	}

	if lesson == nil {
		return nil
	}
	lesson.Tags = extractLessonTags(lesson.Tool + " " + lesson.Summary + " " + lesson.Command)
	lesson.Count = 1

	p := lessonsPathForUser(store, userID)
	return withFileLock(p, func() error {
		existing, err := loadLessonsForUser(store, userID)
		if err != nil {
			existing = nil
		}
		updated := false
		for i := range existing {
			if existing[i].Key == lesson.Key {
				existing[i].Count++
				existing[i].FlowID = flowID
				existing[i].UpdatedAt = now
				existing[i].Command = lesson.Command
				updated = true
				break
			}
		}
		if !updated {
			existing = append(existing, *lesson)
		}
		return saveLessonsForUser(store, userID, existing)
	})
}

// FormatRelevantLessons preserves backwards compatibility (userID=0). Prefer FormatRelevantLessonsForUser.
func FormatRelevantLessons(queryText string, limit int, store *Store) string {
	return FormatRelevantLessonsForUser(0, queryText, limit, store)
}

// FormatRelevantLessonsForUser returns a compact, target-anonymized block of up to `limit`
// tool-usage lessons scoped strictly to userID (failures prioritized).
func FormatRelevantLessonsForUser(userID int64, queryText string, limit int, store *Store) string {
	if store == nil || limit <= 0 {
		return ""
	}

	p := lessonsPathForUser(store, userID)
	var lessons []Lesson
	_ = withFileLock(p, func() error {
		var err error
		lessons, err = loadLessonsForUser(store, userID)
		return err
	})
	if len(lessons) == 0 {
		return ""
	}

	queryTokens := make(map[string]struct{})
	for _, tok := range wordRe.FindAllString(strings.ToLower(queryText), -1) {
		queryTokens[tok] = struct{}{}
	}

	type scored struct {
		lesson Lesson
		score  int
	}
	var ranked []scored
	for _, l := range lessons {
		score := 1
		if l.Kind == "failure" {
			score += 2
		}
		if _, ok := queryTokens[strings.ToLower(l.Tool)]; ok {
			score += 4
		}
		for _, tag := range l.Tags {
			if _, ok := queryTokens[tag]; ok {
				score++
			}
		}
		ranked = append(ranked, scored{lesson: l, score: score})
	}

	sort.SliceStable(ranked, func(i, j int) bool {
		if ranked[i].score != ranked[j].score {
			return ranked[i].score > ranked[j].score
		}
		return ranked[i].lesson.UpdatedAt.After(ranked[j].lesson.UpdatedAt)
	})

	if len(ranked) > limit {
		ranked = ranked[:limit]
	}

	var b strings.Builder
	b.WriteString("\n\n<past_lessons>\nAnonymized tool-usage lessons from your previous flows (target-specific data excluded):\n")
	for _, r := range ranked {
		prefix := "OK"
		if r.lesson.Kind == "failure" {
			prefix = "AVOID"
		}
		fmt.Fprintf(&b, "- [%s] %s", prefix, r.lesson.Summary)
		if r.lesson.Command != "" {
			fmt.Fprintf(&b, " (e.g. `%s`)", r.lesson.Command)
		}
		b.WriteByte('\n')
	}
	b.WriteString("</past_lessons>")
	return b.String()
}
