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
)

const (
	maxStoredLessons = 100
	lessonsFilename  = "lessons.json"
)

var (
	lessonsMu sync.Mutex

	lessonSecretRe = regexp.MustCompile(`(?i)(authorization:\s*bearer\s+|bearer\s+|api[_-]?key[=:]\s*|token[=:]\s*|password[=:]\s*|passwd[=:]\s*|secret[=:]\s*)([^\s"'&,;]+)`)
	flagErrRe      = regexp.MustCompile(`(?i)(flag provided but not defined:\s*[^\s\r\n]+|unknown option[^\r\n]{0,40}|unrecognized option[^\r\n]{0,40}|invalid option[^\r\n]{0,40})`)
	cmdNotFoundRe  = regexp.MustCompile(`(?i)([\w./-]+):\s*(?:command )?not found`)
	wordRe         = regexp.MustCompile(`[a-z0-9][a-z0-9_.-]{2,}`)

	trackedSuccessTools = map[string]bool{
		"web-recon":     true,
		"web-browser":   true,
		"ocr-read":      true,
		"web-tls-check": true,
		"web-api-audit": true,
		"auth-diff":     true,
		"web-probes":    true,
		"tech-fuzz":     true,
		"httpx":         true,
		"katana":        true,
		"nuclei":        true,
		"dalfox":        true,
		"sqlmap":        true,
		"naabu":         true,
		"nmap":          true,
		"nikto":         true,
		"whatweb":       true,
		"testssl.sh":    true,
		"gowitness":     true,
		"trufflehog":    true,
		"kr":            true,
		"gau":           true,
		"waybackurls":   true,
		"schemathesis":  true,
	}
)

// Lesson represents a compact, cross-flow operational lesson learned from a
// previous command failure or successful tool pattern (zero LLM calls).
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

func lessonsPath(store *Store) string {
	return filepath.Join(store.baseDir, lessonsFilename)
}

func loadLessons(store *Store) ([]Lesson, error) {
	if store == nil {
		return nil, fmt.Errorf("nil evidence store")
	}
	data, err := os.ReadFile(lessonsPath(store))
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

func saveLessons(store *Store, lessons []Lesson) error {
	if err := os.MkdirAll(store.baseDir, 0755); err != nil {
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
	tmp := lessonsPath(store) + ".tmp"
	if err := os.WriteFile(tmp, data, 0644); err != nil {
		return err
	}
	return os.Rename(tmp, lessonsPath(store))
}

func redactLessonText(s string) string {
	return lessonSecretRe.ReplaceAllString(s, `${1}[REDACTED]`)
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
			continue // skip env prefix like FOO=bar
		}
		if part == "sudo" || part == "timeout" || part == "env" || part == "python3" {
			continue
		}
		if _, err := fmt.Sscanf(part, "%d", new(int)); err == nil {
			continue // skip timeout numeric arg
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

// CaptureLessonFromCommand records a compact cross-flow lesson from a terminal
// command failure or high-signal success without calling any LLM.
func CaptureLessonFromCommand(flowID int64, command, output string, execErr error, store *Store) error {
	if store == nil || strings.TrimSpace(command) == "" {
		return nil
	}

	tool := extractLeadingTool(command)
	cmdClean := truncateStr(redactLessonText(command), 120)
	combined := output
	if execErr != nil {
		combined = execErr.Error() + "\n" + output
	}
	combinedLower := strings.ToLower(combined)

	var lesson *Lesson
	now := time.Now().UTC()

	// 1. Capture high-signal failure lessons (avoid repeating broken flags, timeouts, missing tools).
	switch {
	case flagErrRe.MatchString(combined):
		match := truncateStr(flagErrRe.FindString(combined), 100)
		lesson = &Lesson{
			Key:       fmt.Sprintf("fail|flag|%s|%s", strings.ToLower(tool), strings.ToLower(match)),
			Kind:      "failure",
			Tool:      tool,
			FlowID:    flowID,
			Summary:   fmt.Sprintf("Avoid invalid flag with %s: %s", tool, match),
			Command:   cmdClean,
			UpdatedAt: now,
		}
	case execErr != nil && (strings.Contains(combinedLower, "timeout") || strings.Contains(combinedLower, "deadline exceeded")):
		lesson = &Lesson{
			Key:       fmt.Sprintf("fail|timeout|%s", strings.ToLower(tool)),
			Kind:      "failure",
			Tool:      tool,
			FlowID:    flowID,
			Summary:   fmt.Sprintf("%s timed out; narrow scope, lower depth, or add explicit timeout", tool),
			Command:   cmdClean,
			UpdatedAt: now,
		}
	case cmdNotFoundRe.MatchString(combined):
		m := cmdNotFoundRe.FindStringSubmatch(combined)
		missing := m[1]
		lesson = &Lesson{
			Key:       fmt.Sprintf("fail|missing|%s", strings.ToLower(missing)),
			Kind:      "failure",
			Tool:      missing,
			FlowID:    flowID,
			Summary:   fmt.Sprintf("Tool %s was not found; check `which` or use an installed alternative", missing),
			Command:   cmdClean,
			UpdatedAt: now,
		}
	case strings.Contains(combinedLower, "ssl certificate problem") || strings.Contains(combinedLower, "certificate has expired"):
		lesson = &Lesson{
			Key:       fmt.Sprintf("fail|ssl|%s", strings.ToLower(tool)),
			Kind:      "failure",
			Tool:      tool,
			FlowID:    flowID,
			Summary:   fmt.Sprintf("%s hit expired/self-signed SSL cert; use -k / ignore_https_errors when authorized", tool),
			Command:   cmdClean,
			UpdatedAt: now,
		}
	case execErr == nil && trackedSuccessTools[strings.ToLower(tool)] && len(strings.TrimSpace(output)) > 40:
		// 2. Capture compact working-command patterns for high-signal tools.
		lesson = &Lesson{
			Key:       fmt.Sprintf("ok|%s|%s", strings.ToLower(tool), strings.ToLower(truncateStr(cmdClean, 40))),
			Kind:      "success",
			Tool:      tool,
			FlowID:    flowID,
			Summary:   fmt.Sprintf("%s succeeded cleanly", tool),
			Command:   cmdClean,
			UpdatedAt: now,
		}
	}

	if lesson == nil {
		return nil
	}
	lesson.Tags = extractLessonTags(lesson.Tool + " " + lesson.Summary + " " + lesson.Command)
	lesson.Count = 1

	lessonsMu.Lock()
	defer lessonsMu.Unlock()

	existing, err := loadLessons(store)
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
	return saveLessons(store, existing)
}

// FormatRelevantLessons returns a tiny, token-efficient block of up to `limit`
// cross-flow lessons matching queryText (failures prioritized).
func FormatRelevantLessons(queryText string, limit int, store *Store) string {
	if store == nil || limit <= 0 {
		return ""
	}

	lessonsMu.Lock()
	lessons, err := loadLessons(store)
	lessonsMu.Unlock()
	if err != nil || len(lessons) == 0 {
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
			score += 2 // prioritize avoiding past mistakes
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
	b.WriteString("\n\n<past_lessons>\nLessons learned from previous flows (avoid repeating failures):\n")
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
