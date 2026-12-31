package evidence

import (
	"errors"
	"strings"
	"testing"
)

func TestCaptureAndFormatLessons(t *testing.T) {
	store := NewStore(t.TempDir())

	// Capture an invalid-flag failure (should redact bearer token AND target URL)
	err := CaptureLessonFromCommandWithExit(
		18,
		"httpx -jsonl -H 'Authorization: Bearer supersecrettoken123' https://secret-client.internal/api",
		"flag provided but not defined: -jsonl",
		2,
		errors.New("exit status 2"),
		store,
	)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	// Non-zero exit code with nil execErr and >40B output MUST be recorded as failure, NOT [OK]!
	err = CaptureLessonFromCommandWithExit(
		18,
		"nuclei -u https://secret-client.internal -badflag",
		"error: some verbose usage text explaining why the command failed badly here",
		1,
		nil,
		store,
	)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	// Capture a genuine success lesson (exit code 0)
	err = CaptureLessonFromCommandWithExit(
		18,
		"httpx -silent -json https://secret-client.internal",
		`{"url":"https://secret-client.internal","status_code":200,"title":"Example"}`,
		0,
		nil,
		store,
	)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	out := FormatRelevantLessons("run httpx and nuclei probe against web app", 10, store)
	if !strings.Contains(out, "[AVOID]") || !strings.Contains(out, "-jsonl") {
		t.Fatalf("expected failure lesson in output, got: %s", out)
	}
	if strings.Contains(out, "supersecrettoken123") {
		t.Fatalf("secret token leaked into lessons: %s", out)
	}
	if strings.Contains(out, "secret-client.internal") {
		t.Fatalf("target domain leaked into cross-flow lessons: %s", out)
	}
	if !strings.Contains(out, "<target_url>") {
		t.Fatalf("expected anonymized <target_url> placeholder, got: %s", out)
	}
	if !strings.Contains(out, "non-zero status (1)") {
		t.Fatalf("expected nuclei exit 1 recorded as failure, got: %s", out)
	}
	if !strings.Contains(out, "[OK]") {
		t.Fatalf("expected exit-0 httpx success lesson in output, got: %s", out)
	}
}

func TestLessonsIsolatedPerUser(t *testing.T) {
	store := NewStore(t.TempDir())
	if err := CaptureLessonForUser(1, 10, "httpx -u https://user1.internal -H 'Cookie: sid=alpha'", "flag provided but not defined: -u", 2, nil, store); err != nil {
		t.Fatalf("user1 capture failed: %v", err)
	}
	user2View := FormatRelevantLessonsForUser(2, "httpx", 5, store)
	if user2View != "" {
		t.Fatalf("user2 saw user1 lessons: %s", user2View)
	}
	user1View := FormatRelevantLessonsForUser(1, "httpx", 5, store)
	if !strings.Contains(user1View, "[AVOID]") || strings.Contains(user1View, "alpha") || strings.Contains(user1View, "user1.internal") {
		t.Fatalf("unexpected user1 lessons view: %s", user1View)
	}
}
