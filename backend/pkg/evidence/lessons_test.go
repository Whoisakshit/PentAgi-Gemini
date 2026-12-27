package evidence

import (
	"errors"
	"strings"
	"testing"
)

func TestCaptureAndFormatLessons(t *testing.T) {
	store := NewStore(t.TempDir())

	// Capture an invalid-flag failure (should redact bearer token)
	err := CaptureLessonFromCommand(
		18,
		"httpx -jsonl -H 'Authorization: Bearer supersecrettoken123' https://example.com",
		"flag provided but not defined: -jsonl",
		errors.New("exit status 2"),
		store,
	)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	// Capture a success lesson
	err = CaptureLessonFromCommand(
		18,
		"httpx -silent -json https://example.com",
		`{"url":"https://example.com","status_code":200,"title":"Example"}`,
		nil,
		store,
	)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	out := FormatRelevantLessons("run httpx probe against web app", 5, store)
	if !strings.Contains(out, "[AVOID]") || !strings.Contains(out, "-jsonl") {
		t.Fatalf("expected failure lesson in output, got: %s", out)
	}
	if strings.Contains(out, "supersecrettoken123") {
		t.Fatalf("secret token leaked into lessons: %s", out)
	}
	if !strings.Contains(out, "[OK]") {
		t.Fatalf("expected success lesson in output, got: %s", out)
	}
}
