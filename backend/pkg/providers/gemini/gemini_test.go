package gemini

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"pentagi/pkg/providers/pconfig"
)

func TestLoadProviderConfigFallbackToEmbedded(t *testing.T) {
	cfg, err := LoadProviderConfig("")
	if err != nil {
		t.Fatalf("expected embedded config to load, got error: %v", err)
	}
	if cfg == nil {
		t.Fatal("expected non-nil provider config")
	}
}

func TestLoadProviderConfigExternalFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "gemini.yml")
	content := []byte("simple:\n  model: gemini-2.5-flash\n  max_tokens: 2048\n")
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatalf("failed to write temp config: %v", err)
	}

	cfg, err := LoadProviderConfig(path)
	if err != nil {
		t.Fatalf("expected external config to load, got error: %v", err)
	}
	if cfg == nil {
		t.Fatal("expected non-nil provider config")
	}
}

func TestIsRetryableGeminiError(t *testing.T) {
	cases := []struct {
		err  error
		want bool
	}{
		{nil, false},
		{errors.New("invalid argument"), false},
		{errors.New("HTTP 429 Too Many Requests"), true},
		{errors.New("RESOURCE_EXHAUSTED: quota exceeded"), true},
		{errors.New("503 Service Unavailable"), true},
		{errors.New("context deadline exceeded"), true},
		{errors.New("Client.Timeout exceeded"), true},
	}

	for _, tc := range cases {
		if got := isRetryableGeminiError(tc.err); got != tc.want {
			t.Errorf("isRetryableGeminiError(%v) = %v, want %v", tc.err, got, tc.want)
		}
	}
}

func TestShouldFallback(t *testing.T) {
	cfg, err := DefaultProviderConfig()
	if err != nil {
		t.Fatalf("DefaultProviderConfig failed: %v", err)
	}

	p := &geminiProvider{
		providerConfig: cfg,
		fallbackModel:  "gemini-2.5-flash",
	}

	if !p.shouldFallback(pconfig.OptionsTypeSimple, errors.New("429 quota exceeded")) {
		t.Fatal("expected fallback on 429 when fallback model differs")
	}
	if p.shouldFallback(pconfig.OptionsTypeSimple, errors.New("bad request")) {
		t.Fatal("did not expect fallback on non-retryable error")
	}

	p.fallbackModel = ""
	if p.shouldFallback(pconfig.OptionsTypeSimple, errors.New("429 quota exceeded")) {
		t.Fatal("did not expect fallback when fallback model is empty")
	}
}
