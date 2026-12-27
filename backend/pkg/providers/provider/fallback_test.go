package provider

import (
	"context"
	"errors"
	"testing"

	"pentagi/pkg/providers/pconfig"
	"pentagi/pkg/templates"

	"github.com/vxcontrol/langchaingo/llms"
	"github.com/vxcontrol/langchaingo/llms/streaming"
)

type stubProvider struct {
	name string
	resp string
	err  error
}

func (s *stubProvider) Type() ProviderType                        { return ProviderCustom }
func (s *stubProvider) Name() ProviderName                        { return ProviderName(s.name) }
func (s *stubProvider) Model(pconfig.ProviderOptionsType) string  { return s.name }
func (s *stubProvider) ModelWithPrefix(pconfig.ProviderOptionsType) string { return s.name }
func (s *stubProvider) GetUsage(map[string]any) pconfig.CallUsage { return pconfig.CallUsage{} }
func (s *stubProvider) GetRawConfig() []byte                      { return nil }
func (s *stubProvider) GetProviderConfig() *pconfig.ProviderConfig { return nil }
func (s *stubProvider) GetPriceInfo(pconfig.ProviderOptionsType) *pconfig.PriceInfo { return nil }
func (s *stubProvider) GetModels() pconfig.ModelsConfig           { return nil }
func (s *stubProvider) GetToolCallIDTemplate(context.Context, templates.Prompter) (string, error) {
	return "", nil
}
func (s *stubProvider) Call(context.Context, pconfig.ProviderOptionsType, string) (string, error) {
	return s.resp, s.err
}
func (s *stubProvider) CallEx(context.Context, pconfig.ProviderOptionsType, []llms.MessageContent, streaming.Callback) (*llms.ContentResponse, error) {
	return &llms.ContentResponse{}, s.err
}
func (s *stubProvider) CallWithTools(context.Context, pconfig.ProviderOptionsType, []llms.MessageContent, []llms.Tool, streaming.Callback) (*llms.ContentResponse, error) {
	return &llms.ContentResponse{}, s.err
}

func TestFallbackProvider(t *testing.T) {
	primary := &stubProvider{name: "primary", err: errors.New("429 rate limit")}
	backup := &stubProvider{name: "backup", resp: "ok-from-backup"}

	fp := NewFallbackProvider(primary, backup)
	got, err := fp.Call(context.Background(), pconfig.OptionsTypeSimple, "hello")
	if err != nil {
		t.Fatalf("expected fallback to succeed, got: %v", err)
	}
	if got != "ok-from-backup" {
		t.Fatalf("expected ok-from-backup, got %q", got)
	}

	nonRetryable := &stubProvider{name: "primary", err: errors.New("400 bad request")}
	fp2 := NewFallbackProvider(nonRetryable, backup)
	if _, err := fp2.Call(context.Background(), pconfig.OptionsTypeSimple, "hello"); err == nil {
		t.Fatal("expected 400 error not to trigger fallback")
	}
}
