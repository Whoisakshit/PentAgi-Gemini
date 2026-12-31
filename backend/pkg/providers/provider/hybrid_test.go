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

type hybridStubProvider struct {
	name      ProviderName
	model     string
	callResp  string
	callErr   error
	callCount int
}

func (s *hybridStubProvider) Type() ProviderType                                { return ProviderType(s.name) }
func (s *hybridStubProvider) Name() ProviderName                                { return s.name }
func (s *hybridStubProvider) Model(pconfig.ProviderOptionsType) string          { return s.model }
func (s *hybridStubProvider) ModelWithPrefix(pconfig.ProviderOptionsType) string { return s.model }
func (s *hybridStubProvider) GetUsage(map[string]any) pconfig.CallUsage         { return pconfig.CallUsage{} }
func (s *hybridStubProvider) GetRawConfig() []byte                              { return nil }
func (s *hybridStubProvider) GetProviderConfig() *pconfig.ProviderConfig        { return nil }
func (s *hybridStubProvider) GetPriceInfo(pconfig.ProviderOptionsType) *pconfig.PriceInfo {
	return nil
}
func (s *hybridStubProvider) GetModels() pconfig.ModelsConfig { return nil }
func (s *hybridStubProvider) GetToolCallIDTemplate(context.Context, templates.Prompter) (string, error) {
	return "", nil
}
func (s *hybridStubProvider) Call(context.Context, pconfig.ProviderOptionsType, string) (string, error) {
	s.callCount++
	return s.callResp, s.callErr
}
func (s *hybridStubProvider) CallEx(context.Context, pconfig.ProviderOptionsType, []llms.MessageContent, streaming.Callback) (*llms.ContentResponse, error) {
	s.callCount++
	return &llms.ContentResponse{}, s.callErr
}
func (s *hybridStubProvider) CallWithTools(context.Context, pconfig.ProviderOptionsType, []llms.MessageContent, []llms.Tool, streaming.Callback) (*llms.ContentResponse, error) {
	s.callCount++
	return &llms.ContentResponse{}, s.callErr
}

func TestHybridProviderRouting(t *testing.T) {
	primary := &hybridStubProvider{name: "gemini", model: "gemini-3.1-flash-lite", callResp: "from-gemini"}
	helper := &hybridStubProvider{name: "ollama", model: "qwen3:4b", callResp: "from-ollama"}
	hp := NewHybridProvider(primary, helper, ParseHelperAgentTypes(""))

	// Helper role routes to Ollama
	resp, err := hp.Call(context.Background(), pconfig.OptionsTypeSimple, "summarize")
	if err != nil || resp != "from-ollama" || helper.callCount != 1 || primary.callCount != 0 {
		t.Fatalf("expected simple -> ollama, got resp=%q err=%v helper=%d primary=%d", resp, err, helper.callCount, primary.callCount)
	}

	// Main role routes to Gemini
	resp, err = hp.Call(context.Background(), pconfig.OptionsTypePentester, "analyze")
	if err != nil || resp != "from-gemini" || primary.callCount != 1 || helper.callCount != 1 {
		t.Fatalf("expected pentester -> gemini, got resp=%q err=%v helper=%d primary=%d", resp, err, helper.callCount, primary.callCount)
	}

	// Helper failure falls back cleanly to Gemini
	helper.callErr = errors.New("connection refused")
	resp, err = hp.Call(context.Background(), pconfig.OptionsTypeEnricher, "enrich")
	if err != nil || resp != "from-gemini" || primary.callCount != 2 || helper.callCount != 2 {
		t.Fatalf("expected enricher failback -> gemini, got resp=%q err=%v helper=%d primary=%d", resp, err, helper.callCount, primary.callCount)
	}
}
