package provider

import (
	"context"
	"strings"

	"pentagi/pkg/providers/pconfig"
	"pentagi/pkg/templates"

	"github.com/vxcontrol/langchaingo/llms"
	"github.com/vxcontrol/langchaingo/llms/streaming"
)

// FallbackProvider wraps a primary Provider and automatically fails over to a
// secondary Provider when a transient/quota error occurs.
type FallbackProvider struct {
	primary  Provider
	fallback Provider
}

// NewFallbackProvider returns primary directly if fallback is nil, or a
// FallbackProvider wrapping both.
func NewFallbackProvider(primary, fallback Provider) Provider {
	if fallback == nil {
		return primary
	}
	return &FallbackProvider{
		primary:  primary,
		fallback: fallback,
	}
}

func (f *FallbackProvider) Type() ProviderType {
	return f.primary.Type()
}

func (f *FallbackProvider) Name() ProviderName {
	return f.primary.Name()
}

func (f *FallbackProvider) Model(opt pconfig.ProviderOptionsType) string {
	return f.primary.Model(opt)
}

func (f *FallbackProvider) ModelWithPrefix(opt pconfig.ProviderOptionsType) string {
	return f.primary.ModelWithPrefix(opt)
}

func (f *FallbackProvider) GetUsage(info map[string]any) pconfig.CallUsage {
	return f.primary.GetUsage(info)
}

func (f *FallbackProvider) GetRawConfig() []byte {
	return f.primary.GetRawConfig()
}

func (f *FallbackProvider) GetProviderConfig() *pconfig.ProviderConfig {
	return f.primary.GetProviderConfig()
}

func (f *FallbackProvider) GetPriceInfo(opt pconfig.ProviderOptionsType) *pconfig.PriceInfo {
	return f.primary.GetPriceInfo(opt)
}

func (f *FallbackProvider) GetModels() pconfig.ModelsConfig {
	return f.primary.GetModels()
}

func (f *FallbackProvider) GetToolCallIDTemplate(ctx context.Context, prompter templates.Prompter) (string, error) {
	return f.primary.GetToolCallIDTemplate(ctx, prompter)
}

func (f *FallbackProvider) Call(ctx context.Context, opt pconfig.ProviderOptionsType, prompt string) (string, error) {
	resp, err := f.primary.Call(ctx, opt, prompt)
	if err != nil && ctx.Err() == nil && IsTransientError(err) {
		return f.fallback.Call(ctx, opt, prompt)
	}
	return resp, err
}

func (f *FallbackProvider) CallEx(
	ctx context.Context,
	opt pconfig.ProviderOptionsType,
	chain []llms.MessageContent,
	streamCb streaming.Callback,
) (*llms.ContentResponse, error) {
	resp, err := f.primary.CallEx(ctx, opt, chain, streamCb)
	if err != nil && ctx.Err() == nil && IsTransientError(err) {
		return f.fallback.CallEx(ctx, opt, chain, streamCb)
	}
	return resp, err
}

func (f *FallbackProvider) CallWithTools(
	ctx context.Context,
	opt pconfig.ProviderOptionsType,
	chain []llms.MessageContent,
	tools []llms.Tool,
	streamCb streaming.Callback,
) (*llms.ContentResponse, error) {
	resp, err := f.primary.CallWithTools(ctx, opt, chain, tools, streamCb)
	if err != nil && ctx.Err() == nil && IsTransientError(err) {
		return f.fallback.CallWithTools(ctx, opt, chain, tools, streamCb)
	}
	return resp, err
}

// IsTransientError reports whether err is a rate-limit, quota, timeout, or 5xx error
// suitable for cross-provider fallback.
func IsTransientError(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	for _, needle := range []string{
		"429", "resource_exhausted", "rate limit", "quota",
		"500", "502", "503", "504", "unavailable", "timeout", "deadline exceeded",
	} {
		if strings.Contains(msg, needle) {
			return true
		}
	}
	return false
}
