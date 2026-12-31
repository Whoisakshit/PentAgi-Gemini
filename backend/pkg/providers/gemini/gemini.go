package gemini

import (
	"context"
	"embed"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"pentagi/pkg/config"
	"pentagi/pkg/providers/pconfig"
	"pentagi/pkg/providers/provider"
	"pentagi/pkg/templates"

	"github.com/vxcontrol/langchaingo/httputil"
	"github.com/vxcontrol/langchaingo/llms"
	"github.com/vxcontrol/langchaingo/llms/googleai"
	"github.com/vxcontrol/langchaingo/llms/streaming"
	"golang.org/x/time/rate"
)

// geminiFreeTierRPM is Google's Gemini API free-tier requests-per-minute limit.
// We stay slightly under it (13 instead of 15) to leave headroom for clock drift
// and any other process sharing the same API key.
const geminiFreeTierRPM = 13

// rateLimitedTransport paces outgoing requests so the process never exceeds
// the configured requests-per-minute budget, instead of only reacting to
// HTTP 429 responses after the quota has already been exceeded.
type rateLimitedTransport struct {
	next    http.RoundTripper
	limiter *rate.Limiter
}

func newRateLimitedTransport(next http.RoundTripper, rpm int) *rateLimitedTransport {
	if rpm <= 0 {
		rpm = geminiFreeTierRPM
	}
	return &rateLimitedTransport{
		next:    next,
		limiter: rate.NewLimiter(rate.Every(time.Minute/time.Duration(rpm)), 1),
	}
}

func (t *rateLimitedTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if err := t.limiter.Wait(req.Context()); err != nil {
		return nil, err
	}
	return t.next.RoundTrip(req)
}

// defaultGeminiHTTPTimeout bounds every Gemini HTTP request (including body reads
// and rate-limiter waits) when HTTP_CLIENT_TIMEOUT is unset or <= 0.
const defaultGeminiHTTPTimeout = 60 * time.Second

//go:embed config.yml models.yml
var configFS embed.FS

const GeminiAgentModel = "gemini-3.1-flash-lite"

const defaultGeminiHost = "generativelanguage.googleapis.com"

const GeminiToolCallIDTemplate = "{r:8:x}"

func BuildProviderConfig(configData []byte) (*pconfig.ProviderConfig, error) {
	defaultOptions := []llms.CallOption{
		llms.WithModel(GeminiAgentModel),
		llms.WithTemperature(1.0),
		llms.WithN(1),
		llms.WithMaxTokens(4000),
	}

	providerConfig, err := pconfig.LoadConfigData(configData, defaultOptions)
	if err != nil {
		return nil, err
	}

	return providerConfig, nil
}

func DefaultProviderConfig() (*pconfig.ProviderConfig, error) {
	configData, err := configFS.ReadFile("config.yml")
	if err != nil {
		return nil, err
	}

	return BuildProviderConfig(configData)
}

// LoadProviderConfig loads a Gemini provider YAML config from configPath when set,
// falling back to the embedded config.yml when configPath is empty.
func LoadProviderConfig(configPath string) (*pconfig.ProviderConfig, error) {
	if configPath == "" {
		return DefaultProviderConfig()
	}

	configData, err := os.ReadFile(configPath)
	if err != nil {
		return nil, fmt.Errorf("failed to read Gemini config file %q: %w", configPath, err)
	}

	return BuildProviderConfig(configData)
}

func DefaultModels() (pconfig.ModelsConfig, error) {
	configData, err := configFS.ReadFile("models.yml")
	if err != nil {
		return nil, err
	}

	return pconfig.LoadModelsConfigData(configData)
}

type geminiProvider struct {
	llm            *googleai.GoogleAI
	models         pconfig.ModelsConfig
	providerName   provider.ProviderName
	providerConfig *pconfig.ProviderConfig
	fallbackModel  string
}

func New(
	cfg *config.Config,
	providerName provider.ProviderName,
	providerConfig *pconfig.ProviderConfig,
) (provider.Provider, error) {
	opts := []googleai.Option{
		googleai.WithRest(),
		googleai.WithAPIKey(cfg.GeminiAPIKey),
		googleai.WithDefaultModel(GeminiAgentModel),
	}

	if _, err := url.Parse(cfg.GeminiServerURL); err != nil {
		return nil, fmt.Errorf("failed to parse Gemini server URL: %w", err)
	}

	// Clone default transport with bounded header/idle timeouts so stalled or
	// half-open HTTP connections in Docker fail fast instead of hanging 60s+.
	baseTransport := http.DefaultTransport
	if dt, ok := http.DefaultTransport.(*http.Transport); ok {
		cloned := dt.Clone()
		cloned.ResponseHeaderTimeout = 30 * time.Second
		cloned.IdleConnTimeout = 30 * time.Second
		baseTransport = cloned
	}

	// always use custom transport to ensure API key injection and URL rewriting
	customTransport := &httputil.ApiKeyTransport{
		Transport: baseTransport,
		APIKey:    cfg.GeminiAPIKey,
		BaseURL:   cfg.GeminiServerURL,
		ProxyURL:  cfg.ProxyURL,
	}

	// throttle outbound requests to stay within the Gemini API rate limit
	// (defaults to the free-tier cap; override with GEMINI_RATE_LIMIT_RPM)
	rpm := geminiFreeTierRPM
	if cfg.GeminiRateLimitRPM > 0 {
		rpm = cfg.GeminiRateLimitRPM
	}
	rateLimited := newRateLimitedTransport(customTransport, rpm)

	httpTimeout := defaultGeminiHTTPTimeout
	if cfg.HTTPClientTimeout > 0 {
		httpTimeout = time.Duration(cfg.HTTPClientTimeout) * time.Second
	}

	opts = append(opts, googleai.WithHTTPClient(&http.Client{
		Transport: rateLimited,
		Timeout:   httpTimeout,
	}))

	models, err := DefaultModels()
	if err != nil {
		return nil, err
	}

	client, err := googleai.New(context.Background(), opts...)
	if err != nil {
		return nil, err
	}

	if providerConfig == nil {
		var cfgErr error
		providerConfig, cfgErr = LoadProviderConfig(cfg.GeminiConfigPath)
		if cfgErr != nil {
			return nil, cfgErr
		}
	}

	return &geminiProvider{
		llm:            client,
		models:         models,
		providerName:   providerName,
		providerConfig: providerConfig,
		fallbackModel:  strings.TrimSpace(cfg.GeminiFallbackModel),
	}, nil
}

func (p *geminiProvider) Type() provider.ProviderType {
	return provider.ProviderGemini
}

func (p *geminiProvider) Name() provider.ProviderName {
	return p.providerName
}

func (p *geminiProvider) GetRawConfig() []byte {
	return p.providerConfig.GetRawConfig()
}

func (p *geminiProvider) GetProviderConfig() *pconfig.ProviderConfig {
	return p.providerConfig
}

func (p *geminiProvider) GetPriceInfo(opt pconfig.ProviderOptionsType) *pconfig.PriceInfo {
	return p.providerConfig.GetPriceInfoForType(opt)
}

func (p *geminiProvider) GetModels() pconfig.ModelsConfig {
	return p.models
}

func (p *geminiProvider) Model(opt pconfig.ProviderOptionsType) string {
	model := GeminiAgentModel
	opts := llms.CallOptions{Model: &model}
	for _, option := range p.providerConfig.GetOptionsForType(opt) {
		option(&opts)
	}

	return opts.GetModel()
}

func (p *geminiProvider) ModelWithPrefix(opt pconfig.ProviderOptionsType) string {
	// Gemini provider doesn't need prefix support (passthrough mode in LiteLLM)
	return p.Model(opt)
}

func isRetryableGeminiError(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	for _, needle := range []string{"429", "resource_exhausted", "rate limit", "quota", "500", "502", "503", "504", "unavailable", "timeout", "deadline exceeded"} {
		if strings.Contains(msg, needle) {
			return true
		}
	}
	return false
}

func isDailyQuotaError(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "per day") ||
		strings.Contains(msg, "perday") ||
		strings.Contains(msg, "daily quota") ||
		strings.Contains(msg, "requests per day")
}

func (p *geminiProvider) shouldFallback(opt pconfig.ProviderOptionsType, err error) bool {
	if p.fallbackModel == "" || !isRetryableGeminiError(err) || isDailyQuotaError(err) {
		return false
	}
	return !strings.EqualFold(p.Model(opt), p.fallbackModel)
}

func (p *geminiProvider) Call(
	ctx context.Context,
	opt pconfig.ProviderOptionsType,
	prompt string,
) (string, error) {
	opts := p.providerConfig.GetOptionsForType(opt)
	resp, err := provider.WrapGenerateFromSinglePrompt(ctx, p, opt, p.llm, prompt, opts...)
	if err != nil && ctx.Err() == nil && p.shouldFallback(opt, err) {
		fallbackOpts := append(append([]llms.CallOption{}, opts...), llms.WithModel(p.fallbackModel))
		return provider.WrapGenerateFromSinglePrompt(ctx, p, opt, p.llm, prompt, fallbackOpts...)
	}
	return resp, err
}

func (p *geminiProvider) CallEx(
	ctx context.Context,
	opt pconfig.ProviderOptionsType,
	chain []llms.MessageContent,
	streamCb streaming.Callback,
) (*llms.ContentResponse, error) {
	baseOpts := append([]llms.CallOption{
		llms.WithStreamingFunc(streamCb),
	}, p.providerConfig.GetOptionsForType(opt)...)
	resp, err := provider.WrapGenerateContent(ctx, p, opt, p.llm.GenerateContent, chain, baseOpts...)
	if err != nil && ctx.Err() == nil && p.shouldFallback(opt, err) {
		fallbackOpts := append(append([]llms.CallOption{}, baseOpts...), llms.WithModel(p.fallbackModel))
		return provider.WrapGenerateContent(ctx, p, opt, p.llm.GenerateContent, chain, fallbackOpts...)
	}
	return resp, err
}

func (p *geminiProvider) CallWithTools(
	ctx context.Context,
	opt pconfig.ProviderOptionsType,
	chain []llms.MessageContent,
	tools []llms.Tool,
	streamCb streaming.Callback,
) (*llms.ContentResponse, error) {
	baseOpts := append([]llms.CallOption{
		llms.WithTools(tools),
		llms.WithStreamingFunc(streamCb),
	}, p.providerConfig.GetOptionsForType(opt)...)
	resp, err := provider.WrapGenerateContent(ctx, p, opt, p.llm.GenerateContent, chain, baseOpts...)
	if err != nil && ctx.Err() == nil && p.shouldFallback(opt, err) {
		fallbackOpts := append(append([]llms.CallOption{}, baseOpts...), llms.WithModel(p.fallbackModel))
		return provider.WrapGenerateContent(ctx, p, opt, p.llm.GenerateContent, chain, fallbackOpts...)
	}
	return resp, err
}

func (p *geminiProvider) GetUsage(info map[string]any) pconfig.CallUsage {
	return pconfig.NewCallUsage(info)
}

func (p *geminiProvider) GetToolCallIDTemplate(ctx context.Context, prompter templates.Prompter) (string, error) {
	// Return the known Gemini template directly to avoid burning 1-9 free-tier
	// API calls (and stalling createFlow) on startup probing.
	return GeminiToolCallIDTemplate, nil
}
