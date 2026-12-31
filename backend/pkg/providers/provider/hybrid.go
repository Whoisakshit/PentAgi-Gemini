package provider

import (
	"context"
	"strings"

	"pentagi/pkg/providers/pconfig"
	"pentagi/pkg/templates"

	"github.com/sirupsen/logrus"
	"github.com/vxcontrol/langchaingo/llms"
	"github.com/vxcontrol/langchaingo/llms/streaming"
)

// HybridProvider routes selected lightweight agent roles (e.g. simple, enricher,
// reflector, installer) to a local/helper Provider while keeping primary roles
// on the main Provider. If the helper errors, calls automatically fail back to
// primary so assessments stay resilient when the local server is offline.
type HybridProvider struct {
	primary    Provider
	helper     Provider
	helperOpts map[pconfig.ProviderOptionsType]bool
}

// ParseHelperAgentTypes converts a comma-separated list of agent types into a
// validated slice. Empty input returns the default lightweight helper roles.
func ParseHelperAgentTypes(raw string) []pconfig.ProviderOptionsType {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return []pconfig.ProviderOptionsType{
			pconfig.OptionsTypeSimple,
			pconfig.OptionsTypeEnricher,
			pconfig.OptionsTypeReflector,
			pconfig.OptionsTypeInstaller,
		}
	}
	var out []pconfig.ProviderOptionsType
	seen := make(map[pconfig.ProviderOptionsType]bool)
	for _, part := range strings.Split(raw, ",") {
		tok := pconfig.ProviderOptionsType(strings.ToLower(strings.TrimSpace(part)))
		if tok == "" || seen[tok] {
			continue
		}
		for _, valid := range pconfig.AllAgentTypes {
			if tok == valid {
				seen[tok] = true
				out = append(out, tok)
				break
			}
		}
	}
	return out
}

// NewHybridProvider wraps primary and routes helperOpts to helper first.
func NewHybridProvider(primary, helper Provider, helperOpts []pconfig.ProviderOptionsType) Provider {
	if helper == nil || len(helperOpts) == 0 {
		return primary
	}
	optMap := make(map[pconfig.ProviderOptionsType]bool, len(helperOpts))
	for _, o := range helperOpts {
		optMap[o] = true
	}
	return &HybridProvider{
		primary:    primary,
		helper:     helper,
		helperOpts: optMap,
	}
}

func (h *HybridProvider) useHelper(opt pconfig.ProviderOptionsType) bool {
	return h.helperOpts[opt]
}

func (h *HybridProvider) Type() ProviderType {
	return h.primary.Type()
}

func (h *HybridProvider) Name() ProviderName {
	return h.primary.Name()
}

func (h *HybridProvider) Model(opt pconfig.ProviderOptionsType) string {
	if h.useHelper(opt) {
		return h.helper.Model(opt)
	}
	return h.primary.Model(opt)
}

func (h *HybridProvider) ModelWithPrefix(opt pconfig.ProviderOptionsType) string {
	if h.useHelper(opt) {
		return h.helper.ModelWithPrefix(opt)
	}
	return h.primary.ModelWithPrefix(opt)
}

func (h *HybridProvider) GetUsage(info map[string]any) pconfig.CallUsage {
	return h.primary.GetUsage(info)
}

func (h *HybridProvider) GetRawConfig() []byte {
	return h.primary.GetRawConfig()
}

func (h *HybridProvider) GetProviderConfig() *pconfig.ProviderConfig {
	return h.primary.GetProviderConfig()
}

func (h *HybridProvider) GetPriceInfo(opt pconfig.ProviderOptionsType) *pconfig.PriceInfo {
	if h.useHelper(opt) {
		return h.helper.GetPriceInfo(opt)
	}
	return h.primary.GetPriceInfo(opt)
}

func (h *HybridProvider) GetModels() pconfig.ModelsConfig {
	return h.primary.GetModels()
}

func (h *HybridProvider) GetToolCallIDTemplate(ctx context.Context, prompter templates.Prompter) (string, error) {
	return h.primary.GetToolCallIDTemplate(ctx, prompter)
}

func (h *HybridProvider) Call(ctx context.Context, opt pconfig.ProviderOptionsType, prompt string) (string, error) {
	if h.useHelper(opt) {
		logrus.WithFields(logrus.Fields{
			"agent_type": opt,
			"provider":   h.helper.Name(),
			"model":      h.helper.Model(opt),
		}).Info("routing helper Call to local provider")
		resp, err := h.helper.Call(ctx, opt, prompt)
		if err == nil {
			return resp, nil
		}
		if ctx.Err() != nil {
			return "", err
		}
		logrus.WithError(err).WithField("agent_type", opt).Warn("helper provider Call failed; falling back to primary")
	}
	return h.primary.Call(ctx, opt, prompt)
}

func (h *HybridProvider) CallEx(
	ctx context.Context,
	opt pconfig.ProviderOptionsType,
	chain []llms.MessageContent,
	streamCb streaming.Callback,
) (*llms.ContentResponse, error) {
	if h.useHelper(opt) {
		logrus.WithFields(logrus.Fields{
			"agent_type": opt,
			"provider":   h.helper.Name(),
			"model":      h.helper.Model(opt),
		}).Info("routing helper CallEx to local provider")
		resp, err := h.helper.CallEx(ctx, opt, chain, streamCb)
		if err == nil {
			return resp, nil
		}
		if ctx.Err() != nil {
			return nil, err
		}
		logrus.WithError(err).WithField("agent_type", opt).Warn("helper provider CallEx failed; falling back to primary")
	}
	return h.primary.CallEx(ctx, opt, chain, streamCb)
}

func (h *HybridProvider) CallWithTools(
	ctx context.Context,
	opt pconfig.ProviderOptionsType,
	chain []llms.MessageContent,
	tools []llms.Tool,
	streamCb streaming.Callback,
) (*llms.ContentResponse, error) {
	if h.useHelper(opt) {
		logrus.WithFields(logrus.Fields{
			"agent_type": opt,
			"provider":   h.helper.Name(),
			"model":      h.helper.Model(opt),
		}).Info("routing helper CallWithTools to local provider")
		resp, err := h.helper.CallWithTools(ctx, opt, chain, tools, streamCb)
		if err == nil {
			return resp, nil
		}
		if ctx.Err() != nil {
			return nil, err
		}
		logrus.WithError(err).WithField("agent_type", opt).Warn("helper provider CallWithTools failed; falling back to primary")
	}
	return h.primary.CallWithTools(ctx, opt, chain, tools, streamCb)
}
