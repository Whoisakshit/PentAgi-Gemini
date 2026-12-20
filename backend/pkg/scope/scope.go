package scope

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strings"
)

var (
	ErrOutOfScope   = errors.New("target is outside the authorized scope")
	ErrBlockedScope = errors.New("target is explicitly blocked by scope policy")
)

var ipv4Pattern = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)

// Policy enforces authorized target scope for security tool execution.
// When AllowedTargets is empty, only BlockedTargets are enforced (preserving
// backwards compatibility for existing workflows).
type Policy struct {
	AllowedTargets []string
	BlockedTargets []string
}

// ParsePolicy constructs a Policy from comma-separated target lists.
func ParsePolicy(allowedCSV, blockedCSV string) *Policy {
	return &Policy{
		AllowedTargets: splitTargets(allowedCSV),
		BlockedTargets: splitTargets(blockedCSV),
	}
}

func splitTargets(csv string) []string {
	if strings.TrimSpace(csv) == "" {
		return nil
	}
	parts := strings.Split(csv, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(strings.ToLower(p))
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

// CheckTarget validates a single hostname, IP, or URL against the policy.
func (p *Policy) CheckTarget(raw string) error {
	if p == nil {
		return nil
	}
	host := normalizeHost(raw)
	if host == "" {
		return nil
	}

	for _, blocked := range p.BlockedTargets {
		if matchesPattern(host, blocked) {
			return fmt.Errorf("%w: %s", ErrBlockedScope, host)
		}
	}

	if len(p.AllowedTargets) == 0 {
		return nil
	}

	for _, allowed := range p.AllowedTargets {
		if matchesPattern(host, allowed) {
			return nil
		}
	}

	return fmt.Errorf("%w: %s", ErrOutOfScope, host)
}

// CheckCommand inspects URLs and IPv4 addresses inside a shell command string
// against the policy.
func (p *Policy) CheckCommand(cmd string) error {
	if p == nil || (len(p.AllowedTargets) == 0 && len(p.BlockedTargets) == 0) {
		return nil
	}

	for _, tok := range strings.Fields(cmd) {
		if strings.HasPrefix(tok, "http://") || strings.HasPrefix(tok, "https://") {
			if err := p.CheckTarget(tok); err != nil {
				return err
			}
		}
	}

	for _, ip := range ipv4Pattern.FindAllString(cmd, -1) {
		if err := p.CheckTarget(ip); err != nil {
			return err
		}
	}

	return nil
}

func normalizeHost(raw string) string {
	raw = strings.TrimSpace(strings.ToLower(raw))
	if raw == "" {
		return ""
	}
	if strings.Contains(raw, "://") {
		if u, err := url.Parse(raw); err == nil && u.Hostname() != "" {
			return strings.ToLower(u.Hostname())
		}
	}
	if h, _, err := net.SplitHostPort(raw); err == nil {
		return strings.ToLower(h)
	}
	return strings.TrimSuffix(raw, ".")
}

func matchesPattern(host, pattern string) bool {
	if host == pattern {
		return true
	}
	if strings.HasPrefix(pattern, "*.") {
		suffix := strings.TrimPrefix(pattern, "*") // ".example.com"
		base := strings.TrimPrefix(pattern, "*.")
		return host == base || strings.HasSuffix(host, suffix)
	}
	if _, ipNet, err := net.ParseCIDR(pattern); err == nil {
		if ip := net.ParseIP(host); ip != nil {
			return ipNet.Contains(ip)
		}
	}
	return false
}
