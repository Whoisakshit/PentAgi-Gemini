package scope

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"regexp"
	"strings"
)

var (
	ErrOutOfScope      = errors.New("target is outside the authorized scope")
	ErrBlockedScope    = errors.New("target is explicitly blocked by scope policy")
	ErrUnsafeScheme    = errors.New("URL scheme is not allowed by scope policy")
	ErrDNSResolution   = errors.New("resolved IP is blocked or outside authorized scope")
	ErrInvalidRedirect = errors.New("redirect destination violates scope policy")
)

var (
	// Matches URLs (including unsafe schemes and bracketed IPv6) even when quoted or flag-attached (-u=https://...).
	urlInCmdPattern = regexp.MustCompile(`(?i)\b(?:https?|ws|wss|ftp|sftp|file|gopher|dict|ldap|ldaps)://[^\s"'` + "`" + `<>,;)|&]+`)
	// Matches IPv4 literals.
	ipv4Pattern = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?\b`)
	// Matches bracketed IPv6 literals (e.g. [::1], [fd00:ec2::254]:8080) or standalone compressed IPv6 with at least 2 colons.
	bracketedIPv6Pattern = regexp.MustCompile(`\[([0-9a-fA-F:]+)(?:%[^\]]+)?\]`)
	// Matches Host header overrides (-H "Host: evil.com").
	hostHeaderPattern = regexp.MustCompile(`(?i)\bhost\s*:\s*([a-z0-9.\-:\[\]]+)`)
	// Matches common security-tool commands followed by flags/targets.
	networkToolSet = map[string]bool{
		"nmap": true, "masscan": true, "naabu": true, "nc": true, "ncat": true,
		"netcat": true, "socat": true, "ssh": true, "scp": true, "curl": true,
		"wget": true, "httpx": true, "katana": true, "nuclei": true, "nikto": true,
		"whatweb": true, "wafw00f": true, "sqlmap": true, "dalfox": true, "ffuf": true,
		"gobuster": true, "feroxbuster": true, "subfinder": true, "dnsx": true, "dig": true,
		"nslookup": true, "host": true, "testssl.sh": true, "sslscan": true, "kr": true,
		"gau": true, "waybackurls": true, "web-recon": true, "web-tls-check": true,
		"web-api-audit": true, "web-browser": true, "auth-diff": true, "tech-fuzz": true,
		"web-probes": true, "vuln-verify": true, "auth-session-audit": true, "deep-web-audit": true,
	}
	domainTokenPattern = regexp.MustCompile(`^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)+$`)
	// Bare unbracketed IPv6 token check.
	bareIPv6TokenPattern = regexp.MustCompile(`^[0-9a-fA-F:]{3,}(?:/\d{1,3})?$`)

	defaultMetadataCIDRs = []string{
		"169.254.169.254/32",
		"169.254.170.2/32",
		"fd00:ec2::254/128",
	}
	defaultPrivateCIDRs = []string{
		"10.0.0.0/8",
		"172.16.0.0/12",
		"192.168.0.0/16",
		"127.0.0.0/8",
		"169.254.0.0/16",
		"::1/128",
		"fc00::/7",
		"fe80::/10",
	}
	allowedURLSchemes = map[string]bool{
		"http":  true,
		"https": true,
		"ws":    true,
		"wss":   true,
	}
)

// IPResolver resolves a hostname to IP addresses. Swappable for deterministic unit tests.
type IPResolver func(ctx context.Context, host string) ([]net.IP, error)

// Policy enforces authorized target scope for security tool execution.
// When AllowedTargets is empty, only BlockedTargets (and optional BlockPrivate/BlockMetadata)
// are enforced, preserving backwards compatibility for existing workflows.
type Policy struct {
	AllowedTargets []string
	BlockedTargets []string
	BlockPrivate   bool
	BlockMetadata  bool
	ResolveDNS     bool
	resolver       IPResolver
}

// ParsePolicy constructs a Policy from comma-separated target lists.
func ParsePolicy(allowedCSV, blockedCSV string) *Policy {
	return &Policy{
		AllowedTargets: splitTargets(allowedCSV),
		BlockedTargets: splitTargets(blockedCSV),
	}
}

// PolicyFromEnv constructs a Policy from environment variables, including
// SCOPE_ALLOWED_TARGETS, SCOPE_BLOCKED_TARGETS, SCOPE_BLOCK_PRIVATE, and
// SCOPE_BLOCK_METADATA.
func PolicyFromEnv() *Policy {
	p := ParsePolicy(os.Getenv("SCOPE_ALLOWED_TARGETS"), os.Getenv("SCOPE_BLOCKED_TARGETS"))
	p.BlockPrivate = isEnvTrue("SCOPE_BLOCK_PRIVATE")
	p.BlockMetadata = isEnvTrue("SCOPE_BLOCK_METADATA")
	p.ResolveDNS = isEnvTrue("SCOPE_RESOLVE_DNS")
	return p
}

// IsActive reports whether the policy enforces any rule.
func (p *Policy) IsActive() bool {
	if p == nil {
		return false
	}
	return len(p.AllowedTargets) > 0 || len(p.BlockedTargets) > 0 || p.BlockPrivate || p.BlockMetadata
}

func isEnvTrue(key string) bool {
	v := strings.TrimSpace(strings.ToLower(os.Getenv(key)))
	return v == "1" || v == "true" || v == "yes"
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

// CheckTarget validates a single hostname, IPv4, IPv6, or URL against the policy.
func (p *Policy) CheckTarget(raw string) error {
	if p == nil {
		return nil
	}
	rawTrim := strings.TrimSpace(raw)
	if rawTrim == "" {
		return nil
	}
	if strings.Contains(rawTrim, "://") {
		if u, err := url.Parse(rawTrim); err == nil && u.Scheme != "" {
			if !allowedURLSchemes[strings.ToLower(u.Scheme)] {
				return fmt.Errorf("%w: %s", ErrUnsafeScheme, u.Scheme)
			}
		}
	}

	host := normalizeHost(rawTrim)
	if host == "" {
		return nil
	}

	if err := p.checkIPRestrictions(host); err != nil {
		return err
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

// CheckTargetWithDNS validates the target hostname/IP AND resolves its DNS records
// to prevent DNS-rebinding or hostname-based bypasses of blocked/private IP ranges.
func (p *Policy) CheckTargetWithDNS(ctx context.Context, raw string) error {
	if p == nil {
		return nil
	}
	if err := p.CheckTarget(raw); err != nil {
		return err
	}
	host := normalizeHost(raw)
	if host == "" || net.ParseIP(host) != nil {
		return nil
	}
	if !p.ResolveDNS && !p.BlockMetadata && !p.BlockPrivate && !p.hasCIDRBlock() {
		return nil
	}

	resolver := p.resolver
	if resolver == nil {
		resolver = func(ctx context.Context, h string) ([]net.IP, error) {
			addrs, err := net.DefaultResolver.LookupIPAddr(ctx, h)
			if err != nil {
				return nil, err
			}
			ips := make([]net.IP, 0, len(addrs))
			for _, a := range addrs {
				ips = append(ips, a.IP)
			}
			return ips, nil
		}
	}

	ips, err := resolver(ctx, host)
	if err != nil {
		// Do not break offline/lab hostnames when AllowedTargets explicitly matches,
		// unless ResolveDNS is strictly forced.
		if p.ResolveDNS {
			return fmt.Errorf("%w: DNS lookup failed for %s: %v", ErrDNSResolution, host, err)
		}
		return nil
	}
	for _, ip := range ips {
		ipStr := ip.String()
		if err := p.checkIPRestrictions(ipStr); err != nil {
			return fmt.Errorf("%w: %s resolved to %s (%v)", ErrDNSResolution, host, ipStr, err)
		}
		for _, blocked := range p.BlockedTargets {
			if matchesPattern(ipStr, blocked) {
				return fmt.Errorf("%w: %s resolved to blocked IP %s", ErrBlockedScope, host, ipStr)
			}
		}
	}
	return nil
}

// CheckRedirect validates a redirect hop URL (resolving relative locations against prev).
func (p *Policy) CheckRedirect(ctx context.Context, prev *url.URL, location string) error {
	if !p.IsActive() {
		return nil
	}
	next, err := url.Parse(strings.TrimSpace(location))
	if err != nil {
		return fmt.Errorf("%w: invalid redirect URL %q", ErrInvalidRedirect, location)
	}
	if prev != nil {
		next = prev.ResolveReference(next)
	}
	if err := p.CheckTargetWithDNS(ctx, next.String()); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidRedirect, err)
	}
	return nil
}

func (p *Policy) hasCIDRBlock() bool {
	for _, b := range p.BlockedTargets {
		if strings.Contains(b, "/") {
			return true
		}
	}
	return false
}

func (p *Policy) checkIPRestrictions(host string) error {
	ip := net.ParseIP(host)
	if ip == nil {
		return nil
	}
	if p.BlockMetadata {
		for _, cidr := range defaultMetadataCIDRs {
			if _, ipNet, err := net.ParseCIDR(cidr); err == nil && ipNet.Contains(ip) {
				return fmt.Errorf("%w: cloud metadata address %s", ErrBlockedScope, host)
			}
		}
	}
	if p.BlockPrivate {
		for _, cidr := range defaultPrivateCIDRs {
			if _, ipNet, err := net.ParseCIDR(cidr); err == nil && ipNet.Contains(ip) {
				return fmt.Errorf("%w: private/loopback address %s", ErrBlockedScope, host)
			}
		}
	}
	return nil
}

// CheckCommand inspects URLs (including quoted or flag-attached URLs), IPv4/IPv6
// literals, Host header overrides, and bare domain targets passed to common
// network/security tools inside a shell command string.
func (p *Policy) CheckCommand(cmd string) error {
	if !p.IsActive() {
		return nil
	}

	// 1. Check all explicit URLs regardless of quoting, semicolons, pipes, or -u=... syntax.
	for _, rawURL := range urlInCmdPattern.FindAllString(cmd, -1) {
		cleaned := strings.TrimRight(rawURL, `"'.,;:)`)
		if err := p.CheckTarget(cleaned); err != nil {
			return err
		}
	}

	// 2. Check IPv4 literals (and CIDRs).
	for _, ipToken := range ipv4Pattern.FindAllString(cmd, -1) {
		host := strings.SplitN(ipToken, "/", 2)[0]
		if net.ParseIP(host) != nil {
			if err := p.CheckTarget(host); err != nil {
				return err
			}
		}
	}

	// 3. Check bracketed IPv6 literals.
	for _, m := range bracketedIPv6Pattern.FindAllStringSubmatch(cmd, -1) {
		if len(m) == 2 && net.ParseIP(m[1]) != nil {
			if err := p.CheckTarget(m[1]); err != nil {
				return err
			}
		}
	}

	// 4. Check Host header overrides (-H "Host: target.example").
	for _, m := range hostHeaderPattern.FindAllStringSubmatch(cmd, -1) {
		if len(m) == 2 {
			h := strings.Trim(m[1], `"'`)
			if err := p.CheckTarget(h); err != nil {
				return err
			}
		}
	}

	// 5. Split chained shell segments and check standalone IPv6 / bare domains for known network tools.
	for _, seg := range splitShellSegments(cmd) {
		tokens := tokenizeShell(seg)
		if len(tokens) == 0 {
			continue
		}
		toolName := baseToolName(tokens)
		checkDomains := networkToolSet[toolName]
		for i, tok := range tokens {
			if tok == "" || strings.HasPrefix(tok, "-") && !strings.Contains(tok, "=") {
				continue
			}
			val := tok
			if strings.HasPrefix(tok, "-") {
				parts := strings.SplitN(tok, "=", 2)
				if len(parts) != 2 {
					continue
				}
				val = parts[1]
			}
			val = strings.Trim(val, `"'(),;`)
			if i == 0 || val == "" || strings.Contains(val, "://") {
				continue
			}
			// Standalone unbracketed IPv6 (e.g. ping6 fd00:ec2::254, nmap ::1).
			if strings.Count(val, ":") >= 2 && bareIPv6TokenPattern.MatchString(val) {
				host := strings.SplitN(val, "/", 2)[0]
				if net.ParseIP(host) != nil {
					if err := p.CheckTarget(host); err != nil {
						return err
					}
				}
				continue
			}
			if !checkDomains {
				continue
			}
			// Skip local file paths / extensions that aren't hostnames.
			if strings.Contains(val, "/") || isLikelyFilename(val) {
				continue
			}
			host := normalizeHost(val)
			if domainTokenPattern.MatchString(host) {
				if err := p.CheckTarget(host); err != nil {
					return err
				}
			}
		}
	}

	return nil
}

func splitShellSegments(cmd string) []string {
	replacer := strings.NewReplacer("&&", "\n", "||", "\n", ";", "\n", "|", "\n", "$(", "\n", "`", "\n")
	return strings.Split(replacer.Replace(cmd), "\n")
}

func tokenizeShell(seg string) []string {
	var tokens []string
	var cur strings.Builder
	var quote byte
	for i := 0; i < len(seg); i++ {
		c := seg[i]
		if quote != 0 {
			if c == quote {
				quote = 0
			} else {
				cur.WriteByte(c)
			}
			continue
		}
		if c == '\'' || c == '"' {
			quote = c
			continue
		}
		if c == ' ' || c == '\t' || c == '\r' {
			if cur.Len() > 0 {
				tokens = append(tokens, cur.String())
				cur.Reset()
			}
			continue
		}
		cur.WriteByte(c)
	}
	if cur.Len() > 0 {
		tokens = append(tokens, cur.String())
	}
	return tokens
}

func baseToolName(tokens []string) string {
	for _, tok := range tokens {
		if strings.Contains(tok, "=") && !strings.HasPrefix(tok, "-") {
			continue
		}
		if tok == "sudo" || tok == "timeout" || tok == "env" || tok == "python3" || tok == "bash" || tok == "sh" {
			continue
		}
		if _, err := fmt.Sscanf(tok, "%d", new(int)); err == nil {
			continue
		}
		if idx := strings.LastIndexByte(tok, '/'); idx >= 0 {
			return strings.ToLower(tok[idx+1:])
		}
		return strings.ToLower(tok)
	}
	return ""
}

func isLikelyFilename(s string) bool {
	lower := strings.ToLower(s)
	for _, ext := range []string{".txt", ".json", ".jsonl", ".xml", ".csv", ".yaml", ".yml", ".py", ".sh", ".go", ".js", ".ts", ".html", ".md", ".log", ".out", ".png", ".jpg", ".pdf", ".zip", ".tar", ".gz", ".kite", ".conf", ".ini", ".env", ".db", ".sqlite", ".pcap"} {
		if strings.HasSuffix(lower, ext) {
			return true
		}
	}
	return false
}

func normalizeHost(raw string) string {
	raw = strings.TrimSpace(strings.ToLower(raw))
	if raw == "" {
		return ""
	}
	if strings.Contains(raw, "://") {
		if u, err := url.Parse(raw); err == nil && u.Hostname() != "" {
			return strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
		}
	}
	// Bracketed IPv6 without scheme: [::1] or [::1]:8080
	if strings.HasPrefix(raw, "[") {
		if h, _, err := net.SplitHostPort(raw); err == nil {
			return strings.ToLower(h)
		}
		if strings.HasSuffix(raw, "]") {
			return strings.TrimSuffix(strings.TrimPrefix(raw, "["), "]")
		}
	}
	// Raw IPv6 without brackets.
	if net.ParseIP(raw) != nil {
		return strings.ToLower(raw)
	}
	if h, _, err := net.SplitHostPort(raw); err == nil {
		return strings.TrimSuffix(strings.ToLower(h), ".")
	}
	if idx := strings.IndexByte(raw, '/'); idx > 0 {
		raw = raw[:idx]
	}
	return strings.TrimSuffix(raw, ".")
}

func matchesPattern(host, pattern string) bool {
	pattern = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(pattern)), ".")
	host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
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
