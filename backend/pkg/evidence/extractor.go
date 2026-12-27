package evidence

import (
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var (
	nmapReportHostRe = regexp.MustCompile(`^Nmap scan report for\s+(?:\S+\s+\(([^)]+)\)|(\S+))`)
	nmapPortLineRe   = regexp.MustCompile(`^(\d+)/(tcp|udp)\s+open\s+(\S+)`)
	nucleiFindingRe  = regexp.MustCompile(`^\[([^\]]+)\]\s+\[([^\]]+)\]\s+\[([^\]]+)\]\s+(\S+)(?:\s+(.*))?$`)
	dalfoxFindingRe  = regexp.MustCompile(`^\[(V|POC)\]\[[^\]]*\]\[([^\]]+)\]\s+(\S+)(?:\s+(.*))?$`)
	authDiffRe       = regexp.MustCompile(`^\[(UNAUTH_ACCESS|IDOR_CANDIDATE)\]\s+(\S+)\s+\|\s+(.*)$`)
	webProbeRe       = regexp.MustCompile(`^\[(CORS_MISCONFIG|GRAPHQL_EXPOSED|RACE_CANDIDATE)\]\s+(\S+)\s+\|\s+(.*)$`)
	techHitRe        = regexp.MustCompile(`^\[TECH_HIT\]\s+(\S+)\s+\((\d+)\)`)
	tlsIssueRe       = regexp.MustCompile(`^\[TLS_ISSUE\]\s+(\S+)\s+\|\s+(.*)$`)
	trufflehogRe     = regexp.MustCompile(`^\[TRUFFLEHOG\]\s+([^|]+)\|\s+(.*)$`)
	niktoFindingRe   = regexp.MustCompile(`^\+\s+(/(?:\S*)|OSVDB-\d+.*|Server:.*|Uncommon header.*|Cookie.*|X-Frame-Options.*|Retrieved.*)`)
	naabuLineRe      = regexp.MustCompile(`^([a-zA-Z0-9.-]+):(\d{1,5})$`)
)

// DefaultStore returns a Store backed by $DATA_DIR/evidence (default ./data/evidence).
func DefaultStore() *Store {
	dataDir := strings.TrimSpace(os.Getenv("DATA_DIR"))
	if dataDir == "" {
		dataDir = "./data"
	}
	return NewStore(filepath.Join(dataDir, "evidence"))
}

// ParseNmapText extracts open ports/services from standard Nmap text output.
func ParseNmapText(output string) []DiscoveredAsset {
	var assets []DiscoveredAsset
	currentHost := ""

	for _, rawLine := range strings.Split(output, "\n") {
		line := strings.TrimSpace(rawLine)
		if m := nmapReportHostRe.FindStringSubmatch(line); len(m) == 3 {
			if m[1] != "" {
				currentHost = m[1]
			} else {
				currentHost = m[2]
			}
			continue
		}
		if currentHost == "" {
			continue
		}
		if m := nmapPortLineRe.FindStringSubmatch(line); len(m) == 4 {
			portNum, err := strconv.Atoi(m[1])
			if err != nil {
				continue
			}
			assets = append(assets, DiscoveredAsset{
				Host:     currentHost,
				Port:     portNum,
				Protocol: m[2],
				Service:  m[3],
				State:    "open",
			})
		}
	}
	return assets
}

// ParseNucleiText extracts findings from standard Nuclei CLI lines:
//   [template-id] [protocol] [severity] target [extra]
// or
//   [severity] [template-id] [protocol] target [extra]
func ParseNucleiText(output string, now time.Time) []Finding {
	var findings []Finding
	for _, rawLine := range strings.Split(output, "\n") {
		line := stripANSI(strings.TrimSpace(rawLine))
		m := nucleiFindingRe.FindStringSubmatch(line)
		if len(m) < 5 {
			continue
		}

		sev := parseSeverityOrEmpty(m[3])
		templateID := m[1]
		if sev == "" {
			sev = parseSeverityOrEmpty(m[1])
			templateID = m[2]
		}
		if sev == "" {
			continue
		}

		target := m[4]
		extra := strings.TrimSpace(m[5])
		findings = append(findings, Finding{
			ID:             fmt.Sprintf("nuclei-%s-%d", sanitizeID(templateID), len(findings)+1),
			Title:          fmt.Sprintf("Nuclei: %s", templateID),
			Severity:       sev,
			Status:         StatusNeedsReview,
			AffectedTarget: target,
			Description:    fmt.Sprintf("Detected by nuclei template %s%s", templateID, formatExtra(extra)),
			Evidence: []EvidenceItem{
				{
					Type:      "scanner_output",
					Source:    "nuclei",
					Summary:   line,
					Timestamp: now,
				},
			},
			CreatedAt: now,
		})
	}
	return findings
}

func formatExtra(extra string) string {
	if extra == "" {
		return ""
	}
	return " (" + extra + ")"
}

func parseSeverityOrEmpty(s string) Severity {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical":
		return SeverityCritical
	case "high":
		return SeverityHigh
	case "medium":
		return SeverityMedium
	case "low":
		return SeverityLow
	case "info":
		return SeverityInfo
	default:
		return ""
	}
}

var ansiEscapeRe = regexp.MustCompile(`\x1b\[[0-9;]*m`)

func stripANSI(s string) string {
	return ansiEscapeRe.ReplaceAllString(s, "")
}

func sanitizeID(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(s) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' {
			b.WriteRune(r)
		}
	}
	if b.Len() == 0 {
		return "finding"
	}
	return b.String()
}

// ParseHttpxJSONL extracts discovered web services from `httpx -jsonl` output lines.
func ParseHttpxJSONL(output string) []DiscoveredAsset {
	type httpxRecord struct {
		URL        string   `json:"url"`
		Host       string   `json:"host"`
		Port       string   `json:"port"`
		Scheme     string   `json:"scheme"`
		WebServer  string   `json:"webserver"`
		Title      string   `json:"title"`
		Tech       []string `json:"tech"`
		StatusCode int      `json:"status_code"`
	}

	var assets []DiscoveredAsset
	for _, rawLine := range strings.Split(output, "\n") {
		line := strings.TrimSpace(rawLine)
		if !strings.HasPrefix(line, "{") || !strings.HasSuffix(line, "}") {
			continue
		}
		var rec httpxRecord
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			continue
		}
		host := rec.Host
		if host == "" && rec.URL != "" {
			if u, err := url.Parse(rec.URL); err == nil {
				host = u.Hostname()
			}
		}
		if host == "" {
			continue
		}

		portNum, _ := strconv.Atoi(rec.Port)
		if portNum == 0 {
			switch strings.ToLower(rec.Scheme) {
			case "https":
				portNum = 443
			case "http":
				portNum = 80
			}
		}

		service := rec.Scheme
		if rec.WebServer != "" {
			service = rec.WebServer
		}
		if len(rec.Tech) > 0 {
			service = strings.TrimSpace(service + " [" + strings.Join(rec.Tech, ", ") + "]")
		}
		state := "open"
		if rec.StatusCode > 0 {
			state = fmt.Sprintf("http %d", rec.StatusCode)
		}

		assets = append(assets, DiscoveredAsset{
			Host:     host,
			Port:     portNum,
			Protocol: "tcp",
			Service:  service,
			State:    state,
		})
	}
	return assets
}

// ParseDalfoxText extracts XSS findings from `dalfox` CLI output lines.
func ParseDalfoxText(output string, now time.Time) []Finding {
	var findings []Finding
	for _, rawLine := range strings.Split(output, "\n") {
		line := stripANSI(strings.TrimSpace(rawLine))
		m := dalfoxFindingRe.FindStringSubmatch(line)
		if len(m) < 4 {
			continue
		}
		kind := m[1]
		vector := m[2]
		target := m[3]

		sev := SeverityMedium
		status := StatusNeedsReview
		if kind == "V" {
			sev = SeverityHigh
			status = StatusConfirmed
		}

		findings = append(findings, Finding{
			ID:             fmt.Sprintf("dalfox-%d", len(findings)+1),
			Title:          fmt.Sprintf("XSS (%s)", vector),
			Severity:       sev,
			Status:         status,
			AffectedTarget: target,
			Description:    fmt.Sprintf("Detected by dalfox (%s vector).", vector),
			Remediation:    "Apply context-aware output encoding and strict Content-Security-Policy.",
			Evidence: []EvidenceItem{
				{
					Type:      "xss_poc",
					Source:    "dalfox",
					Summary:   line,
					Timestamp: now,
				},
			},
			CreatedAt: now,
		})
	}
	return findings
}

// ParseAuthDiffText extracts broken access control / IDOR candidates from `auth-diff` output.
func ParseAuthDiffText(output string, now time.Time) []Finding {
	var findings []Finding
	for _, rawLine := range strings.Split(output, "\n") {
		line := stripANSI(strings.TrimSpace(rawLine))
		m := authDiffRe.FindStringSubmatch(line)
		if len(m) != 4 {
			continue
		}
		kind, target, details := m[1], m[2], m[3]
		title := "Potential Broken Access Control (Unauthenticated Access)"
		if kind == "IDOR_CANDIDATE" {
			title = "Potential Cross-User IDOR / BOLA"
		}
		findings = append(findings, Finding{
			ID:             fmt.Sprintf("authdiff-%d", len(findings)+1),
			Title:          title,
			Severity:       SeverityHigh,
			Status:         StatusNeedsReview,
			AffectedTarget: target,
			Description:    fmt.Sprintf("auth-diff flagged %s (%s).", kind, details),
			Remediation:    "Enforce server-side authentication and object-level ownership checks.",
			Evidence: []EvidenceItem{
				{
					Type:      "access_control_diff",
					Source:    "auth-diff",
					Summary:   line,
					Timestamp: now,
				},
			},
			CreatedAt: now,
		})
	}
	return findings
}

// ParseNaabuText extracts host:port lines produced by `naabu -silent`.
func ParseNaabuText(output string) []DiscoveredAsset {
	var assets []DiscoveredAsset
	for _, rawLine := range strings.Split(output, "\n") {
		line := strings.TrimSpace(rawLine)
		m := naabuLineRe.FindStringSubmatch(line)
		if len(m) != 3 {
			continue
		}
		portNum, err := strconv.Atoi(m[2])
		if err != nil || portNum <= 0 || portNum > 65535 {
			continue
		}
		assets = append(assets, DiscoveredAsset{
			Host:     m[1],
			Port:     portNum,
			Protocol: "tcp",
			State:    "open",
		})
	}
	return assets
}

// ParseWebProbesText extracts findings from `web-probes` (CORS, GraphQL, race checks).
func ParseWebProbesText(output string, now time.Time) []Finding {
	var findings []Finding
	for _, rawLine := range strings.Split(output, "\n") {
		line := stripANSI(strings.TrimSpace(rawLine))
		m := webProbeRe.FindStringSubmatch(line)
		if len(m) != 4 {
			continue
		}
		kind, target, details := m[1], m[2], m[3]
		title := "Web Logic / API Finding"
		sev := SeverityMedium
		switch kind {
		case "CORS_MISCONFIG":
			title = "Permissive CORS Policy with Credentials"
			sev = SeverityHigh
		case "GRAPHQL_EXPOSED":
			title = "GraphQL Introspection / Batching Exposed"
			sev = SeverityMedium
		case "RACE_CANDIDATE":
			title = "Potential Race Condition / Missing Idempotency"
			sev = SeverityHigh
		}
		findings = append(findings, Finding{
			ID:             fmt.Sprintf("probe-%d", len(findings)+1),
			Title:          title,
			Severity:       sev,
			Status:         StatusNeedsReview,
			AffectedTarget: target,
			Description:    fmt.Sprintf("Detected by web-probes (%s): %s", kind, details),
			Evidence: []EvidenceItem{
				{
					Type:      "http_probe",
					Source:    "web-probes",
					Summary:   line,
					Timestamp: now,
				},
			},
			CreatedAt: now,
		})
	}
	return findings
}

// ParseTechHitEndpoints extracts live endpoints discovered by `tech-fuzz` or `web-recon`.
// ParseTLSIssuesText extracts TLS issues emitted by `web-tls-check`.
func ParseTLSIssuesText(output string, now time.Time) []Finding {
	var findings []Finding
	for _, rawLine := range strings.Split(output, "\n") {
		line := stripANSI(strings.TrimSpace(rawLine))
		m := tlsIssueRe.FindStringSubmatch(line)
		if len(m) != 3 {
			continue
		}
		target := m[1]
		detail := strings.TrimSpace(m[2])
		sev := SeverityLow
		upper := strings.ToUpper(detail)
		switch {
		case strings.Contains(upper, "CRITICAL") || strings.Contains(upper, "EXPIRED"):
			sev = SeverityHigh
		case strings.Contains(upper, "HIGH") || strings.Contains(upper, "VULNERABLE"):
			sev = SeverityMedium
		}
		findings = append(findings, Finding{
			ID:             fmt.Sprintf("tls-%d", len(findings)+1),
			Title:          "TLS Configuration Issue",
			Severity:       sev,
			Status:         StatusNeedsReview,
			AffectedTarget: target,
			Description:    detail,
			Evidence: []EvidenceItem{{
				Type:      "scanner_output",
				Source:    "testssl.sh",
				Summary:   detail,
				Timestamp: now,
			}},
			CreatedAt: now,
		})
	}
	return findings
}

// ParseTrufflehogText extracts verified secret hits emitted by `web-api-audit`.
func ParseTrufflehogText(output string, now time.Time) []Finding {
	var findings []Finding
	for _, rawLine := range strings.Split(output, "\n") {
		line := stripANSI(strings.TrimSpace(rawLine))
		m := trufflehogRe.FindStringSubmatch(line)
		if len(m) != 3 {
			continue
		}
		detector := strings.TrimSpace(m[1])
		source := strings.TrimSpace(m[2])
		findings = append(findings, Finding{
			ID:             fmt.Sprintf("secret-%d", len(findings)+1),
			Title:          fmt.Sprintf("Verified Secret (%s)", detector),
			Severity:       SeverityHigh,
			Status:         StatusNeedsReview,
			AffectedTarget: source,
			Description:    fmt.Sprintf("TruffleHog detected a verified %s credential in %s", detector, source),
			Evidence: []EvidenceItem{{
				Type:      "scanner_output",
				Source:    "trufflehog",
				Summary:   line,
				Timestamp: now,
			}},
			CreatedAt: now,
		})
	}
	return findings
}

// ParseNiktoText extracts notable web-server checks from nikto output.
func ParseNiktoText(output, command string, now time.Time) []Finding {
	if !strings.Contains(strings.ToLower(command), "nikto") && !strings.Contains(strings.ToLower(command), "web-tls-check") {
		return nil
	}
	var findings []Finding
	for _, rawLine := range strings.Split(output, "\n") {
		line := stripANSI(strings.TrimSpace(rawLine))
		if !niktoFindingRe.MatchString(line) || len(findings) >= 15 {
			continue
		}
		findings = append(findings, Finding{
			ID:             fmt.Sprintf("nikto-%d", len(findings)+1),
			Title:          "Nikto Finding",
			Severity:       SeverityInfo,
			Status:         StatusNeedsReview,
			AffectedTarget: strings.TrimSpace(command),
			Description:    strings.TrimPrefix(line, "+ "),
			Evidence: []EvidenceItem{{
				Type:      "scanner_output",
				Source:    "nikto",
				Summary:   line,
				Timestamp: now,
			}},
			CreatedAt: now,
		})
	}
	return findings
}

func ParseTechHitEndpoints(output string) []string {
	var endpoints []string
	for _, rawLine := range strings.Split(output, "\n") {
		line := stripANSI(strings.TrimSpace(rawLine))
		if m := techHitRe.FindStringSubmatch(line); len(m) == 3 {
			endpoints = append(endpoints, m[1])
		}
	}
	return endpoints
}

// FormatCompactContext builds a concise, token-efficient summary of persisted flow state.
func FormatCompactContext(flowID int64, store *Store) (string, error) {
	if flowID <= 0 || store == nil {
		return "", fmt.Errorf("invalid flowID or store")
	}
	fa, err := store.Load(flowID)
	if err != nil {
		return "", err
	}
	var b strings.Builder
	fmt.Fprintf(&b, "Flow #%d Context: %d assets, %d endpoints, %d findings\n",
		flowID, len(fa.Assets), len(fa.Endpoints), len(fa.Findings))
	for i, a := range fa.Assets {
		if i >= 25 {
			fmt.Fprintf(&b, "... +%d more assets\n", len(fa.Assets)-i)
			break
		}
		fmt.Fprintf(&b, "- ASSET: %s:%d/%s (%s %s)\n", a.Host, a.Port, a.Protocol, a.Service, a.State)
	}
	for i, ep := range fa.Endpoints {
		if i >= 25 {
			fmt.Fprintf(&b, "... +%d more endpoints\n", len(fa.Endpoints)-i)
			break
		}
		fmt.Fprintf(&b, "- ENDPOINT: %s\n", ep)
	}
	for _, f := range fa.Findings {
		fmt.Fprintf(&b, "- FINDING [%s/%s]: %s @ %s\n", f.Severity, f.Status, f.Title, f.AffectedTarget)
	}
	for _, n := range fa.Notes {
		fmt.Fprintf(&b, "- NOTE [%s] %s: %s\n", n.Category, n.Key, n.Value)
	}
	return b.String(), nil
}

// CaptureFromCommandOutput parses known security tool outputs (Nmap, Naabu, Nuclei, httpx, dalfox, auth-diff, web-probes) from
// a terminal command result and merges deduplicated assets/endpoints/findings into store.
func CaptureFromCommandOutput(flowID int64, command, output string, store *Store) error {
	if flowID <= 0 || store == nil || strings.TrimSpace(output) == "" {
		return nil
	}

	now := time.Now().UTC()
	var newAssets []DiscoveredAsset
	newAssets = append(newAssets, ParseNmapGrepable(output)...)
	newAssets = append(newAssets, ParseNmapText(output)...)
	newAssets = append(newAssets, ParseHttpxJSONL(output)...)
	newAssets = append(newAssets, ParseNaabuText(output)...)

	newEndpoints := ParseTechHitEndpoints(output)

	var newFindings []Finding
	newFindings = append(newFindings, ParseNucleiText(output, now)...)
	newFindings = append(newFindings, ParseDalfoxText(output, now)...)
	newFindings = append(newFindings, ParseAuthDiffText(output, now)...)
	newFindings = append(newFindings, ParseWebProbesText(output, now)...)
	newFindings = append(newFindings, ParseTLSIssuesText(output, now)...)
	newFindings = append(newFindings, ParseTrufflehogText(output, now)...)
	newFindings = append(newFindings, ParseNiktoText(output, command, now)...)
	if len(newAssets) == 0 && len(newEndpoints) == 0 && len(newFindings) == 0 {
		return nil
	}

	fa, err := store.Load(flowID)
	if err != nil {
		return err
	}

	changed := mergeAssets(fa, newAssets)
	if mergeEndpoints(fa, newEndpoints) {
		changed = true
	}
	if mergeFindings(fa, newFindings) {
		changed = true
	}
	if !changed {
		return nil
	}
	return store.Save(fa)
}

// UpsertFinding validates and records a single Finding for flowID.
func UpsertFinding(flowID int64, f Finding, store *Store) error {
	if flowID <= 0 || store == nil {
		return fmt.Errorf("invalid flowID or store")
	}
	if f.CreatedAt.IsZero() {
		f.CreatedAt = time.Now().UTC()
	}
	if f.ID == "" {
		f.ID = fmt.Sprintf("F-%d", time.Now().UTC().UnixNano())
	}
	if err := f.Validate(); err != nil {
		return err
	}

	fa, err := store.Load(flowID)
	if err != nil {
		return err
	}
	mergeFindings(fa, []Finding{f})
	return store.Save(fa)
}

func mergeAssets(fa *FlowAssessment, incoming []DiscoveredAsset) bool {
	seen := make(map[string]struct{}, len(fa.Assets))
	for _, a := range fa.Assets {
		seen[assetKey(a)] = struct{}{}
	}
	changed := false
	for _, a := range incoming {
		k := assetKey(a)
		if _, ok := seen[k]; ok {
			continue
		}
		seen[k] = struct{}{}
		fa.Assets = append(fa.Assets, a)
		changed = true
	}
	return changed
}

func mergeEndpoints(fa *FlowAssessment, incoming []string) bool {
	seen := make(map[string]struct{}, len(fa.Endpoints))
	for _, ep := range fa.Endpoints {
		seen[ep] = struct{}{}
	}
	changed := false
	for _, ep := range incoming {
		ep = strings.TrimSpace(ep)
		if ep == "" {
			continue
		}
		if _, ok := seen[ep]; ok {
			continue
		}
		seen[ep] = struct{}{}
		fa.Endpoints = append(fa.Endpoints, ep)
		changed = true
	}
	return changed
}

func assetKey(a DiscoveredAsset) string {
	return fmt.Sprintf("%s|%d|%s", strings.ToLower(a.Host), a.Port, strings.ToLower(a.Protocol))
}

func mergeFindings(fa *FlowAssessment, incoming []Finding) bool {
	index := make(map[string]int, len(fa.Findings))
	for i, f := range fa.Findings {
		index[findingKey(f)] = i
	}
	changed := false
	for _, f := range incoming {
		k := findingKey(f)
		if idx, ok := index[k]; ok {
			// Upgrade status or append new evidence if already recorded
			fa.Findings[idx] = f
		} else {
			index[k] = len(fa.Findings)
			fa.Findings = append(fa.Findings, f)
		}
		changed = true
	}
	return changed
}

func findingKey(f Finding) string {
	return strings.ToLower(strings.TrimSpace(f.Title)) + "|" + strings.ToLower(strings.TrimSpace(f.AffectedTarget))
}
