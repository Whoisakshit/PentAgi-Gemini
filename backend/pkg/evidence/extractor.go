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

	"pentagi/pkg/redact"
)

var (
	nmapReportHostRe = regexp.MustCompile(`^Nmap scan report for\s+(?:\S+\s+\(([^)]+)\)|(\S+))`)
	nmapPortLineRe   = regexp.MustCompile(`^(\d+)/(tcp|udp)\s+open\s+(\S+)`)
	nucleiFindingRe  = regexp.MustCompile(`^\[([^\]]+)\]\s+\[([^\]]+)\]\s+\[([^\]]+)\]\s+(\S+)(?:\s+(.*))?$`)
	dalfoxFindingRe  = regexp.MustCompile(`^\[(V|POC)\]\[[^\]]*\]\[([^\]]+)\]\s+(\S+)(?:\s+(.*))?$`)
	authDiffRe       = regexp.MustCompile(`^\[(UNAUTH_ACCESS|IDOR_CANDIDATE|VERTICAL_PRIVESC|CSRF_MISSING|MASS_ASSIGN_CANDIDATE|PAGINATION_EXPOSURE)\]\s+(\S+)\s+\|\s+(.*)$`)
	webProbeRe       = regexp.MustCompile(`^\[(CORS_MISCONFIG|GRAPHQL_EXPOSED|RACE_CANDIDATE|CACHE_POISON_CANDIDATE|CACHE_DECEPTION_CANDIDATE|HPP_CANDIDATE|SMUGGLING_CANDIDATE|WS_EXPOSED|OPEN_REDIRECT_CANDIDATE|PROTOTYPE_POLLUTION_CANDIDATE|XXE_CANDIDATE|ERROR_LEAK|WEBHOOK_UNSIGNED|OAUTH_ISSUE|JWT_ISSUE|SESSION_ISSUE|RATELIMIT_MISSING|SAML_ISSUE|MOBILE_ISSUE|SAST_FINDING|SCA_FINDING|IAC_FINDING|SECRET_FINDING)\]\s+(\S+)\s+\|\s+(.*)$`)
	verifiedTagRe    = regexp.MustCompile(`^\[(VERIFIED_[A-Z0-9_]+)\]\s+(\S+)\s+\|\s+(.*)$`)
	scanStatusRe     = regexp.MustCompile(`^\[SCAN_STATUS\]\s+stage=(\S+)\s+status=(\S+)\s+exit=(-?\d+)(?:\s+(.*))?$`)
	techHitRe        = regexp.MustCompile(`^\[TECH_HIT\]\s+(\S+)\s+\((\d+)\)`)
	historicalURLRe  = regexp.MustCompile(`^\[HISTORICAL_URL\]\s+(\S+)`)
	tlsIssueRe       = regexp.MustCompile(`^\[TLS_ISSUE\]\s+(\S+)\s+\|\s+(.*)$`)
	trufflehogRe     = regexp.MustCompile(`^\[TRUFFLEHOG\]\s+([^|]+)\|\s+(.*)$`)
	niktoFindingRe   = regexp.MustCompile(`^\+\s+(/(?:\S*)|OSVDB-\d+.*|Server:.*|Uncommon header.*|Cookie.*|X-Frame-Options.*|Retrieved.*)`)
	naabuLineRe      = regexp.MustCompile(`^([a-zA-Z0-9.-]+):(\d{1,5})$`)
	// Extra tool parsers
	sqlmapVulnRe      = regexp.MustCompile(`(?i)Parameter:\s+(\S+)\s+\(([^)]+)\)|Type:\s+([a-z-]+(?:-[a-z]+)*\s+(?:blind|error-based|UNION query|stacked queries))`)
	ffufLineRe        = regexp.MustCompile(`^([a-zA-Z0-9_./:-]+)\s+\[Status:\s*(\d{3}),\s*Size:\s*(\d+)`)
	feroxLineRe       = regexp.MustCompile(`^(\d{3})\s+\S+\s+\d+l\s+\d+w\s+\d+c\s+(https?://\S+)`)
	urlLineRe         = regexp.MustCompile(`^(https?://[^\s"'<>]+)`)
	subfinderLineRe   = regexp.MustCompile(`^([a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)+)$`)
	interactshHitRe   = regexp.MustCompile(`\[([a-z0-9]{10,})\]\s+Received\s+(HTTP|DNS|SMTP)\s+interaction\s+from\s+(\S+)`)
	gitleaksLineRe    = regexp.MustCompile(`(?i)(RuleID|Finding):\s*(.+)`)
	jwtToolHitRe      = regexp.MustCompile(`(?i)\[\+\]\s+.*(vulnerable|none|weak secret|alg confusion|expired|tamper).*`)
	arjunParamRe      = regexp.MustCompile(`(?i)parameter(?:s)? discovered:\s*(.+)`)
	schemathesisErrRe = regexp.MustCompile(`(?i)(FAILURES|500 Internal Server Error|Server error|Not a server error)`)
	urlExtractRe      = regexp.MustCompile(`https?://[^\s"'` + "`" + `]+`)
	ansiEscapeRe      = regexp.MustCompile(`\x1b\[[0-9;]*m`)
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

// ParseNucleiText extracts findings from standard Nuclei CLI lines.
// Scanner output lines alone are recorded as StatusDetected/StatusNeedsReview,
// never auto-confirmed.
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
		f := Finding{
			ID:             fmt.Sprintf("nuclei-%s-%d", sanitizeID(templateID), len(findings)+1),
			Title:          fmt.Sprintf("Nuclei: %s", templateID),
			Severity:       sev,
			Confidence:     0.6,
			Status:         StatusNeedsReview,
			AffectedTarget: target,
			RootCauseKey:   fmt.Sprintf("nuclei|%s|%s", strings.ToLower(templateID), normalizeRootTarget(target)),
			Description:    fmt.Sprintf("Detected by nuclei template %s%s (requires independent reproduction).", templateID, formatExtra(extra)),
			Evidence: []EvidenceItem{
				{
					Type:      "scanner_output",
					Source:    "nuclei",
					Summary:   redact.Text(line),
					Timestamp: now,
				},
			},
			CreatedAt: now,
		}
		enrichFindingMetadata(&f)
		findings = append(findings, f)
	}
	return findings
}

func formatExtra(extra string) string {
	if extra == "" {
		return ""
	}
	return " (" + redact.Text(extra) + ")"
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

func normalizeRootTarget(target string) string {
	if u, err := url.Parse(strings.TrimSpace(target)); err == nil && u.Host != "" {
		return strings.ToLower(u.Host + u.Path)
	}
	return strings.ToLower(strings.TrimSpace(target))
}

// ParseHttpxJSONL extracts discovered web services from `httpx -jsonl`/`-json` output lines.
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

// ParseDalfoxText extracts XSS candidates from `dalfox` CLI output lines.
// Never auto-confirms XSS from scanner output alone; independent browser/dialog
// or replay verification is required via vuln-verify before promoting status.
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
		confidence := 0.55
		if kind == "V" {
			sev = SeverityHigh
			confidence = 0.75
		}

		f := Finding{
			ID:             fmt.Sprintf("dalfox-%d", len(findings)+1),
			Title:          fmt.Sprintf("Potential XSS (%s)", vector),
			Category:       "xss",
			Severity:       sev,
			Confidence:     confidence,
			Status:         StatusNeedsReview,
			AffectedTarget: target,
			RootCauseKey:   fmt.Sprintf("xss|%s", normalizeRootTarget(target)),
			Description:    fmt.Sprintf("Flagged by dalfox (%s vector). Requires independent browser execution/replay verification before confirmation.", vector),
			Evidence: []EvidenceItem{
				{
					Type:      "scanner_output",
					Source:    "dalfox",
					Summary:   redact.Text(line),
					Timestamp: now,
				},
			},
			CreatedAt: now,
		}
		enrichFindingMetadata(&f)
		findings = append(findings, f)
	}
	return findings
}

// ParseAuthDiffText extracts broken access control / IDOR / RBAC / CSRF / mass-assign candidates.
func ParseAuthDiffText(output string, now time.Time) []Finding {
	var findings []Finding
	for _, rawLine := range strings.Split(output, "\n") {
		line := stripANSI(strings.TrimSpace(rawLine))
		m := authDiffRe.FindStringSubmatch(line)
		if len(m) != 4 {
			continue
		}
		kind, target, details := m[1], m[2], m[3]
		title := "Potential Broken Access Control"
		cat := "idor"
		sev := SeverityHigh
		conf := 0.6
		switch kind {
		case "UNAUTH_ACCESS":
			title = "Potential Broken Access Control (Unauthenticated Access)"
			cat = "auth"
		case "IDOR_CANDIDATE":
			title = "Potential Cross-User IDOR / BOLA"
			cat = "idor"
		case "VERTICAL_PRIVESC":
			title = "Potential Vertical Privilege Escalation"
			cat = "auth"
			sev = SeverityCritical
			conf = 0.7
		case "CSRF_MISSING":
			title = "Potential Missing CSRF Protection"
			cat = "csrf"
			sev = SeverityMedium
		case "MASS_ASSIGN_CANDIDATE":
			title = "Potential Mass Assignment Exposure"
			cat = "mass_assign"
		case "PAGINATION_EXPOSURE":
			title = "Potential Insecure Pagination / Excessive Data Exposure"
			cat = "idor"
			sev = SeverityMedium
		}
		f := Finding{
			ID:             fmt.Sprintf("authdiff-%d", len(findings)+1),
			Title:          title,
			Category:       cat,
			Severity:       sev,
			Confidence:     conf,
			Status:         StatusNeedsReview,
			AffectedTarget: target,
			RootCauseKey:   fmt.Sprintf("%s|%s", cat, normalizeRootTarget(target)),
			Description:    fmt.Sprintf("auth-diff flagged %s (%s). Verify ownership/role semantics before confirmation.", kind, redact.Text(details)),
			Evidence: []EvidenceItem{
				{
					Type:      "access_control_diff",
					Source:    "auth-diff",
					Summary:   redact.Text(line),
					Timestamp: now,
				},
			},
			CreatedAt: now,
		}
		enrichFindingMetadata(&f)
		findings = append(findings, f)
	}
	return findings
}

// ParseUntrustedVerifiedTags records `[VERIFIED_*]` lines seen in raw terminal
// stdout strictly as StatusNeedsReview candidates so target-controlled text
// (HTML/curl/headers) can never forge a confirmed finding (R6).
// Use ImportVerifiedProofJSON on a verifier's own JSON proof file to set
// StatusImpactVerified or StatusConfirmed.
func ParseUntrustedVerifiedTags(output string, now time.Time) []Finding {
	var findings []Finding
	for _, rawLine := range strings.Split(output, "\n") {
		line := stripANSI(strings.TrimSpace(rawLine))
		m := verifiedTagRe.FindStringSubmatch(line)
		if len(m) != 4 {
			continue
		}
		tag, target, details := m[1], m[2], m[3]
		cat := strings.ToLower(strings.TrimPrefix(tag, "VERIFIED_"))
		sev := SeverityMedium
		switch cat {
		case "sqli", "ssti":
			sev = SeverityHigh
		}
		f := Finding{
			ID:             fmt.Sprintf("claim-%s-%d", sanitizeID(cat), len(findings)+1),
			Title:          fmt.Sprintf("Unverified %s Claim", strings.ToUpper(cat)),
			Category:       cat,
			Severity:       sev,
			Confidence:     0.3,
			Status:         StatusNeedsReview,
			AffectedTarget: target,
			RootCauseKey:   fmt.Sprintf("%s|%s", cat, normalizeRootTarget(target)),
			Description:    fmt.Sprintf("Raw stdout claimed %s (%s). Untrusted stdout cannot confirm findings; re-run structured verifier JSON proof.", tag, redact.Text(details)),
			Evidence: []EvidenceItem{
				{
					Type:      "stdout_claim",
					Source:    "stdout_unverified",
					Summary:   redact.Text(line),
					Verified:  false,
					Timestamp: now,
				},
			},
			CreatedAt: now,
		}
		enrichFindingMetadata(&f)
		findings = append(findings, f)
	}
	return findings
}

// VerifierProof mirrors the structured JSON artifact written by vuln-verify /
// trusted verifier runs (never parsed from untrusted target HTTP responses).
type VerifierProof struct {
	Verifier          string  `json:"verifier"`
	Category          string  `json:"category"`
	Verdict           string  `json:"verdict"` // "verified", "reproduced", "false_positive", "needs_review"
	Title             string  `json:"title,omitempty"`
	Target            string  `json:"target"`
	Severity          string  `json:"severity,omitempty"`
	Confidence        float64 `json:"confidence,omitempty"`
	Summary           string  `json:"summary"`
	Request           string  `json:"request,omitempty"`
	Response          string  `json:"response,omitempty"`
	Baseline          string  `json:"baseline,omitempty"`
	NegativeControl   string  `json:"negative_control,omitempty"`
	ReproductionSteps string  `json:"reproduction_steps,omitempty"`
	ArtifactPath      string  `json:"artifact_path,omitempty"`
	ProofType         string  `json:"proof_type,omitempty"`
	ExitCode          *int    `json:"exit_code,omitempty"`
}

// ImportVerifiedProofJSON validates and imports a trusted verifier JSON artifact.
// Only this path (and HumanReviewFinding) may promote a finding to confirmed /
// impact_verified (R6, R7).
func ImportVerifiedProofJSON(flowID int64, rawJSON []byte, store *Store) (*Finding, error) {
	if flowID <= 0 || store == nil {
		return nil, fmt.Errorf("invalid flowID or store")
	}
	var vp VerifierProof
	if err := json.Unmarshal(rawJSON, &vp); err != nil {
		return nil, fmt.Errorf("failed to parse verifier proof JSON: %w", err)
	}
	if strings.TrimSpace(vp.Target) == "" || strings.TrimSpace(vp.Summary) == "" || strings.TrimSpace(vp.Verifier) == "" {
		return nil, fmt.Errorf("verifier proof requires verifier, target, and summary")
	}
	now := time.Now().UTC()
	status := StatusNeedsReview
	verified := false
	switch strings.ToLower(strings.TrimSpace(vp.Verdict)) {
	case "verified", "impact_verified", "confirmed":
		status = StatusImpactVerified
		verified = true
	case "reproduced":
		status = StatusReproduced
		verified = true
	case "false_positive":
		status = StatusFalsePositive
	}
	sev := parseSeverityOrEmpty(vp.Severity)
	if sev == "" {
		sev = SeverityHigh
		if strings.EqualFold(vp.Category, "sqli") || strings.EqualFold(vp.Category, "ssti") {
			sev = SeverityCritical
		} else if strings.EqualFold(vp.Category, "redirect") || strings.EqualFold(vp.Category, "csrf") {
			sev = SeverityMedium
		}
	}
	proofType := strings.TrimSpace(vp.ProofType)
	if proofType == "" {
		proofType = "verified_poc"
		switch strings.ToLower(vp.Category) {
		case "xss":
			proofType = "browser_execution"
		case "idor", "race":
			proofType = "state_diff_proof"
		case "ssrf":
			proofType = "oob_callback"
		}
	}
	title := strings.TrimSpace(vp.Title)
	if title == "" {
		title = fmt.Sprintf("Verified %s", strings.ToUpper(strings.TrimSpace(vp.Category)))
	}
	conf := vp.Confidence
	if conf <= 0 {
		if verified {
			conf = 0.95
		} else {
			conf = 0.5
		}
	}
	cat := strings.ToLower(strings.TrimSpace(vp.Category))
	f := Finding{
		ID:                fmt.Sprintf("verifier-%s-%d", sanitizeID(cat), now.UnixNano()),
		Title:             title,
		Category:          cat,
		Severity:          sev,
		Confidence:        conf,
		Status:            status,
		AffectedTarget:    vp.Target,
		RootCauseKey:      fmt.Sprintf("%s|%s", cat, normalizeRootTarget(vp.Target)),
		Description:       redact.Text(vp.Summary),
		ReproductionSteps: redact.Text(vp.ReproductionSteps),
		Evidence: []EvidenceItem{{
			Type:            proofType,
			Source:          vp.Verifier,
			Summary:         redact.Text(vp.Summary),
			Request:         redact.Text(vp.Request),
			Response:        redact.Text(vp.Response),
			Baseline:        redact.Text(vp.Baseline),
			NegativeControl: redact.Text(vp.NegativeControl),
			ArtifactPath:    vp.ArtifactPath,
			ExitCode:        vp.ExitCode,
			Verified:        verified,
			Timestamp:       now,
		}},
		History: []FindingHistoryEntry{{
			Timestamp: now,
			Source:    vp.Verifier,
			NewState:  status,
			Note:      "imported structured verifier proof",
		}},
		CreatedAt: now,
		UpdatedAt: now,
	}
	enrichFindingMetadata(&f)
	if err := f.Validate(); err != nil {
		return nil, err
	}
	if err := store.Update(flowID, func(fa *FlowAssessment) (bool, error) {
		return mergeFindings(fa, []Finding{f}), nil
	}); err != nil {
		return nil, err
	}
	return &f, nil
}

// HumanReviewFinding lets an authenticated operator set human_reviewed / false_positive (R7).
func HumanReviewFinding(flowID int64, findingID string, status ValidationStatus, note, reviewer string, store *Store) error {
	if status != StatusHumanReviewed && status != StatusFalsePositive && status != StatusNeedsReview {
		return fmt.Errorf("invalid human review status %q", status)
	}
	return store.Update(flowID, func(fa *FlowAssessment) (bool, error) {
		for i := range fa.Findings {
			if fa.Findings[i].ID == findingID {
				now := time.Now().UTC()
				prev := fa.Findings[i].Status
				fa.Findings[i].Status = status
				fa.Findings[i].UpdatedAt = now
				fa.Findings[i].History = append(fa.Findings[i].History, FindingHistoryEntry{
					Timestamp:     now,
					Source:        "human:" + reviewer,
					PreviousState: prev,
					NewState:      status,
					Note:          redact.Text(note),
				})
				return true, nil
			}
		}
		return false, fmt.Errorf("finding %q not found in flow %d", findingID, flowID)
	})
}

// ParseTestSSLJSON parses structured JSON output from `testssl.sh --jsonfile` (R9).
// Ignores OK/INFO entries and maps only real LOW/MEDIUM/HIGH/CRITICAL/WARN issues.
func ParseTestSSLJSON(raw []byte, target string, now time.Time) []Finding {
	type entry struct {
		ID       string `json:"id"`
		Severity string `json:"severity"`
		Finding  string `json:"finding"`
	}
	var entries []entry
	if err := json.Unmarshal(raw, &entries); err != nil {
		return nil
	}
	var findings []Finding
	for _, e := range entries {
		upperSev := strings.ToUpper(strings.TrimSpace(e.Severity))
		var sev Severity
		switch upperSev {
		case "CRITICAL":
			sev = SeverityCritical
		case "HIGH":
			sev = SeverityHigh
		case "MEDIUM":
			sev = SeverityMedium
		case "LOW", "WARN":
			sev = SeverityLow
		default:
			continue // Ignore OK, INFO, DEBUG, etc.
		}
		desc := strings.TrimSpace(e.Finding)
		if desc == "" {
			continue
		}
		f := Finding{
			ID:             fmt.Sprintf("tlsjson-%s-%d", sanitizeID(e.ID), len(findings)+1),
			Title:          fmt.Sprintf("TLS Issue: %s", e.ID),
			Category:       "tls",
			Severity:       sev,
			Confidence:     0.8,
			Status:         StatusNeedsReview,
			AffectedTarget: target,
			RootCauseKey:   fmt.Sprintf("tls|%s|%s", normalizeRootTarget(target), sanitizeID(e.ID)),
			Description:    desc,
			Evidence: []EvidenceItem{{
				Type:      "scanner_output",
				Source:    "testssl.sh-json",
				Summary:   fmt.Sprintf("[%s] %s: %s", upperSev, e.ID, desc),
				Timestamp: now,
			}},
			CreatedAt: now,
		}
		enrichFindingMetadata(&f)
		findings = append(findings, f)
	}
	return findings
}

// ParseScanStatuses extracts structured [SCAN_STATUS] lines from wrapper scripts.
func ParseScanStatuses(output string, command string, now time.Time) []ScanRun {
	var runs []ScanRun
	tool := extractLeadingTool(command)
	for _, rawLine := range strings.Split(output, "\n") {
		line := stripANSI(strings.TrimSpace(rawLine))
		m := scanStatusRe.FindStringSubmatch(line)
		if len(m) < 4 {
			continue
		}
		exitCode, _ := strconv.Atoi(m[3])
		runs = append(runs, ScanRun{
			Tool:          tool,
			Stage:         m[1],
			Command:       redact.Text(command),
			Status:        strings.ToLower(m[2]),
			ExitCode:      exitCode,
			StderrSnippet: redact.Text(strings.TrimSpace(m[4])),
			Timestamp:     now,
		})
	}
	return runs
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

// ParseWebProbesText extracts candidate findings emitted by web-probes, deep-web-audit,
// auth-session-audit, whitebox-scan, and mobile-audit.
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
		cat := "logic"
		sev := SeverityMedium
		switch kind {
		case "CORS_MISCONFIG":
			title, cat, sev = "Permissive CORS Policy with Credentials", "cors", SeverityHigh
		case "GRAPHQL_EXPOSED":
			title, cat, sev = "GraphQL Security Exposure", "graphql", SeverityMedium
		case "RACE_CANDIDATE":
			title, cat, sev = "Potential Race Condition (Unverified State)", "race", SeverityMedium
		case "CACHE_POISON_CANDIDATE":
			title, cat, sev = "Potential Web Cache Poisoning", "cache", SeverityMedium
		case "CACHE_DECEPTION_CANDIDATE":
			title, cat, sev = "Potential Web Cache Deception", "cache", SeverityMedium
		case "HPP_CANDIDATE":
			title, cat, sev = "Potential HTTP Parameter Pollution", "logic", SeverityLow
		case "SMUGGLING_CANDIDATE":
			title, cat, sev = "Potential HTTP Request Smuggling Anomaly", "smuggling", SeverityHigh
		case "WS_EXPOSED":
			title, cat, sev = "WebSocket Auth / CSWSH Exposure", "websocket", SeverityHigh
		case "OPEN_REDIRECT_CANDIDATE":
			title, cat, sev = "Potential Open Redirect", "redirect", SeverityMedium
		case "PROTOTYPE_POLLUTION_CANDIDATE":
			title, cat, sev = "Potential Prototype Pollution", "prototype_pollution", SeverityMedium
		case "XXE_CANDIDATE":
			title, cat, sev = "Potential XML External Entity (XXE)", "xxe", SeverityHigh
		case "ERROR_LEAK":
			title, cat, sev = "Improper Error Handling / Stack Trace Exposure", "logic", SeverityLow
		case "WEBHOOK_UNSIGNED":
			title, cat, sev = "Potential Unsigned Webhook Acceptance", "auth", SeverityMedium
		case "OAUTH_ISSUE":
			title, cat, sev = "OAuth/OIDC Configuration Weakness", "oauth", SeverityMedium
		case "JWT_ISSUE":
			title, cat, sev = "JWT Validation Weakness", "jwt", SeverityHigh
		case "SESSION_ISSUE":
			title, cat, sev = "Session Management Weakness", "auth", SeverityMedium
		case "RATELIMIT_MISSING":
			title, cat, sev = "Missing Rate Limiting on Sensitive Endpoint", "auth", SeverityMedium
		case "SAML_ISSUE":
			title, cat, sev = "SAML Configuration Weakness", "auth", SeverityMedium
		case "MOBILE_ISSUE":
			title, cat, sev = "Mobile Application Security Finding", "mobile", SeverityMedium
		case "SAST_FINDING":
			title, cat, sev = "Static Analysis (SAST) Finding", "sast", SeverityMedium
		case "SCA_FINDING":
			title, cat, sev = "Vulnerable Dependency (SCA) Finding", "sca", SeverityHigh
		case "IAC_FINDING":
			title, cat, sev = "Infrastructure-as-Code Weakness", "iac", SeverityMedium
		case "SECRET_FINDING":
			title, cat, sev = "Hardcoded Secret Detected", "secret", SeverityHigh
		}
		f := Finding{
			ID:             fmt.Sprintf("probe-%s-%d", sanitizeID(kind), len(findings)+1),
			Title:          title,
			Category:       cat,
			Severity:       sev,
			Confidence:     0.55,
			Status:         StatusNeedsReview,
			AffectedTarget: target,
			RootCauseKey:   fmt.Sprintf("%s|%s", cat, normalizeRootTarget(target)),
			Description:    fmt.Sprintf("Detected by %s: %s", kind, redact.Text(details)),
			Evidence: []EvidenceItem{
				{
					Type:      "http_probe",
					Source:    "vulnix-probe",
					Summary:   redact.Text(line),
					Timestamp: now,
				},
			},
			CreatedAt: now,
		}
		enrichFindingMetadata(&f)
		findings = append(findings, f)
	}
	return findings
}

// ParseTLSIssuesText extracts actual TLS issues emitted by `web-tls-check`,
// filtering out hardened "not offered (OK)" lines from testssl.sh.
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
		upper := strings.ToUpper(detail)
		// Ignore hardened negative findings from testssl.sh (e.g., "TLS 1.0 not offered (OK)").
		if strings.Contains(upper, "NOT OFFERED (OK)") ||
			strings.Contains(upper, "NOT VULNERABLE (OK)") ||
			(strings.Contains(upper, "NOT OFFERED") && !strings.Contains(upper, "TLS 1.2") && !strings.Contains(upper, "TLS 1.3")) {
			continue
		}
		sev := SeverityLow
		switch {
		case strings.Contains(upper, "CRITICAL") || strings.Contains(upper, "EXPIRED"):
			sev = SeverityHigh
		case strings.Contains(upper, "HIGH") || strings.Contains(upper, "VULNERABLE"):
			sev = SeverityMedium
		}
		f := Finding{
			ID:             fmt.Sprintf("tls-%d", len(findings)+1),
			Title:          "TLS Configuration Issue",
			Category:       "tls",
			Severity:       sev,
			Confidence:     0.65,
			Status:         StatusNeedsReview,
			AffectedTarget: target,
			RootCauseKey:   fmt.Sprintf("tls|%s|%s", normalizeRootTarget(target), sanitizeID(truncateStr(detail, 32))),
			Description:    detail,
			Evidence: []EvidenceItem{{
				Type:      "scanner_output",
				Source:    "testssl.sh",
				Summary:   detail,
				Timestamp: now,
			}},
			CreatedAt: now,
		}
		enrichFindingMetadata(&f)
		findings = append(findings, f)
	}
	return findings
}

// ParseTrufflehogText extracts verified secret hits emitted by `web-api-audit` (redacted).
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
		f := Finding{
			ID:             fmt.Sprintf("secret-%d", len(findings)+1),
			Title:          fmt.Sprintf("Verified Secret (%s)", detector),
			Category:       "secret",
			Severity:       SeverityHigh,
			Confidence:     0.85,
			Status:         StatusNeedsReview,
			AffectedTarget: source,
			RootCauseKey:   fmt.Sprintf("secret|%s|%s", strings.ToLower(detector), strings.ToLower(source)),
			Description:    fmt.Sprintf("TruffleHog detected a verified %s credential in %s", detector, source),
			Evidence: []EvidenceItem{{
				Type:      "scanner_output",
				Source:    "trufflehog",
				Summary:   redact.Text(line),
				Timestamp: now,
			}},
			CreatedAt: now,
		}
		enrichFindingMetadata(&f)
		findings = append(findings, f)
	}
	return findings
}

// ParseNiktoObservations separates Nikto discovery/banner checks into Observations
// (not inflated into vulnerabilities) and extracts the actual target URL from command.
func ParseNiktoObservations(output, command string, now time.Time) []Observation {
	lowerCmd := strings.ToLower(command)
	if !strings.Contains(lowerCmd, "nikto") && !strings.Contains(lowerCmd, "web-tls-check") {
		return nil
	}
	target := extractFirstURL(command)
	if target == "" {
		target = "unknown-target"
	}
	var obs []Observation
	for _, rawLine := range strings.Split(output, "\n") {
		line := stripANSI(strings.TrimSpace(rawLine))
		if !niktoFindingRe.MatchString(line) || len(obs) >= 20 {
			continue
		}
		obs = append(obs, Observation{
			Kind:      "nikto_check",
			Target:    target,
			Summary:   redact.Text(strings.TrimPrefix(line, "+ ")),
			Source:    "nikto",
			Timestamp: now,
		})
	}
	return obs
}

// ParseTechHitEndpoints extracts live endpoints discovered by `tech-fuzz` or `web-recon`.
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

// ParseHistoricalObservations captures historical URLs separately from live endpoints.
func ParseHistoricalObservations(output string, now time.Time) []Observation {
	var obs []Observation
	for _, rawLine := range strings.Split(output, "\n") {
		line := stripANSI(strings.TrimSpace(rawLine))
		if m := historicalURLRe.FindStringSubmatch(line); len(m) == 2 {
			if len(obs) >= 50 {
				break
			}
			obs = append(obs, Observation{
				Kind:      "historical_url",
				Target:    m[1],
				Summary:   "Historical archive URL (not yet confirmed live)",
				Source:    "gau/waybackurls",
				Timestamp: now,
			})
		}
	}
	return obs
}

// ParseExtraToolOutputs extracts findings/endpoints/observations from sqlmap, ffuf,
// feroxbuster, katana, subfinder, gitleaks, jwt_tool, arjun, schemathesis, and interactsh.
func ParseExtraToolOutputs(output, command string, now time.Time) ([]DiscoveredAsset, []string, []Observation, []Finding) {
	var (
		assets    []DiscoveredAsset
		endpoints []string
		obs       []Observation
		findings  []Finding
	)
	lowerCmd := strings.ToLower(command)
	target := extractFirstURL(command)
	if target == "" {
		target = "command-target"
	}

	isSQLMap := strings.Contains(lowerCmd, "sqlmap")
	isFfuf := strings.Contains(lowerCmd, "ffuf")
	isFerox := strings.Contains(lowerCmd, "feroxbuster")
	isKatana := strings.Contains(lowerCmd, "katana")
	isSubfinder := strings.Contains(lowerCmd, "subfinder") || strings.Contains(lowerCmd, "dnsx")
	isGitleaks := strings.Contains(lowerCmd, "gitleaks")
	isJWT := strings.Contains(lowerCmd, "jwt_tool")
	isArjun := strings.Contains(lowerCmd, "arjun")
	isSchema := strings.Contains(lowerCmd, "schemathesis")

	for _, rawLine := range strings.Split(output, "\n") {
		line := stripANSI(strings.TrimSpace(rawLine))
		if line == "" {
			continue
		}

		if m := interactshHitRe.FindStringSubmatch(line); len(m) == 4 {
			f := Finding{
				ID:             fmt.Sprintf("oob-%d", len(findings)+1),
				Title:          fmt.Sprintf("Out-of-Band %s Callback Observed", m[2]),
				Category:       "ssrf",
				Severity:       SeverityHigh,
				Confidence:     0.9,
				Status:         StatusReproduced,
				AffectedTarget: target,
				RootCauseKey:   fmt.Sprintf("oob|%s|%s", strings.ToLower(m[2]), m[1]),
				Description:    fmt.Sprintf("Interactsh received %s callback (%s) from %s.", m[2], m[1], m[3]),
				Evidence: []EvidenceItem{{
					Type:      "oob_callback",
					Source:    "interactsh",
					Summary:   redact.Text(line),
					Verified:  true,
					Timestamp: now,
				}},
				CreatedAt: now,
			}
			enrichFindingMetadata(&f)
			findings = append(findings, f)
		}

		if isSQLMap && sqlmapVulnRe.MatchString(line) && len(findings) < 10 {
			f := Finding{
				ID:             fmt.Sprintf("sqlmap-%d", len(findings)+1),
				Title:          "Potential SQL Injection (sqlmap)",
				Category:       "sqli",
				Severity:       SeverityCritical,
				Confidence:     0.75,
				Status:         StatusNeedsReview,
				AffectedTarget: target,
				RootCauseKey:   fmt.Sprintf("sqli|%s", normalizeRootTarget(target)),
				Description:    redact.Text(line) + " (verify manually with negative control before confirming).",
				Evidence: []EvidenceItem{{
					Type:      "scanner_output",
					Source:    "sqlmap",
					Summary:   redact.Text(line),
					Timestamp: now,
				}},
				CreatedAt: now,
			}
			enrichFindingMetadata(&f)
			findings = append(findings, f)
		}

		if isFfuf {
			if m := ffufLineRe.FindStringSubmatch(line); len(m) == 4 && len(endpoints) < 80 {
				endpoints = append(endpoints, m[1])
			}
		}
		if isFerox {
			if m := feroxLineRe.FindStringSubmatch(line); len(m) == 3 && len(endpoints) < 80 {
				endpoints = append(endpoints, m[2])
			}
		}
		if isKatana {
			if m := urlLineRe.FindStringSubmatch(line); len(m) == 2 && len(endpoints) < 100 {
				endpoints = append(endpoints, m[1])
			}
		}
		if isSubfinder && !strings.Contains(line, " ") && subfinderLineRe.MatchString(line) && len(assets) < 80 {
			assets = append(assets, DiscoveredAsset{Host: line, Protocol: "dns", State: "discovered"})
		}
		if isGitleaks && gitleaksLineRe.MatchString(line) && len(findings) < 15 {
			f := Finding{
				ID:             fmt.Sprintf("gitleaks-%d", len(findings)+1),
				Title:          "Potential Exposed Secret (gitleaks)",
				Category:       "secret",
				Severity:       SeverityHigh,
				Confidence:     0.65,
				Status:         StatusNeedsReview,
				AffectedTarget: target,
				RootCauseKey:   fmt.Sprintf("secret|gitleaks|%s", sanitizeID(truncateStr(line, 40))),
				Description:    redact.Text(line),
				Evidence: []EvidenceItem{{
					Type:      "scanner_output",
					Source:    "gitleaks",
					Summary:   redact.Text(line),
					Timestamp: now,
				}},
				CreatedAt: now,
			}
			enrichFindingMetadata(&f)
			findings = append(findings, f)
		}
		if isJWT && jwtToolHitRe.MatchString(line) && len(findings) < 10 {
			f := Finding{
				ID:             fmt.Sprintf("jwt-%d", len(findings)+1),
				Title:          "Potential JWT Vulnerability (jwt_tool)",
				Category:       "jwt",
				Severity:       SeverityHigh,
				Confidence:     0.7,
				Status:         StatusNeedsReview,
				AffectedTarget: target,
				RootCauseKey:   fmt.Sprintf("jwt|%s", normalizeRootTarget(target)),
				Description:    redact.Text(line),
				Evidence: []EvidenceItem{{
					Type:      "scanner_output",
					Source:    "jwt_tool",
					Summary:   redact.Text(line),
					Timestamp: now,
				}},
				CreatedAt: now,
			}
			enrichFindingMetadata(&f)
			findings = append(findings, f)
		}
		if isArjun {
			if m := arjunParamRe.FindStringSubmatch(line); len(m) == 2 {
				obs = append(obs, Observation{
					Kind:      "discovered_params",
					Target:    target,
					Summary:   redact.Text(m[1]),
					Source:    "arjun",
					Timestamp: now,
				})
			}
		}
		if isSchema && schemathesisErrRe.MatchString(line) && len(findings) < 10 {
			f := Finding{
				ID:             fmt.Sprintf("schema-%d", len(findings)+1),
				Title:          "API Contract / Server Error (schemathesis)",
				Category:       "logic",
				Severity:       SeverityMedium,
				Confidence:     0.6,
				Status:         StatusNeedsReview,
				AffectedTarget: target,
				RootCauseKey:   fmt.Sprintf("schemathesis|%s", normalizeRootTarget(target)),
				Description:    redact.Text(line),
				Evidence: []EvidenceItem{{
					Type:      "scanner_output",
					Source:    "schemathesis",
					Summary:   redact.Text(line),
					Timestamp: now,
				}},
				CreatedAt: now,
			}
			enrichFindingMetadata(&f)
			findings = append(findings, f)
		}
	}

	return assets, endpoints, obs, findings
}

func extractFirstURL(cmd string) string {
	return urlExtractRe.FindString(cmd)
}

// FormatCompactContext builds a concise, token-efficient summary of persisted flow state
// including assets, endpoints, observations, scan health, coverage gaps, and findings.
func FormatCompactContext(flowID int64, store *Store) (string, error) {
	if flowID <= 0 || store == nil {
		return "", fmt.Errorf("invalid flowID or store")
	}
	fa, err := store.Load(flowID)
	if err != nil {
		return "", err
	}
	var b strings.Builder
	fmt.Fprintf(&b, "Flow #%d Context: %d assets, %d endpoints, %d observations, %d findings\n",
		flowID, len(fa.Assets), len(fa.Endpoints), len(fa.Observations), len(fa.Findings))
	for i, a := range fa.Assets {
		if i >= 20 {
			fmt.Fprintf(&b, "... +%d more assets\n", len(fa.Assets)-i)
			break
		}
		fmt.Fprintf(&b, "- ASSET: %s:%d/%s (%s %s)\n", a.Host, a.Port, a.Protocol, a.Service, a.State)
	}
	for i, ep := range fa.Endpoints {
		if i >= 20 {
			fmt.Fprintf(&b, "... +%d more endpoints\n", len(fa.Endpoints)-i)
			break
		}
		fmt.Fprintf(&b, "- ENDPOINT: %s\n", ep)
	}
	for _, f := range fa.Findings {
		fmt.Fprintf(&b, "- FINDING [%s/%s] (%s): %s @ %s\n", f.Severity, f.Status, f.ID, f.Title, f.AffectedTarget)
	}
	if len(fa.Coverage.TestedVulnClasses) > 0 || len(fa.Coverage.FailedChecks) > 0 {
		fmt.Fprintf(&b, "- COVERAGE: tested=[%s] identities=[%s] failed=%d skipped=%d\n",
			strings.Join(fa.Coverage.TestedVulnClasses, ","),
			strings.Join(fa.Coverage.Identities, ","),
			len(fa.Coverage.FailedChecks),
			len(fa.Coverage.SkippedChecks))
	}
	if len(fa.Checkpoints) > 0 {
		last := fa.Checkpoints[len(fa.Checkpoints)-1]
		fmt.Fprintf(&b, "- CHECKPOINT [%s]: %s\n", last.Phase, last.Summary)
	}
	for _, n := range fa.Notes {
		fmt.Fprintf(&b, "- NOTE [%s] %s: %s\n", n.Category, n.Key, n.Value)
	}
	return b.String(), nil
}

// CaptureFromCommandOutput parses known security tool outputs and merges deduplicated
// assets, endpoints, observations, scan statuses, and findings into the flow's store.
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
	newObs := ParseNiktoObservations(output, command, now)
	newObs = append(newObs, ParseHistoricalObservations(output, now)...)
	newRuns := ParseScanStatuses(output, command, now)

	var newFindings []Finding
	newFindings = append(newFindings, ParseUntrustedVerifiedTags(output, now)...)
	newFindings = append(newFindings, ParseNucleiText(output, now)...)
	newFindings = append(newFindings, ParseDalfoxText(output, now)...)
	newFindings = append(newFindings, ParseAuthDiffText(output, now)...)
	newFindings = append(newFindings, ParseWebProbesText(output, now)...)
	newFindings = append(newFindings, ParseTLSIssuesText(output, now)...)
	newFindings = append(newFindings, ParseTrufflehogText(output, now)...)

	extraAssets, extraEps, extraObs, extraFindings := ParseExtraToolOutputs(output, command, now)
	newAssets = append(newAssets, extraAssets...)
	newEndpoints = append(newEndpoints, extraEps...)
	newObs = append(newObs, extraObs...)
	newFindings = append(newFindings, extraFindings...)

	if len(newAssets) == 0 && len(newEndpoints) == 0 && len(newObs) == 0 && len(newFindings) == 0 && len(newRuns) == 0 {
		return nil
	}

	return store.Update(flowID, func(fa *FlowAssessment) (bool, error) {
		changed := mergeAssets(fa, newAssets)
		if mergeEndpoints(fa, newEndpoints) {
			changed = true
		}
		if mergeObservations(fa, newObs) {
			changed = true
		}
		if mergeFindings(fa, newFindings) {
			changed = true
		}
		if len(newRuns) > 0 {
			fa.ScanRuns = append(fa.ScanRuns, newRuns...)
			for _, r := range newRuns {
				lbl := r.Tool + ":" + r.Stage
				if r.Status == "failed" || r.Status == "timed_out" {
					fa.Coverage.FailedChecks = appendUnique(fa.Coverage.FailedChecks, fmt.Sprintf("%s (%s, exit %d)", lbl, r.Status, r.ExitCode))
				} else if r.Status == "skipped" {
					fa.Coverage.SkippedChecks = appendUnique(fa.Coverage.SkippedChecks, lbl)
				}
			}
			changed = true
		}
		return changed, nil
	})
}

// UpsertFinding validates, redacts secrets, enriches CWE/CVSS/remediation, and atomically records a Finding.
func UpsertFinding(flowID int64, f Finding, store *Store) error {
	if flowID <= 0 || store == nil {
		return fmt.Errorf("invalid flowID or store")
	}
	if f.CreatedAt.IsZero() {
		f.CreatedAt = time.Now().UTC()
	}
	f.UpdatedAt = time.Now().UTC()
	if f.ID == "" {
		f.ID = fmt.Sprintf("F-%d", time.Now().UTC().UnixNano())
	}
	f.Redact()
	enrichFindingMetadata(&f)
	if err := f.Validate(); err != nil {
		return err
	}

	return store.Update(flowID, func(fa *FlowAssessment) (bool, error) {
		return mergeFindings(fa, []Finding{f}), nil
	})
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

func mergeObservations(fa *FlowAssessment, incoming []Observation) bool {
	seen := make(map[string]struct{}, len(fa.Observations))
	for _, o := range fa.Observations {
		seen[obsKey(o)] = struct{}{}
	}
	changed := false
	for _, o := range incoming {
		k := obsKey(o)
		if _, ok := seen[k]; ok {
			continue
		}
		seen[k] = struct{}{}
		fa.Observations = append(fa.Observations, o)
		changed = true
	}
	return changed
}

func obsKey(o Observation) string {
	return strings.ToLower(o.Kind + "|" + o.Target + "|" + o.Summary)
}

func assetKey(a DiscoveredAsset) string {
	return fmt.Sprintf("%s|%d|%s", strings.ToLower(a.Host), a.Port, strings.ToLower(a.Protocol))
}

// mergeFindings correlates duplicates by RootCauseKey (falling back to Title+Target),
// appends unique Evidence items without losing prior proof, maintains an append-only
// History log (R8), and NEVER downgrades a higher-ranked verification status.
func mergeFindings(fa *FlowAssessment, incoming []Finding) bool {
	index := make(map[string]int, len(fa.Findings))
	for i, f := range fa.Findings {
		index[findingKey(f)] = i
	}
	changed := false
	for _, f := range incoming {
		f.Redact()
		enrichFindingMetadata(&f)
		now := time.Now().UTC()
		k := findingKey(f)
		idx, ok := index[k]
		if !ok {
			if len(f.History) == 0 {
				src := "unknown"
				if len(f.Evidence) > 0 && f.Evidence[0].Source != "" {
					src = f.Evidence[0].Source
				}
				f.History = append(f.History, FindingHistoryEntry{
					Timestamp: now,
					Source:    src,
					NewState:  f.Status,
					Note:      "initial finding recorded",
				})
			}
			index[k] = len(fa.Findings)
			fa.Findings = append(fa.Findings, f)
			changed = true
			continue
		}

		cur := fa.Findings[idx]
		prevStatus := cur.Status
		statusChanged := false
		// Preserve higher verification status (human_reviewed > impact_verified/confirmed > reproduced > detected/needs_review).
		if statusRank(f.Status) > statusRank(cur.Status) {
			cur.Status = f.Status
			statusChanged = true
		}
		if f.Confidence > cur.Confidence {
			cur.Confidence = f.Confidence
		}
		if f.CVSSScore > cur.CVSSScore {
			cur.CVSSScore = f.CVSSScore
			if f.CVSSVector != "" {
				cur.CVSSVector = f.CVSSVector
			}
		}
		if severityRank(f.Severity) > severityRank(cur.Severity) {
			cur.Severity = f.Severity
		}
		if cur.ReproductionSteps == "" && f.ReproductionSteps != "" {
			cur.ReproductionSteps = f.ReproductionSteps
		}
		if cur.BusinessImpact == "" && f.BusinessImpact != "" {
			cur.BusinessImpact = f.BusinessImpact
		}
		if cur.Remediation == "" && f.Remediation != "" {
			cur.Remediation = f.Remediation
		}
		beforeLen := len(cur.Evidence)
		cur.Evidence = appendUniqueEvidence(cur.Evidence, f.Evidence)
		addedEvidence := len(cur.Evidence) - beforeLen
		cur.RetestHistory = append(cur.RetestHistory, f.RetestHistory...)
		if statusChanged || addedEvidence > 0 {
			src := "merge"
			if len(f.Evidence) > 0 && f.Evidence[0].Source != "" {
				src = f.Evidence[0].Source
			}
			cur.History = append(cur.History, FindingHistoryEntry{
				Timestamp:     now,
				Source:        src,
				PreviousState: prevStatus,
				NewState:      cur.Status,
				Note:          fmt.Sprintf("merged (%d new evidence items)", addedEvidence),
			})
		}
		cur.UpdatedAt = now
		fa.Findings[idx] = cur
		changed = true
	}
	return changed
}

func appendUniqueEvidence(existing, incoming []EvidenceItem) []EvidenceItem {
	seen := make(map[string]struct{}, len(existing))
	for _, ev := range existing {
		seen[ev.Type+"|"+ev.Source+"|"+ev.Summary] = struct{}{}
	}
	for _, ev := range incoming {
		key := ev.Type + "|" + ev.Source + "|" + ev.Summary
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		existing = append(existing, ev)
	}
	return existing
}

func severityRank(s Severity) int {
	switch s {
	case SeverityCritical:
		return 5
	case SeverityHigh:
		return 4
	case SeverityMedium:
		return 3
	case SeverityLow:
		return 2
	case SeverityInfo:
		return 1
	default:
		return 0
	}
}

func findingKey(f Finding) string {
	if strings.TrimSpace(f.RootCauseKey) != "" {
		return "rc|" + strings.ToLower(strings.TrimSpace(f.RootCauseKey))
	}
	return strings.ToLower(strings.TrimSpace(f.Title)) + "|" + strings.ToLower(strings.TrimSpace(f.AffectedTarget))
}
