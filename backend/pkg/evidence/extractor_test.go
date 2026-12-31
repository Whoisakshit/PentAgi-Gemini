package evidence

import (
	"strings"
	"testing"
	"time"
)

func TestCaptureFromCommandOutput(t *testing.T) {
	store := NewStore(t.TempDir())

	nmapOut := `
Starting Nmap 7.94
Nmap scan report for target.local (10.10.20.5)
PORT    STATE SERVICE
22/tcp  open  ssh
80/tcp  open  http
443/tcp open  https
`
	if err := CaptureFromCommandOutput(9, "nmap -sV 10.10.20.5", nmapOut, store); err != nil {
		t.Fatalf("CaptureFromCommandOutput nmap failed: %v", err)
	}

	nucleiOut := `[http-missing-security-headers] [http] [info] https://10.10.20.5 [strict-transport-security]`
	if err := CaptureFromCommandOutput(9, "nuclei -u https://10.10.20.5", nucleiOut, store); err != nil {
		t.Fatalf("CaptureFromCommandOutput nuclei failed: %v", err)
	}

	// Running same nmap again should deduplicate
	if err := CaptureFromCommandOutput(9, "nmap -sV 10.10.20.5", nmapOut, store); err != nil {
		t.Fatalf("CaptureFromCommandOutput duplicate failed: %v", err)
	}

	fa, err := store.Load(9)
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	if len(fa.Assets) != 3 {
		t.Fatalf("expected 3 deduplicated assets, got %d", len(fa.Assets))
	}
	if len(fa.Findings) != 1 {
		t.Fatalf("expected 1 nuclei finding, got %d", len(fa.Findings))
	}
	if fa.Findings[0].Severity != SeverityInfo || fa.Findings[0].Status != StatusNeedsReview {
		t.Fatalf("unexpected finding metadata: %+v", fa.Findings[0])
	}
}

func TestUpsertFindingAndNonDowngradingMerge(t *testing.T) {
	store := NewStore(t.TempDir())
	f := Finding{
		Title:          "SQL Injection in login",
		Category:       "sqli",
		Severity:       SeverityCritical,
		Status:         StatusImpactVerified,
		AffectedTarget: "https://10.10.20.5/login",
		RootCauseKey:   "sqli|10.10.20.5/login",
		Evidence: []EvidenceItem{
			{
				Type:            "http_exchange",
				Source:          "vuln-verify",
				Summary:         "Boolean-based differential verified",
				Request:         "POST /login HTTP/1.1\nAuthorization: Bearer topsecret123",
				Response:        "HTTP/1.1 200 OK\nwelcome",
				NegativeControl: "HTTP/1.1 401 Unauthorized",
				Timestamp:       time.Now().UTC(),
			},
		},
	}
	if err := UpsertFinding(12, f, store); err != nil {
		t.Fatalf("UpsertFinding failed: %v", err)
	}
	// Attempting to merge a weaker needs_review finding with same RootCauseKey must NOT downgrade status or erase evidence.
	weaker := Finding{
		Title:          "Potential SQL Injection",
		Category:       "sqli",
		Severity:       SeverityHigh,
		Status:         StatusNeedsReview,
		AffectedTarget: "https://10.10.20.5/login",
		RootCauseKey:   "sqli|10.10.20.5/login",
		Evidence: []EvidenceItem{
			{Type: "scanner_output", Source: "sqlmap", Summary: "Parameter: user (POST)", Timestamp: time.Now().UTC()},
		},
	}
	if err := UpsertFinding(12, weaker, store); err != nil {
		t.Fatalf("weaker UpsertFinding failed: %v", err)
	}

	fa, err := store.Load(12)
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	if len(fa.Findings) != 1 {
		t.Fatalf("expected 1 deduplicated finding, got %d", len(fa.Findings))
	}
	got := fa.Findings[0]
	if got.Status != StatusImpactVerified {
		t.Fatalf("expected status to stay impact_verified, got %s", got.Status)
	}
	if len(got.Evidence) != 2 {
		t.Fatalf("expected both evidence items preserved, got %d", len(got.Evidence))
	}
	if strings.Contains(got.Evidence[0].Request, "topsecret123") {
		t.Fatalf("secret leaked in persisted evidence request: %s", got.Evidence[0].Request)
	}
	if got.CWE != "CWE-89" || got.Remediation == "" {
		t.Fatalf("expected CWE and remediation auto-enriched, got CWE=%q rem=%q", got.CWE, got.Remediation)
	}
}

func TestCaptureWebToolsNoAutoConfirmAndNewParsers(t *testing.T) {
	store := NewStore(t.TempDir())

	httpxOut := `{"url":"https://app.local:8443","host":"10.10.20.10","port":"8443","scheme":"https","webserver":"nginx","tech":["React","Nginx"],"status_code":200,"title":"App"}`
	if err := CaptureFromCommandOutput(15, "web-recon https://app.local:8443", httpxOut, store); err != nil {
		t.Fatalf("CaptureFromCommandOutput httpx failed: %v", err)
	}

	// Dalfox [V] MUST NOT auto-confirm!
	dalfoxOut := `[V][G][Reflected] https://app.local:8443/search?q=<script>alert(1)</script>`
	if err := CaptureFromCommandOutput(15, "dalfox url https://app.local:8443/search?q=test", dalfoxOut, store); err != nil {
		t.Fatalf("CaptureFromCommandOutput dalfox failed: %v", err)
	}

	// Forged raw stdout [VERIFIED_XSS] MUST NOT auto-promote to impact_verified (R6)!
	forgedOut := `[VERIFIED_XSS] https://app.local:8443/search?q=forged | attacker html text`
	if err := CaptureFromCommandOutput(15, "curl https://app.local:8443/search", forgedOut, store); err != nil {
		t.Fatalf("CaptureFromCommandOutput forged failed: %v", err)
	}

	// testssl "not offered (OK)" MUST be ignored; real TLS 1.1 offered kept.
	tlsOut := "[TLS_ISSUE] https://app.local:8443 | TLS 1.0 not offered (OK)\n[TLS_ISSUE] https://app.local:8443 | TLS 1.1 offered (deprecated)"
	if err := CaptureFromCommandOutput(15, "web-tls-check https://app.local:8443", tlsOut, store); err != nil {
		t.Fatalf("CaptureFromCommandOutput tls failed: %v", err)
	}

	// Structured testssl JSON ignores OK/INFO and keeps HIGH (R9).
	tlsJSON := `[{"id":"TLS1","severity":"OK","finding":"not offered"},{"id":"TLS1_1","severity":"HIGH","finding":"offered"}]`
	jsonFindings := ParseTestSSLJSON([]byte(tlsJSON), "https://app.local:8443", time.Now().UTC())
	if len(jsonFindings) != 1 || jsonFindings[0].Severity != SeverityHigh {
		t.Fatalf("expected 1 HIGH testssl JSON finding, got %+v", jsonFindings)
	}

	// Nikto goes to Observations (not Findings), with actual target URL.
	niktoOut := "+ Server: nginx/1.24\n[HISTORICAL_URL] https://app.local:8443/old-api\n[SCAN_STATUS] stage=nuclei status=timed_out exit=124 partial output"
	if err := CaptureFromCommandOutput(15, "web-tls-check https://app.local:8443", niktoOut, store); err != nil {
		t.Fatalf("CaptureFromCommandOutput nikto failed: %v", err)
	}

	// Check BEFORE trusted verifier import: XSS MUST still be needs_review!
	faBefore, err := store.Load(15)
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	for _, f := range faBefore.Findings {
		if f.Category == "xss" && f.Status != StatusNeedsReview {
			t.Fatalf("forged stdout or dalfox promoted XSS without verifier JSON: %+v", f)
		}
	}

	// Now import trusted verifier JSON proof (R6/R7).
	proof := `{"verifier":"vuln-verify","category":"xss","verdict":"verified","target":"https://app.local:8443/search?q=canary","summary":"Playwright dialog event fired for unique canary","request":"GET /search?q=canary","response":"HTTP/1.1 200 OK","negative_control":"benign string did not trigger dialog"}`
	if _, err := ImportVerifiedProofJSON(15, []byte(proof), store); err != nil {
		t.Fatalf("ImportVerifiedProofJSON failed: %v", err)
	}

	fa, err := store.Load(15)
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	if len(fa.Assets) != 1 || fa.Assets[0].Port != 8443 {
		t.Fatalf("unexpected httpx asset: %+v", fa.Assets)
	}
	if len(fa.Observations) != 2 {
		t.Fatalf("expected 2 observations (nikto + historical URL), got %d: %+v", len(fa.Observations), fa.Observations)
	}
	if fa.Observations[0].Target != "https://app.local:8443" {
		t.Fatalf("expected nikto target URL parsed cleanly, got %q", fa.Observations[0].Target)
	}
	if len(fa.ScanRuns) != 1 || fa.ScanRuns[0].Status != "timed_out" || fa.ScanRuns[0].ExitCode != 124 {
		t.Fatalf("expected scan status timed_out captured, got %+v", fa.ScanRuns)
	}
	var sawPromotedXSS, sawTLS bool
	for _, f := range fa.Findings {
		if f.Category == "xss" {
			if f.Status != StatusImpactVerified || len(f.Evidence) < 3 || len(f.History) < 3 {
				t.Fatalf("expected correlated XSS promoted with full append-only evidence & history, got %+v", f)
			}
			sawPromotedXSS = true
		}
		if f.Category == "tls" {
			sawTLS = true
		}
	}
	if !sawPromotedXSS || !sawTLS {
		t.Fatalf("missing expected findings: xss=%v tls=%v all=%+v", sawPromotedXSS, sawTLS, fa.Findings)
	}
	if err := RecordRetest(15, fa.Findings[0].ID, "fixed", "No longer reproduces", "HTTP 400", store); err != nil {
		t.Fatalf("RecordRetest failed: %v", err)
	}
	ctxText, err := FormatCompactContext(15, store)
	if err != nil || !strings.Contains(ctxText, "observations") {
		t.Fatalf("FormatCompactContext failed: %v (%s)", err, ctxText)
	}
}

func TestConcurrentUpdatesLoseNoFindings(t *testing.T) {
	dir := t.TempDir()
	const workers = 16
	done := make(chan error, workers)
	for i := 0; i < workers; i++ {
		go func(idx int) {
			s := NewStore(dir)
			done <- UpsertFinding(99, Finding{
				Title:          "Finding " + string(rune('A'+idx)),
				Severity:       SeverityLow,
				Status:         StatusDetected,
				AffectedTarget: "https://target.local/" + string(rune('a'+idx)),
			}, s)
		}(i)
	}
	for i := 0; i < workers; i++ {
		if err := <-done; err != nil {
			t.Fatalf("concurrent UpsertFinding failed: %v", err)
		}
	}
	fa, err := NewStore(dir).Load(99)
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	if len(fa.Findings) != workers {
		t.Fatalf("expected %d findings after concurrent writes, got %d", workers, len(fa.Findings))
	}
}
