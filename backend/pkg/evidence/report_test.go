package evidence

import (
	"strings"
	"testing"
	"time"
)

func TestGenerateMarkdownReport(t *testing.T) {
	fa := &FlowAssessment{
		FlowID: 7,
		Assets: []DiscoveredAsset{
			{Host: "10.10.1.5", Port: 443, Protocol: "tcp", Service: "https", State: "open"},
		},
		Observations: []Observation{
			{Kind: "nikto_check", Target: "https://10.10.1.5", Summary: "Server: nginx/1.24", Source: "nikto", Timestamp: time.Now().UTC()},
		},
		ScanRuns: []ScanRun{
			{Tool: "web-recon", Stage: "nuclei", Status: "timed_out", ExitCode: 124, StderrSnippet: "hit 55s cap"},
		},
		Findings: []Finding{
			{
				ID:             "F-1",
				Title:          "Missing HSTS Header",
				Category:       "tls",
				Severity:       SeverityLow,
				Status:         StatusConfirmed,
				AffectedTarget: "https://10.10.1.5",
				Description:    "Strict-Transport-Security header is missing.",
				Remediation:    "Add Strict-Transport-Security header.",
				Evidence: []EvidenceItem{
					{
						Type:      "http_exchange",
						Source:    "curl",
						Summary:   "No HSTS header in response",
						Request:   "GET / HTTP/1.1\nAuthorization: Bearer secret999",
						Response:  "HTTP/1.1 200 OK",
						Timestamp: time.Now().UTC(),
					},
				},
				CreatedAt: time.Now().UTC(),
			},
		},
	}

	md := GenerateMarkdownReport(fa)
	for _, expected := range []string{
		"# Vulnix Assessment Report (Flow #7)",
		"## Coverage Summary",
		"## Scan Health (Failed / Skipped / Timed-Out Checks)",
		"`web-recon:nuclei` (exit `124`)",
		"| 10.10.1.5 | 443 | tcp | https | open |",
		"## Observations (Non-Vulnerability Discovery Notes)",
		"### [LOW] Missing HSTS Header (confirmed)",
		"`[http_exchange]` (curl): No HSTS header in response",
	} {
		if !strings.Contains(md, expected) {
			t.Errorf("expected report to contain %q\nGot:\n%s", expected, md)
		}
	}
	if strings.Contains(md, "secret999") {
		t.Fatalf("secret leaked in markdown report:\n%s", md)
	}
}
