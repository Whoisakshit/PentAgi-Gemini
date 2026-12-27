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
		Findings: []Finding{
			{
				ID:             "F-1",
				Title:          "Missing HSTS Header",
				Severity:       SeverityLow,
				Status:         StatusConfirmed,
				AffectedTarget: "https://10.10.1.5",
				Description:    "Strict-Transport-Security header is missing.",
				Remediation:    "Add Strict-Transport-Security header.",
				Evidence: []EvidenceItem{
					{Type: "http_header", Source: "curl", Summary: "No HSTS header in response", Timestamp: time.Now().UTC()},
				},
				CreatedAt: time.Now().UTC(),
			},
		},
	}

	md := GenerateMarkdownReport(fa)
	for _, expected := range []string{
		"# PentAGI Assessment Report (Flow #7)",
		"| 10.10.1.5 | 443 | tcp | https | open |",
		"### [LOW] Missing HSTS Header (confirmed)",
		"`[http_header]` (curl): No HSTS header in response",
	} {
		if !strings.Contains(md, expected) {
			t.Errorf("expected report to contain %q\nGot:\n%s", expected, md)
		}
	}
}
