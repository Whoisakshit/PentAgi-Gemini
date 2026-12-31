package evidence

import (
	"testing"
	"time"
)

func TestStoreSaveAndLoad(t *testing.T) {
	store := NewStore(t.TempDir())
	fa := &FlowAssessment{
		FlowID: 42,
		Assets: []DiscoveredAsset{
			{Host: "10.10.1.5", Port: 443, Protocol: "tcp", Service: "https", State: "open"},
		},
		Findings: []Finding{
			{
				ID:                "F-100",
				Title:             "Outdated TLS cipher",
				Severity:          SeverityMedium,
				Status:            StatusConfirmed,
				AffectedTarget:    "10.10.1.5:443",
				ReproductionSteps: "Verified TLS 1.0 handshake succeeds via openssl s_client -tls1",
				Evidence: []EvidenceItem{
					{
						Type:      "verified_poc",
						Source:    "openssl",
						Summary:   "TLSv1.0 handshake succeeded",
						Verified:  true,
						Timestamp: time.Now().UTC(),
					},
				},
				CreatedAt: time.Now().UTC(),
			},
		},
	}

	if err := store.Save(fa); err != nil {
		t.Fatalf("Save failed: %v", err)
	}

	loaded, err := store.Load(42)
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	if len(loaded.Assets) != 1 || len(loaded.Findings) != 1 {
		t.Fatalf("unexpected loaded counts: assets=%d findings=%d", len(loaded.Assets), len(loaded.Findings))
	}

	summary := ValidateFindings(loaded.Findings)
	if summary.Confirmed != 1 || len(summary.Errors) != 0 {
		t.Fatalf("unexpected validation summary: %+v", summary)
	}
}

func TestParseNmapGrepable(t *testing.T) {
	sample := `Host: 10.10.1.5 (app.local)	Ports: 22/open/tcp//ssh///, 443/open/tcp//https///	Ignored State: closed (998)`
	assets := ParseNmapGrepable(sample)
	if len(assets) != 2 {
		t.Fatalf("expected 2 assets, got %d", len(assets))
	}
	if assets[0].Host != "10.10.1.5" || assets[0].Port != 22 || assets[0].Service != "ssh" {
		t.Fatalf("unexpected first asset: %+v", assets[0])
	}
	if assets[1].Port != 443 || assets[1].Service != "https" {
		t.Fatalf("unexpected second asset: %+v", assets[1])
	}
}
