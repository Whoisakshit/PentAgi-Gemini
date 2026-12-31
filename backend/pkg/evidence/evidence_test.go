package evidence

import (
	"testing"
	"time"
)

func TestFindingValidate(t *testing.T) {
	valid := &Finding{
		ID:                "F-001",
		Title:             "Missing security header",
		Severity:          SeverityLow,
		Status:            StatusConfirmed,
		AffectedTarget:    "https://example.local",
		ReproductionSteps: "Run curl -I https://example.local and observe HSTS is absent.",
		Evidence: []EvidenceItem{
			{
				Type:      "http_exchange",
				Source:    "manual_check",
				Summary:   "Strict-Transport-Security header not present",
				Request:   "GET / HTTP/1.1\nHost: example.local",
				Response:  "HTTP/1.1 200 OK\nServer: nginx",
				Timestamp: time.Now().UTC(),
			},
		},
		CreatedAt: time.Now().UTC(),
	}

	if err := valid.Validate(); err != nil {
		t.Fatalf("expected valid finding, got error: %v", err)
	}

	// Bare scanner output alone must NOT pass confirmed or impact_verified gate.
	bareScanner := &Finding{
		ID:             "F-002",
		Title:          "Scanner XSS hit",
		Severity:       SeverityHigh,
		Status:         StatusConfirmed,
		AffectedTarget: "https://example.local/search",
		Evidence: []EvidenceItem{
			{Type: "scanner_output", Source: "dalfox", Summary: "[V] reflected", Timestamp: time.Now().UTC()},
		},
	}
	if err := bareScanner.Validate(); err == nil {
		t.Fatal("expected error for confirmed finding backed only by bare scanner_output")
	}
	bareScanner.Status = StatusImpactVerified
	if err := bareScanner.Validate(); err == nil {
		t.Fatal("expected error for impact_verified finding backed only by bare scanner_output")
	}
	bareScanner.Status = StatusNeedsReview
	if err := bareScanner.Validate(); err != nil {
		t.Fatalf("expected needs_review scanner finding to pass, got: %v", err)
	}

	noEvidence := *valid
	noEvidence.Evidence = nil
	if err := noEvidence.Validate(); err == nil {
		t.Fatal("expected error for confirmed finding without evidence")
	}

	unverified := noEvidence
	unverified.Status = StatusUnverified
	if err := unverified.Validate(); err != nil {
		t.Fatalf("expected unverified finding without evidence to be allowed, got: %v", err)
	}
}
