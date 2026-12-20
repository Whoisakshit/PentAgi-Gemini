package evidence

import (
	"testing"
	"time"
)

func TestFindingValidate(t *testing.T) {
	valid := &Finding{
		ID:             "F-001",
		Title:          "Missing security header",
		Severity:       SeverityLow,
		Status:         StatusConfirmed,
		AffectedTarget: "https://example.local",
		Evidence: []EvidenceItem{
			{
				Type:      "http_header",
				Source:    "manual_check",
				Summary:   "Strict-Transport-Security header not present",
				Timestamp: time.Now().UTC(),
			},
		},
		CreatedAt: time.Now().UTC(),
	}

	if err := valid.Validate(); err != nil {
		t.Fatalf("expected valid finding, got error: %v", err)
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
