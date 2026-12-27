package evidence

import (
	"errors"
	"strings"
	"time"
)

// ValidationStatus tracks the verification state of a finding before reporting.
type ValidationStatus string

const (
	StatusUnverified    ValidationStatus = "unverified"
	StatusConfirmed     ValidationStatus = "confirmed"
	StatusFalsePositive ValidationStatus = "false_positive"
	StatusNeedsReview   ValidationStatus = "needs_review"
)

// Severity represents normalized risk severity.
type Severity string

const (
	SeverityInfo     Severity = "info"
	SeverityLow      Severity = "low"
	SeverityMedium   Severity = "medium"
	SeverityHigh     Severity = "high"
	SeverityCritical Severity = "critical"
)

// EvidenceItem links a concrete artifact (command output, HTTP exchange, log excerpt)
// to a finding.
type EvidenceItem struct {
	Type      string    `json:"type"`
	Source    string    `json:"source"`
	Summary   string    `json:"summary"`
	Reference string    `json:"reference,omitempty"`
	Timestamp time.Time `json:"timestamp"`
}

// Finding represents a structured, validated security finding.
type Finding struct {
	ID             string           `json:"id"`
	Title          string           `json:"title"`
	Severity       Severity         `json:"severity"`
	Status         ValidationStatus `json:"status"`
	Description    string           `json:"description"`
	AffectedTarget string           `json:"affected_target"`
	Remediation    string           `json:"remediation,omitempty"`
	Evidence       []EvidenceItem   `json:"evidence"`
	CreatedAt      time.Time        `json:"created_at"`
}

// Validate checks that a finding has the minimum required fields and, when marked
// confirmed, includes at least one piece of supporting evidence.
func (f *Finding) Validate() error {
	if strings.TrimSpace(f.Title) == "" {
		return errors.New("finding title is required")
	}
	if strings.TrimSpace(f.AffectedTarget) == "" {
		return errors.New("finding affected_target is required")
	}
	if !isValidSeverity(f.Severity) {
		return errors.New("invalid finding severity")
	}
	if !isValidStatus(f.Status) {
		return errors.New("invalid finding validation status")
	}
	if f.Status == StatusConfirmed && len(f.Evidence) == 0 {
		return errors.New("confirmed findings must include at least one evidence item")
	}
	return nil
}

func isValidSeverity(s Severity) bool {
	switch s {
	case SeverityInfo, SeverityLow, SeverityMedium, SeverityHigh, SeverityCritical:
		return true
	default:
		return false
	}
}

func isValidStatus(s ValidationStatus) bool {
	switch s {
	case StatusUnverified, StatusConfirmed, StatusFalsePositive, StatusNeedsReview:
		return true
	default:
		return false
	}
}
