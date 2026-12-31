package evidence

import (
	"errors"
	"strings"
	"time"

	"pentagi/pkg/redact"
)

// ValidationStatus tracks the verification state of a finding before reporting.
// Includes both the Vulnix 2.0 verification funnel states (detected, reproduced,
// impact_verified, human_reviewed) and legacy PentAGI states for compatibility.
type ValidationStatus string

const (
	StatusDetected       ValidationStatus = "detected"
	StatusReproduced     ValidationStatus = "reproduced"
	StatusImpactVerified ValidationStatus = "impact_verified"
	StatusHumanReviewed  ValidationStatus = "human_reviewed"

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

// EvidenceItem links a concrete, secret-redacted artifact (HTTP exchange,
// negative control, browser execution event, state diff, or log excerpt) to a finding.
type EvidenceItem struct {
	Type            string    `json:"type"`
	Source          string    `json:"source"`
	Summary         string    `json:"summary"`
	Reference       string    `json:"reference,omitempty"`
	Request         string    `json:"request,omitempty"`
	Response        string    `json:"response,omitempty"`
	Baseline        string    `json:"baseline,omitempty"`
	NegativeControl string    `json:"negative_control,omitempty"`
	ArtifactPath    string    `json:"artifact_path,omitempty"`
	ExitCode        *int      `json:"exit_code,omitempty"`
	Verified        bool      `json:"verified,omitempty"`
	Timestamp       time.Time `json:"timestamp"`
}

// RetestRecord records the outcome of re-running verification after remediation.
type RetestRecord struct {
	TestedAt time.Time `json:"tested_at"`
	Verdict  string    `json:"verdict"` // "fixed", "still_vulnerable", "inconclusive"
	Summary  string    `json:"summary"`
	Evidence string    `json:"evidence,omitempty"`
}

// FindingHistoryEntry is an append-only audit record capturing every status,
// severity, confidence, or evidence update on a Finding (R8).
type FindingHistoryEntry struct {
	Timestamp     time.Time        `json:"timestamp"`
	Source        string           `json:"source"`
	PreviousState ValidationStatus `json:"previous_state,omitempty"`
	NewState      ValidationStatus `json:"new_state"`
	Note          string           `json:"note"`
}

// Finding represents a structured, evidence-backed security finding.
type Finding struct {
	ID                string                `json:"id"`
	Title             string                `json:"title"`
	Category          string                `json:"category,omitempty"`
	CWE               string                `json:"cwe,omitempty"`
	Severity          Severity              `json:"severity"`
	CVSSScore         float64               `json:"cvss_score,omitempty"`
	CVSSVector        string                `json:"cvss_vector,omitempty"`
	Confidence        float64               `json:"confidence,omitempty"`
	Status            ValidationStatus      `json:"status"`
	Description       string                `json:"description"`
	BusinessImpact    string                `json:"business_impact,omitempty"`
	AffectedTarget    string                `json:"affected_target"`
	RootCauseKey      string                `json:"root_cause_key,omitempty"`
	ReproductionSteps string                `json:"reproduction_steps,omitempty"`
	Remediation       string                `json:"remediation,omitempty"`
	Evidence          []EvidenceItem        `json:"evidence"`
	History           []FindingHistoryEntry `json:"history,omitempty"`
	RetestHistory     []RetestRecord        `json:"retest_history,omitempty"`
	CreatedAt         time.Time             `json:"created_at"`
	UpdatedAt         time.Time             `json:"updated_at,omitempty"`
}

// Redact removes sensitive headers, cookies, tokens, and API keys from all text fields.
func (f *Finding) Redact() {
	if f == nil {
		return
	}
	f.Description = redact.Text(f.Description)
	f.ReproductionSteps = redact.Text(f.ReproductionSteps)
	f.BusinessImpact = redact.Text(f.BusinessImpact)
	for i := range f.Evidence {
		f.Evidence[i].Summary = redact.Text(f.Evidence[i].Summary)
		f.Evidence[i].Request = redact.Text(f.Evidence[i].Request)
		f.Evidence[i].Response = redact.Text(f.Evidence[i].Response)
		f.Evidence[i].Baseline = redact.Text(f.Evidence[i].Baseline)
		f.Evidence[i].NegativeControl = redact.Text(f.Evidence[i].NegativeControl)
	}
	for i := range f.RetestHistory {
		f.RetestHistory[i].Summary = redact.Text(f.RetestHistory[i].Summary)
		f.RetestHistory[i].Evidence = redact.Text(f.RetestHistory[i].Evidence)
	}
}

// statusRank returns the verification strength rank used to prevent weaker scanner
// outputs from downgrading previously reproduced or verified findings.
func statusRank(s ValidationStatus) int {
	switch s {
	case StatusHumanReviewed:
		return 5
	case StatusImpactVerified:
		return 4
	case StatusConfirmed:
		return 4
	case StatusReproduced:
		return 3
	case StatusFalsePositive:
		return 3
	case StatusNeedsReview:
		return 2
	case StatusDetected:
		return 2
	case StatusUnverified:
		return 1
	default:
		return 0
	}
}

func isStrongProofItem(ev EvidenceItem) bool {
	if ev.Verified {
		return true
	}
	if strings.TrimSpace(ev.Request) != "" && strings.TrimSpace(ev.Response) != "" {
		return true
	}
	if strings.TrimSpace(ev.NegativeControl) != "" && strings.TrimSpace(ev.Summary) != "" {
		return true
	}
	switch strings.ToLower(strings.TrimSpace(ev.Type)) {
	case "verified_poc", "http_exchange", "browser_execution", "state_diff_proof", "oob_callback", "retest_proof":
		return strings.TrimSpace(ev.Summary) != ""
	default:
		return false
	}
}

// Validate checks minimum required fields and enforces the independent proof gate
// for reproduced, confirmed, and impact_verified findings.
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
	if f.CVSSScore < 0 || f.CVSSScore > 10 {
		return errors.New("cvss_score must be between 0.0 and 10.0")
	}
	if f.Confidence < 0 || f.Confidence > 1 {
		return errors.New("confidence must be between 0.0 and 1.0")
	}

	switch f.Status {
	case StatusReproduced:
		if len(f.Evidence) == 0 {
			return errors.New("reproduced findings must include at least one evidence item")
		}
		if strings.TrimSpace(f.ReproductionSteps) == "" && !f.hasProofEvidence() {
			return errors.New("reproduced findings require reproduction_steps or concrete request/response/proof evidence")
		}
	case StatusConfirmed, StatusImpactVerified:
		if len(f.Evidence) == 0 {
			return errors.New("confirmed/impact_verified findings must include at least one evidence item")
		}
		if !f.hasProofEvidence() && strings.TrimSpace(f.ReproductionSteps) == "" {
			return errors.New("confirmed/impact_verified findings cannot rely on bare scanner output alone; include request+response, negative_control, verified_poc/browser_execution/state_diff_proof/oob_callback evidence, or reproduction_steps")
		}
	}
	return nil
}

func (f *Finding) hasProofEvidence() bool {
	for _, ev := range f.Evidence {
		if isStrongProofItem(ev) {
			return true
		}
	}
	return false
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
	case StatusDetected, StatusReproduced, StatusImpactVerified, StatusHumanReviewed,
		StatusUnverified, StatusConfirmed, StatusFalsePositive, StatusNeedsReview:
		return true
	default:
		return false
	}
}
