package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"pentagi/pkg/evidence"
)

// RecordFindingAction is the compact JSON payload accepted by the record_finding tool.
type RecordFindingAction struct {
	Title           string `json:"title" jsonschema:"description=Short descriptive title of the finding"`
	Severity        string `json:"severity" jsonschema:"enum=info,enum=low,enum=medium,enum=high,enum=critical"`
	Status          string `json:"status" jsonschema:"enum=unverified,enum=confirmed,enum=needs_review,enum=false_positive"`
	AffectedTarget  string `json:"affected_target" jsonschema:"description=Affected host, URL, or endpoint"`
	Description     string `json:"description" jsonschema:"description=Technical summary of the vulnerability"`
	Remediation     string `json:"remediation,omitempty" jsonschema:"description=Recommended fix"`
	EvidenceSummary string `json:"evidence_summary" jsonschema:"description=Observed output or proof supporting the finding"`
	EvidenceSource  string `json:"evidence_source,omitempty" jsonschema:"description=Tool or check that produced the evidence"`
}

func handleRecordFinding(flowID int64) ExecutorHandler {
	return func(_ context.Context, _ string, args json.RawMessage) (string, error) {
		var action RecordFindingAction
		if err := json.Unmarshal(args, &action); err != nil {
			return "", fmt.Errorf("failed to unmarshal record_finding args: %w", err)
		}

		source := action.EvidenceSource
		if source == "" {
			source = "agent"
		}

		var items []evidence.EvidenceItem
		if action.EvidenceSummary != "" {
			items = append(items, evidence.EvidenceItem{
				Type:      "agent_observation",
				Source:    source,
				Summary:   action.EvidenceSummary,
				Timestamp: time.Now().UTC(),
			})
		}

		finding := evidence.Finding{
			Title:          action.Title,
			Severity:       evidence.Severity(action.Severity),
			Status:         evidence.ValidationStatus(action.Status),
			AffectedTarget: action.AffectedTarget,
			Description:    action.Description,
			Remediation:    action.Remediation,
			Evidence:       items,
			CreatedAt:      time.Now().UTC(),
		}

		if err := evidence.UpsertFinding(flowID, finding, evidence.DefaultStore()); err != nil {
			return fmt.Sprintf("finding validation failed: %v", err), nil
		}

		return fmt.Sprintf("Recorded %s finding %q (%s) for %s", finding.Severity, finding.Title, finding.Status, finding.AffectedTarget), nil
	}
}

// GetAssessmentContextAction is a no-arg/optional-filter request to retrieve persistent flow context.
type GetAssessmentContextAction struct {
	Reason string `json:"reason,omitempty" jsonschema:"description=Brief note on why persistent context is requested"`
}

func handleGetAssessmentContext(flowID int64) ExecutorHandler {
	return func(_ context.Context, _ string, _ json.RawMessage) (string, error) {
		summary, err := evidence.FormatCompactContext(flowID, evidence.DefaultStore())
		if err != nil {
			return fmt.Sprintf("failed to load assessment context: %v", err), nil
		}
		return summary, nil
	}
}
