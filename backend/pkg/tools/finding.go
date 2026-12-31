package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"pentagi/pkg/evidence"
)

// RecordFindingAction is the structured JSON payload accepted by record_finding.
// Per R7, agents cannot self-promote to 'confirmed' or 'impact_verified' via this
// tool; those states are reserved for structured verifier proof imports
// (ImportVerifiedProofJSON) and human review.
type RecordFindingAction struct {
	Title             string  `json:"title" jsonschema:"description=Short descriptive title of the finding"`
	Category          string  `json:"category,omitempty" jsonschema:"description=Normalized category e.g. sqli, xss, ssrf, idor, auth, jwt, oauth, ssti, xxe, csrf, cors, graphql, race, logic, tls, secret, sast, sca, iac, mobile"`
	CWE               string  `json:"cwe,omitempty" jsonschema:"description=Optional CWE identifier e.g. CWE-79"`
	Severity          string  `json:"severity" jsonschema:"enum=info,enum=low,enum=medium,enum=high,enum=critical"`
	CVSSScore         float64 `json:"cvss_score,omitempty" jsonschema:"description=Optional CVSS v3.1 base score (0.0-10.0)"`
	CVSSVector        string  `json:"cvss_vector,omitempty" jsonschema:"description=Optional CVSS v3.1 vector string"`
	Confidence        float64 `json:"confidence,omitempty" jsonschema:"description=Optional confidence (0.0-1.0)"`
	Status            string  `json:"status" jsonschema:"enum=detected,enum=reproduced,enum=unverified,enum=needs_review,enum=false_positive"`
	AffectedTarget    string  `json:"affected_target" jsonschema:"description=Affected host, URL, or endpoint"`
	RootCauseKey      string  `json:"root_cause_key,omitempty" jsonschema:"description=Stable deduplication key for correlating duplicate hits"`
	Description       string  `json:"description" jsonschema:"description=Technical summary of the vulnerability"`
	BusinessImpact    string  `json:"business_impact,omitempty" jsonschema:"description=Concrete business/security impact"`
	ReproductionSteps string  `json:"reproduction_steps,omitempty" jsonschema:"description=Exact repeatable reproduction steps"`
	Remediation       string  `json:"remediation,omitempty" jsonschema:"description=Recommended fix"`
	EvidenceSummary   string  `json:"evidence_summary" jsonschema:"description=Observed output or proof supporting the finding"`
	EvidenceSource    string  `json:"evidence_source,omitempty" jsonschema:"description=Tool or check that produced the evidence"`
	Request           string  `json:"request,omitempty" jsonschema:"description=Redacted raw HTTP request or input payload"`
	Response          string  `json:"response,omitempty" jsonschema:"description=Redacted raw HTTP response excerpt"`
	Baseline          string  `json:"baseline,omitempty" jsonschema:"description=Baseline benign request/response summary"`
	NegativeControl   string  `json:"negative_control,omitempty" jsonschema:"description=Negative-control check proving the condition is specific"`
	ArtifactPath      string  `json:"artifact_path,omitempty" jsonschema:"description=Path to saved artifact inside /work/..."`
}

func handleRecordFinding(flowID int64) ExecutorHandler {
	return func(_ context.Context, _ string, args json.RawMessage) (string, error) {
		var action RecordFindingAction
		if err := json.Unmarshal(args, &action); err != nil {
			return "", fmt.Errorf("failed to unmarshal record_finding args: %w", err)
		}

		// R7: Block agent self-promotion to confirmed/impact_verified/human_reviewed.
		requestedStatus := strings.ToLower(strings.TrimSpace(action.Status))
		downgradeNote := ""
		switch requestedStatus {
		case "confirmed", "impact_verified", "human_reviewed":
			requestedStatus = string(evidence.StatusReproduced)
			downgradeNote = " (downgraded from " + action.Status + " to reproduced; only structured verifier JSON proof or human review may set confirmed/impact_verified/human_reviewed)"
		}

		source := action.EvidenceSource
		if source == "" {
			source = "agent"
		}

		var items []evidence.EvidenceItem
		if strings.TrimSpace(action.EvidenceSummary) != "" {
			evType := "agent_observation"
			if strings.TrimSpace(action.Request) != "" && strings.TrimSpace(action.Response) != "" {
				evType = "http_exchange"
			}
			items = append(items, evidence.EvidenceItem{
				Type:            evType,
				Source:          source,
				Summary:         action.EvidenceSummary,
				Request:         action.Request,
				Response:        action.Response,
				Baseline:        action.Baseline,
				NegativeControl: action.NegativeControl,
				ArtifactPath:    action.ArtifactPath,
				Timestamp:       time.Now().UTC(),
			})
		}

		finding := evidence.Finding{
			Title:             action.Title,
			Category:          action.Category,
			CWE:               action.CWE,
			Severity:          evidence.Severity(action.Severity),
			CVSSScore:         action.CVSSScore,
			CVSSVector:        action.CVSSVector,
			Confidence:        action.Confidence,
			Status:            evidence.ValidationStatus(requestedStatus),
			AffectedTarget:    action.AffectedTarget,
			RootCauseKey:      action.RootCauseKey,
			Description:       action.Description,
			BusinessImpact:    action.BusinessImpact,
			ReproductionSteps: action.ReproductionSteps,
			Remediation:       action.Remediation,
			Evidence:          items,
			CreatedAt:         time.Now().UTC(),
		}

		if err := evidence.UpsertFinding(flowID, finding, evidence.DefaultStore()); err != nil {
			return fmt.Sprintf("finding validation failed: %v", err), nil
		}

		return fmt.Sprintf("Recorded %s finding %q (%s) for %s%s", finding.Severity, finding.Title, finding.Status, finding.AffectedTarget, downgradeNote), nil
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

// ImportVerifierProofAction imports a structured JSON artifact produced by vuln-verify
// (or another trusted verifier) stored inside /work/.vulnix-proofs/ or passed as a path.
type ImportVerifierProofAction struct {
	ProofPath string `json:"proof_path" jsonschema:"description=Absolute path inside the worker container to the verifier JSON proof file (e.g. /work/proofs/xss-1.json)"`
}

func handleImportVerifierProof(flowID int64, term *terminal) ExecutorHandler {
	return func(ctx context.Context, _ string, args json.RawMessage) (string, error) {
		var action ImportVerifierProofAction
		if err := json.Unmarshal(args, &action); err != nil {
			return "", fmt.Errorf("failed to unmarshal import_verifier_proof args: %w", err)
		}
		p := strings.TrimSpace(action.ProofPath)
		if !strings.HasPrefix(p, "/work/") && !strings.HasPrefix(p, "/tmp/vulnix-proofs/") {
			return "rejected: proof_path must be under /work/ or /tmp/vulnix-proofs/", nil
		}
		raw, err := term.ReadFile(ctx, flowID, p)
		if err != nil {
			return fmt.Sprintf("failed to read proof file %q: %v", p, err), nil
		}
		f, err := evidence.ImportVerifiedProofJSON(flowID, []byte(raw), evidence.DefaultStore())
		if err != nil {
			return fmt.Sprintf("verifier proof rejected: %v", err), nil
		}
		return fmt.Sprintf("Verifier proof accepted: %s (%s) @ %s [%s]", f.Title, f.Severity, f.AffectedTarget, f.Status), nil
	}
}

// UpdateCoverageAction lets the agent record tested endpoints, identities, and vuln classes.
type UpdateCoverageAction struct {
	TargetOrigin    string   `json:"target_origin,omitempty" jsonschema:"description=Primary target origin e.g. https://target.local"`
	TestedEndpoints []string `json:"tested_endpoints,omitempty" jsonschema:"description=Endpoints actively tested"`
	Identities      []string `json:"identities,omitempty" jsonschema:"description=Non-secret identity labels tested e.g. unauth, user_a, user_b, admin"`
	VulnClasses     []string `json:"vuln_classes,omitempty" jsonschema:"description=Vulnerability classes actually tested e.g. recon, tls, xss, sqli, idor, auth, race, csrf, ssrf"`
	CheckpointPhase string   `json:"checkpoint_phase,omitempty" jsonschema:"description=Optional phase name to persist a checkpoint"`
	CheckpointNote  string   `json:"checkpoint_note,omitempty" jsonschema:"description=Optional short progress summary for resuming"`
}

func handleUpdateCoverage(flowID int64) ExecutorHandler {
	return func(_ context.Context, _ string, args json.RawMessage) (string, error) {
		var action UpdateCoverageAction
		if err := json.Unmarshal(args, &action); err != nil {
			return "", fmt.Errorf("failed to unmarshal update_coverage args: %w", err)
		}
		store := evidence.DefaultStore()
		if err := evidence.UpdateCoverage(flowID, action.TargetOrigin, action.TestedEndpoints, action.Identities, action.VulnClasses, store); err != nil {
			return fmt.Sprintf("failed to update coverage: %v", err), nil
		}
		if strings.TrimSpace(action.CheckpointPhase) != "" {
			_ = evidence.SaveCheckpoint(flowID, action.CheckpointPhase, action.CheckpointNote, nil, store)
		}
		fa, err := store.Load(flowID)
		if err != nil {
			return "coverage updated", nil
		}
		missing := fa.Coverage.MissingVulnClasses()
		return fmt.Sprintf("Coverage updated: %d endpoints tested, %d identities, %d classes covered. Remaining gaps: [%s]",
			len(fa.Coverage.TestedEndpoints), len(fa.Coverage.Identities), len(fa.Coverage.TestedVulnClasses), strings.Join(missing, ", ")), nil
	}
}
