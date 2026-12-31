package evidence

import (
	"fmt"
	"strings"

	"pentagi/pkg/redact"
)

// GenerateMarkdownReport produces a structured Markdown assessment report from
// a FlowAssessment, including verification funnel summary, coverage gaps,
// failed/skipped/timed-out scan runs, assets, observations (separated from
// findings), validated findings with redacted HTTP evidence, and provenance.
func GenerateMarkdownReport(fa *FlowAssessment) string {
	if fa == nil {
		return "# Vulnix Assessment Report\n\nNo assessment data provided.\n"
	}

	var b strings.Builder
	summary := ValidateFindings(fa.Findings)

	fmt.Fprintf(&b, "# Vulnix Assessment Report (Flow #%d)\n\n", fa.FlowID)
	b.WriteString("## Executive Summary\n\n")
	fmt.Fprintf(&b, "- **Discovered Assets**: %d | **Endpoints**: %d | **Observations**: %d\n",
		len(fa.Assets), len(fa.Endpoints), len(fa.Observations))
	fmt.Fprintf(&b, "- **Total Findings**: %d\n", summary.Total)
	fmt.Fprintf(&b, "- **Verification Funnel**: Impact Verified: %d | Confirmed: %d | Human Reviewed: %d | Reproduced: %d | Detected: %d | Needs Review: %d | Unverified: %d | False Positive: %d\n\n",
		summary.ImpactVerified, summary.Confirmed, summary.HumanReviewed,
		summary.Reproduced, summary.Detected, summary.NeedsReview,
		summary.Unverified, summary.FalsePositive)

	if len(summary.Errors) > 0 {
		b.WriteString("## QA Validation Warnings\n\n")
		for _, e := range summary.Errors {
			fmt.Fprintf(&b, "- %s\n", e)
		}
		b.WriteString("\n")
	}

	b.WriteString("## Coverage Summary\n\n")
	fmt.Fprintf(&b, "- **Endpoints**: %d discovered / %d tested\n",
		len(fa.Endpoints), len(fa.Coverage.TestedEndpoints))
	if len(fa.Coverage.Identities) > 0 {
		fmt.Fprintf(&b, "- **Identities Tested**: %s\n", strings.Join(fa.Coverage.Identities, ", "))
	} else {
		b.WriteString("- **Identities Tested**: _none recorded (unauthenticated only)_\n")
	}
	if len(fa.Coverage.TestedVulnClasses) > 0 {
		fmt.Fprintf(&b, "- **Vulnerability Classes Tested**: %s\n", strings.Join(fa.Coverage.TestedVulnClasses, ", "))
	}
	if missing := fa.Coverage.MissingVulnClasses(); len(missing) > 0 {
		fmt.Fprintf(&b, "- **Uncovered Classes (Gap)**: %s\n", strings.Join(missing, ", "))
	}
	b.WriteString("\n")

	if len(fa.ScanRuns) > 0 || len(fa.Coverage.FailedChecks) > 0 || len(fa.Coverage.SkippedChecks) > 0 {
		b.WriteString("## Scan Health (Failed / Skipped / Timed-Out Checks)\n\n")
		problemRuns := 0
		for _, r := range fa.ScanRuns {
			if r.Status == "completed" && r.ExitCode == 0 {
				continue
			}
			problemRuns++
			stage := r.Tool
			if r.Stage != "" {
				stage = r.Tool + ":" + r.Stage
			}
			fmt.Fprintf(&b, "- **[%s]** `%s` (exit `%d`)", strings.ToUpper(r.Status), stage, r.ExitCode)
			if r.StderrSnippet != "" {
				fmt.Fprintf(&b, " — %s", redact.Text(r.StderrSnippet))
			}
			b.WriteByte('\n')
		}
		if problemRuns == 0 && len(fa.Coverage.FailedChecks) == 0 && len(fa.Coverage.SkippedChecks) == 0 {
			b.WriteString("_All recorded checks completed with exit code 0._\n")
		} else {
			for _, fc := range fa.Coverage.FailedChecks {
				if problemRuns == 0 {
					fmt.Fprintf(&b, "- **[FAILED]** %s\n", fc)
				}
			}
			for _, sc := range fa.Coverage.SkippedChecks {
				if problemRuns == 0 {
					fmt.Fprintf(&b, "- **[SKIPPED]** %s\n", sc)
				}
			}
		}
		b.WriteByte('\n')
	}

	b.WriteString("## Discovered Assets\n\n")
	if len(fa.Assets) == 0 {
		b.WriteString("_No assets recorded._\n\n")
	} else {
		b.WriteString("| Host | Port | Protocol | Service | State |\n")
		b.WriteString("|---|---|---|---|---|\n")
		for _, a := range fa.Assets {
			fmt.Fprintf(&b, "| %s | %d | %s | %s | %s |\n", a.Host, a.Port, a.Protocol, a.Service, a.State)
		}
		b.WriteString("\n")
	}

	if len(fa.Observations) > 0 {
		b.WriteString("## Observations (Non-Vulnerability Discovery Notes)\n\n")
		for _, obs := range fa.Observations {
			fmt.Fprintf(&b, "- `[%s]` (%s) `%s`: %s\n", obs.Kind, obs.Source, obs.Target, redact.Text(obs.Summary))
		}
		b.WriteString("\n")
	}

	b.WriteString("## Findings\n\n")
	if len(fa.Findings) == 0 {
		b.WriteString("_No findings recorded._\n")
		return b.String()
	}

	for _, f := range fa.Findings {
		fmt.Fprintf(&b, "### [%s] %s (%s)\n\n", strings.ToUpper(string(f.Severity)), f.Title, f.Status)
		fmt.Fprintf(&b, "- **Target**: `%s`\n", f.AffectedTarget)
		if f.Category != "" || f.CWE != "" {
			fmt.Fprintf(&b, "- **Classification**: category=`%s`", f.Category)
			if f.CWE != "" {
				fmt.Fprintf(&b, " | %s", f.CWE)
			}
			if f.CVSSScore > 0 {
				fmt.Fprintf(&b, " | CVSS `%.1f`", f.CVSSScore)
			}
			if f.CVSSVector != "" {
				fmt.Fprintf(&b, " (`%s`)", f.CVSSVector)
			}
			b.WriteByte('\n')
		}
		if f.Confidence > 0 {
			fmt.Fprintf(&b, "- **Confidence**: %.0f%%\n", f.Confidence*100)
		}
		if f.Description != "" {
			fmt.Fprintf(&b, "- **Description**: %s\n", redact.Text(f.Description))
		}
		if f.BusinessImpact != "" {
			fmt.Fprintf(&b, "- **Business Impact**: %s\n", redact.Text(f.BusinessImpact))
		}
		if f.ReproductionSteps != "" {
			fmt.Fprintf(&b, "- **Reproduction Steps**: %s\n", redact.Text(f.ReproductionSteps))
		}
		if f.Remediation != "" {
			fmt.Fprintf(&b, "- **Remediation**: %s\n", f.Remediation)
		}
		if len(f.Evidence) > 0 {
			b.WriteString("- **Evidence**:\n")
			for _, ev := range f.Evidence {
				fmt.Fprintf(&b, "  - `[%s]` (%s): %s\n", ev.Type, ev.Source, redact.Text(ev.Summary))
				if ev.Request != "" {
					fmt.Fprintf(&b, "    - Request: `%s`\n", redact.Text(ev.Request))
				}
				if ev.Response != "" {
					fmt.Fprintf(&b, "    - Response: `%s`\n", redact.Text(ev.Response))
				}
				if ev.NegativeControl != "" {
					fmt.Fprintf(&b, "    - Negative Control: `%s`\n", redact.Text(ev.NegativeControl))
				}
				if ev.ArtifactPath != "" {
					fmt.Fprintf(&b, "    - Artifact: `%s`\n", ev.ArtifactPath)
				}
			}
		}
		if len(f.RetestHistory) > 0 {
			b.WriteString("- **Retest History**:\n")
			for _, rt := range f.RetestHistory {
				fmt.Fprintf(&b, "  - `%s` **%s**: %s\n", rt.TestedAt.Format("2006-01-02 15:04Z"), rt.Verdict, redact.Text(rt.Summary))
			}
		}
		b.WriteString("\n")
	}

	if fa.Provenance.AllowedScope != "" || fa.Provenance.BlockedScope != "" || len(fa.Provenance.ToolVersions) > 0 {
		b.WriteString("## Provenance\n\n")
		if fa.Provenance.AllowedScope != "" {
			fmt.Fprintf(&b, "- **Allowed Scope**: `%s`\n", fa.Provenance.AllowedScope)
		}
		if fa.Provenance.BlockedScope != "" {
			fmt.Fprintf(&b, "- **Blocked Scope**: `%s`\n", fa.Provenance.BlockedScope)
		}
		if len(fa.Provenance.ToolVersions) > 0 {
			b.WriteString("- **Tool Versions**: ")
			parts := make([]string, 0, len(fa.Provenance.ToolVersions))
			for k, v := range fa.Provenance.ToolVersions {
				parts = append(parts, fmt.Sprintf("%s=%s", k, v))
			}
			b.WriteString(strings.Join(parts, ", "))
			b.WriteByte('\n')
		}
	}

	return b.String()
}
