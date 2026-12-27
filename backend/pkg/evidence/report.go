package evidence

import (
	"fmt"
	"strings"
)

// GenerateMarkdownReport produces a structured Markdown assessment report from
// a FlowAssessment, including QA validation summary, discovered assets, and
// validated findings with supporting evidence.
func GenerateMarkdownReport(fa *FlowAssessment) string {
	if fa == nil {
		return "# PentAGI Assessment Report\n\nNo assessment data provided.\n"
	}

	var b strings.Builder
	summary := ValidateFindings(fa.Findings)

	fmt.Fprintf(&b, "# PentAGI Assessment Report (Flow #%d)\n\n", fa.FlowID)
	b.WriteString("## Executive Summary\n\n")
	fmt.Fprintf(&b, "- **Discovered Assets**: %d\n", len(fa.Assets))
	fmt.Fprintf(&b, "- **Total Findings**: %d\n", summary.Total)
	fmt.Fprintf(&b, "- **Confirmed**: %d | **Needs Review**: %d | **Unverified**: %d | **False Positive**: %d\n\n",
		summary.Confirmed, summary.NeedsReview, summary.Unverified, summary.FalsePositive)

	if len(summary.Errors) > 0 {
		b.WriteString("## QA Validation Warnings\n\n")
		for _, e := range summary.Errors {
			fmt.Fprintf(&b, "- %s\n", e)
		}
		b.WriteString("\n")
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

	b.WriteString("## Findings\n\n")
	if len(fa.Findings) == 0 {
		b.WriteString("_No findings recorded._\n")
		return b.String()
	}

	for _, f := range fa.Findings {
		fmt.Fprintf(&b, "### [%s] %s (%s)\n\n", strings.ToUpper(string(f.Severity)), f.Title, f.Status)
		fmt.Fprintf(&b, "- **Target**: `%s`\n", f.AffectedTarget)
		if f.Description != "" {
			fmt.Fprintf(&b, "- **Description**: %s\n", f.Description)
		}
		if f.Remediation != "" {
			fmt.Fprintf(&b, "- **Remediation**: %s\n", f.Remediation)
		}
		if len(f.Evidence) > 0 {
			b.WriteString("- **Evidence**:\n")
			for _, ev := range f.Evidence {
				fmt.Fprintf(&b, "  - `[%s]` (%s): %s\n", ev.Type, ev.Source, ev.Summary)
			}
		}
		b.WriteString("\n")
	}

	return b.String()
}
