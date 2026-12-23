package doctor

import (
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"
)

// ReportSchema is the versioned org/repo doctor JSON schema.
const ReportSchema = "mc-doctor-report-v1"

// Closed probe ids for the M5-A core report.
const (
	ProbeProtectionPresent = "MC-D-001"
	ProbeRequiredCheck     = "MC-D-002"
	ProbeCheckPinned       = "MC-D-003"
	ProbeBypassEmpty       = "MC-D-004"
	ProbeForceAndDeletion  = "MC-D-005"
	ProbeAppInstallation   = "MC-D-010"
	ProbePrivateFree       = "MC-D-011"
	ProbeOrgRepoScope      = "MC-D-012"
)

// Closed status, scope and severity values.
const (
	StatusOK      = "ok"
	StatusFinding = "finding"
	StatusUnknown = "unknown"

	ScopeOrg  = "org"
	ScopeRepo = "repo"

	SeverityHigh   = "high"
	SeverityMedium = "medium"
	SeverityLow    = "low"
)

// ReportFinding is one deterministic doctor finding.
type ReportFinding struct {
	ID         string `json:"id"`
	Scope      string `json:"scope"`
	Target     string `json:"target"`
	Severity   string `json:"severity"`
	Status     string `json:"status"`
	Evidence   string `json:"evidence"`
	Expected   string `json:"expected"`
	Fix        string `json:"fix"`
	PersonOnly bool   `json:"person_only"`
}

// Report is the mc-doctor-report-v1 JSON document.
type Report struct {
	Schema   string          `json:"schema"`
	Findings []ReportFinding `json:"findings"`
}

// SortFindings orders findings deterministically by id, scope, target and
// evidence.
func SortFindings(findings []ReportFinding) {
	sort.SliceStable(findings, func(i, j int) bool {
		a, b := findings[i], findings[j]
		if a.ID != b.ID {
			return a.ID < b.ID
		}
		if a.Scope != b.Scope {
			return a.Scope < b.Scope
		}
		if a.Target != b.Target {
			return a.Target < b.Target
		}
		return a.Evidence < b.Evidence
	})
}

// HasNonOK reports whether any finding is not ok.
func (r Report) HasNonOK() bool {
	for _, f := range r.Findings {
		if f.Status != StatusOK {
			return true
		}
	}
	return false
}

// WriteJSON writes the canonical deterministic JSON report.
func WriteJSON(w io.Writer, report Report) error {
	if report.Findings == nil {
		report.Findings = []ReportFinding{}
	}
	SortFindings(report.Findings)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	return enc.Encode(report)
}

// RenderMarkdown renders the report as Markdown. All text is one-line plain
// text and no raw untrusted values are interpolated into links.
func RenderMarkdown(w io.Writer, report Report) error {
	SortFindings(report.Findings)
	counts := map[string]int{StatusOK: 0, StatusFinding: 0, StatusUnknown: 0}
	for _, f := range report.Findings {
		counts[f.Status]++
	}
	var b strings.Builder
	b.WriteString("# Merge Checkers doctor report\n\n")
	fmt.Fprintf(&b, "Schema: `%s`\n\n", ReportSchema)
	fmt.Fprintf(&b, "Summary: %d ok, %d finding, %d unknown\n", counts[StatusOK], counts[StatusFinding], counts[StatusUnknown])
	for _, f := range report.Findings {
		fmt.Fprintf(&b, "\n## %s %s — %s\n\n", mdText(f.ID), mdText(f.Target), mdText(f.Status))
		fmt.Fprintf(&b, "- Scope: %s\n", mdText(f.Scope))
		fmt.Fprintf(&b, "- Severity: %s\n", mdText(f.Severity))
		fmt.Fprintf(&b, "- Person only: %t\n", f.PersonOnly)
		fmt.Fprintf(&b, "- Evidence: %s\n", mdText(f.Evidence))
		fmt.Fprintf(&b, "- Expected: %s\n", mdText(f.Expected))
		if f.Fix != "" {
			fmt.Fprintf(&b, "- Fix: %s\n", mdText(f.Fix))
		} else {
			b.WriteString("- Fix: none\n")
		}
	}
	_, err := io.WriteString(w, b.String())
	return err
}

func mdText(s string) string {
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "\t", " ")
	return strings.TrimSpace(s)
}
