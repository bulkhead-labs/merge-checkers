package repotest

import (
	"path/filepath"
	"strings"
	"testing"
)

// S-160-1: docs/status/changelog/source guards for M6-A mc doctor --format agent.
func TestS_160_1_DoctorAgentDocsGuard(t *testing.T) {
	tech := readRepoFile(t, "docs/technical-design.md")
	for _, want := range []string{
		"Built in #162 (`--format agent`)",
		"RenderAgent",
		"fixed preamble stating the report is read-only",
		"`mc-doctor-report-v1`",
		"mc doctor --format markdown|json|agent",
		"bypass lists and the org's plan",
		"no links or HTML from untrusted data",
		"byte-identical for identical input",
		"M6-A `mc doctor --format agent` built (#162",
		"M6-A built in\n#162",
	} {
		if !strings.Contains(tech, want) {
			t.Errorf("docs/technical-design.md missing %q", want)
		}
	}
	for _, stale := range []string{
		"`--format agent` (reserved for M6)",
		"`--format agent` stays M6",
		"`--format agent` and full web/API/MCP surface stay M6",
		"--format agent is not implemented yet",
	} {
		if strings.Contains(tech, stale) {
			t.Errorf("docs/technical-design.md still contains stale %q", stale)
		}
	}
	changelog := sectionText(tech, "## Change log")
	if !strings.Contains(changelog, "M6-A `mc doctor --format agent` built (#162, closes #162; refs #160 and #128") {
		t.Error("change log missing #162 M6-A row")
	}
	if strings.Contains(changelog, "TESTCOUNT") {
		t.Error("change log still has the test-count placeholder")
	}
	if strings.Index(changelog, "M6-A `mc doctor --format agent` built (#162") > strings.Index(changelog, "Fix `internal/mirror` multipart abort test hang flake (#157)") {
		t.Error("change log #162 row is not newest-first")
	}

	cli := readRepoFile(t, filepath.Join("cmd", "mc", "doctor.go"))
	for _, want := range []string{"case \"markdown\", \"json\", \"agent\":", "RenderAgent(stdout, report)", "--format markdown|json|agent"} {
		if !strings.Contains(cli, want) {
			t.Errorf("cmd/mc/doctor.go missing %q", want)
		}
	}
	if strings.Contains(cli, "not implemented yet (M6)") {
		t.Error("cmd/mc/doctor.go still has the M6 placeholder for --format agent")
	}
	report := readRepoFile(t, filepath.Join("internal", "doctor", "report.go"))
	for _, want := range []string{
		"func RenderAgent(w io.Writer, report Report) error",
		"func agentText(s string) string",
		"read-only mc-doctor-report-v1",
		"Never claim a fix without re-running mc doctor.",
		"Never use secrets or tokens.",
	} {
		if !strings.Contains(report, want) {
			t.Errorf("internal/doctor/report.go missing %q", want)
		}
	}
}
