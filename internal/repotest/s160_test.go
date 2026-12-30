package repotest

import (
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// S-160-1: docs/status/changelog/source guards for M6-A mc doctor --format agent.
func TestS_160_1_DoctorAgentDocsGuard(t *testing.T) {
	doctorDoc := readDesign(t, "doctor.md")
	for _, want := range []string{
		"RenderAgent",
		"fixed preamble stating the report is read-only",
		"`mc-doctor-report-v1`",
		"mc doctor --format markdown|json|agent",
		"bypass lists and the org's plan",
		"no links or HTML from untrusted data",
		"byte-identical for identical input",
	} {
		if !strings.Contains(doctorDoc, want) {
			t.Errorf("docs/design/doctor.md missing %q", want)
		}
	}
	for _, stale := range []string{
		"`--format agent` (reserved for M6)",
		"`--format agent` stays M6",
		"`--format agent` and full web/API/MCP surface stay M6",
		"--format agent is not implemented yet",
	} {
		if strings.Contains(allDesign(t), stale) {
			t.Errorf("docs/design still contains stale %q", stale)
		}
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

// S-160-7: MCP docs, dependency pin and import isolation assertions.
func TestS_160_7_MCPDocsDependencyAndIsolation(t *testing.T) {
	root := repoRoot(t)
	for _, rel := range []string{
		filepath.Join("internal", "mcp", "handler.go"),
		filepath.Join("internal", "mcp", "registry.go"),
		filepath.Join("internal", "mcp", "tools.go"),
		filepath.Join("internal", "mcp", "s160_test.go"),
		filepath.Join("internal", "api", "httpapi", "s160_test.go"),
		filepath.Join("cmd", "mc", "mcp.go"),
		filepath.Join("cmd", "mc", "s160_test.go"),
		filepath.Join("docs", "spec", "mcp.md"),
		filepath.Join("internal", "repotest", "s160_test.go"),
	} {
		if _, err := os.Stat(filepath.Join(root, rel)); err != nil {
			t.Errorf("missing %s: %v", rel, err)
		}
	}

	spec := readRepoFile(t, filepath.Join("docs", "spec", "mcp.md"))
	for _, want := range []string{
		"github.com/modelcontextprotocol/go-sdk v1.3.1",
		"MIT license",
		"`list_prs`",
		"`get_decision`",
		"`list_events`",
		"`get_policy`",
		"`propose_change`",
		"`detail`",
		"never SSE",
		"`MC_API_URL`",
		"`MC_API_TOKEN`",
		"Authorization: Bearer mct_",
		"WWW-Authenticate: Bearer",
		"__Host-mc_session",
		"`insufficient_scope`",
		"`invalid_parameter`",
		"`invalid_cursor`",
		"`not_found`",
		"`chain_invalid`",
		"`conflict`",
		"`invalid_state`",
		"1 MiB",
		"no release, approve, enroll, key or settings tool",
		"no redirects",
		"`Proxy: nil`",
		"never approves or applies it",
		"Deviation from the M6 plan wording",
	} {
		if !strings.Contains(spec, want) {
			t.Errorf("docs/spec/mcp.md missing %q", want)
		}
	}

	mcpDoc := readDesign(t, "mcp.md")
	for _, want := range []string{
		"internal/mcp/",
		"streamable HTTP `/mcp`",
		"`mc mcp` stdio bridge",
		"spec in [`docs/spec/mcp.md`]",
	} {
		if !strings.Contains(mcpDoc, want) {
			t.Errorf("docs/design/mcp.md missing %q", want)
		}
	}
	if !strings.Contains(readDesign(t, "stack.md"), "the MCP Go SDK `v1.3.1` (MIT)") {
		t.Error("docs/design/stack.md missing the pinned MCP Go SDK")
	}
	if !strings.Contains(readDesign(t, "README.md"), "| M6 | Alerts and MCP | an agent fixes a doctor finding through MCP, and its settings change waits for a key | In progress |") {
		t.Error("docs/design/README.md M6 milestone row changed")
	}

	apiDoc := readRepoFile(t, filepath.Join("docs", "spec", "api.md"))
	if !strings.Contains(apiDoc, "The MCP endpoint at `/mcp` is specified in") {
		t.Error("docs/spec/api.md missing the MCP pointer note")
	}

	openAPI := readRepoFile(t, filepath.Join("api", "openapi.yaml"))
	if strings.Contains(openAPI, "/mcp") {
		t.Error("api/openapi.yaml gained an MCP operation in M6-B")
	}

	goMod := readRepoFile(t, "go.mod")
	if !strings.Contains(goMod, "github.com/modelcontextprotocol/go-sdk v1.3.1") {
		t.Error("go.mod does not pin github.com/modelcontextprotocol/go-sdk v1.3.1")
	}
	for _, banned := range []string{"mark3labs/mcp-go", "metoro-io/mcp-golang", "mcp-go"} {
		if strings.Contains(goMod, banned) {
			t.Errorf("go.mod added unexpected MCP dependency %q", banned)
		}
	}

	// The /mcp server package is independent of host-only token issuance,
	// secrets, key material and the CLI bridge planner; cmd/mc/mcp.go only
	// reads MC_API_URL/MC_API_TOKEN and talks HTTP to /mcp.
	internalAllowed := map[string]bool{
		"bytes": true, "context": true, "encoding/json": true, "errors": true,
		"io": true, "net/http": true, "regexp": true, "strings": true,
		"unicode/utf8": true,
		"github.com/modelcontextprotocol/go-sdk/mcp": true,
	}
	module := "github.com/bulkhead-labs/merge-checkers/"
	for _, allowed := range []string{"internal/api", "internal/api/apigen", "internal/authz", "internal/engine", "internal/proposals"} {
		internalAllowed[module+allowed] = true
	}
	checkImports := func(rel string, allowed map[string]bool) {
		t.Helper()
		fset := token.NewFileSet()
		file, err := parser.ParseFile(fset, filepath.Join(root, rel), nil, parser.ImportsOnly)
		if err != nil {
			t.Fatalf("parse %s: %v", rel, err)
		}
		for _, spec := range file.Imports {
			imp := strings.Trim(spec.Path.Value, `"`)
			if !allowed[imp] {
				t.Errorf("%s imports %q, outside the MCP server/bridge allowlist", rel, imp)
			}
		}
	}
	for _, rel := range []string{
		filepath.Join("internal", "mcp", "handler.go"),
		filepath.Join("internal", "mcp", "registry.go"),
		filepath.Join("internal", "mcp", "tools.go"),
		filepath.Join("internal", "mcp", "doc.go"),
	} {
		checkImports(rel, internalAllowed)
	}
	bridgeAllowed := map[string]bool{
		"context": true, "crypto/tls": true, "encoding/json": true, "errors": true,
		"fmt": true, "io": true, "net": true, "net/http": true, "net/url": true,
		"os": true, "strings": true, "time": true, "unicode": true, "unicode/utf8": true,
		"github.com/modelcontextprotocol/go-sdk/mcp": true,
		module + "internal/api":                      true,
	}
	checkImports(filepath.Join("cmd", "mc", "mcp.go"), bridgeAllowed)
}

// S-160-8: M6-C docs, one-door registry, API ops and serve wiring guards.
func TestS_160_8_M6CDocsAndGuardChecks(t *testing.T) {
	mcpSpec := readRepoFile(t, filepath.Join("docs", "spec", "mcp.md"))
	for _, want := range []string{
		"`explain_hold`", "`run_doctor`", "`explainHold`", "`runDoctor`",
		"mc-doctor-report-v1", "initiators_allowed", "initiators_excluded",
		"person_only", "`findings`", "`summary`", "`evidence`", "`expected`",
		"maxItems: 50", "at most 50", "pins the seven tools", "Released:",
	} {
		if !strings.Contains(mcpSpec, want) {
			t.Errorf("docs/spec/mcp.md missing %q", want)
		}
	}
	apiDoc := readRepoFile(t, filepath.Join("docs", "spec", "api.md"))
	for _, want := range []string{
		"35 operations", "All 35 are backed", "35 operations / 35", "`explainHold`", "`runDoctor`",
		"GET /v1/prs/{owner}/{repo}/{number}/explain", "GET /v1/doctor",
		"at most 50 unique", "capped at 1 MiB", "Released:",
	} {
		if !strings.Contains(apiDoc, want) {
			t.Errorf("docs/spec/api.md missing %q", want)
		}
	}
	mcpDoc := readDesign(t, "mcp.md")
	for _, want := range []string{
		"`explainHold`", "`runDoctor`",
	} {
		if !strings.Contains(mcpDoc, want) {
			t.Errorf("docs/design/mcp.md missing %q", want)
		}
	}
	if strings.Contains(allDesign(t), "`explain_hold` and `run_doctor` with their additive API operations are\n  M6-C.") {
		t.Error("docs/design still says M6-C is future work")
	}
	openAPI := readRepoFile(t, filepath.Join("api", "openapi.yaml"))
	for _, want := range []string{
		"operationId: explainHold", "operationId: runDoctor",
		"ExplainHold:", "DoctorReport:", "DoctorFinding:",
		"maxItems: 50",
	} {
		if !strings.Contains(openAPI, want) {
			t.Errorf("api/openapi.yaml missing %q", want)
		}
	}
	registry := readRepoFile(t, filepath.Join("internal", "mcp", "registry.go"))
	for _, want := range []string{"ToolExplainHold", "ToolRunDoctor", `OperationID:   "explainHold"`, `OperationID:   "runDoctor"`} {
		if !strings.Contains(registry, want) {
			t.Errorf("internal/mcp/registry.go missing %q", want)
		}
	}
	serve := readRepoFile(t, filepath.Join("cmd", "mc", "serve.go"))
	for _, want := range []string{"httpOpts.DoctorClient = ghClient", "httpOpts.DoctorTokens = signerDoctorTokens{client: signerClient}", "httpOpts.DoctorAppID = doctorAppID"} {
		if !strings.Contains(serve, want) {
			t.Errorf("cmd/mc/serve.go missing %q", want)
		}
	}
	// No new event types or signer purpose were added by M6-C.
	for _, banned := range []string{"explain.hold", "doctor.report", `Purpose: "doctor2"`} {
		if strings.Contains(serve, banned) {
			t.Errorf("cmd/mc/serve.go unexpectedly contains %q", banned)
		}
	}
}
