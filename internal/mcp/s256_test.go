package mcp

import (
	"strings"
	"testing"
)

// S-256 over MCP: the detail list mirrors the API, small outputs and status
// values stay as they were, and no tool returns the session-only viewer hint.
func TestS_256_MCPOutputs(t *testing.T) {
	w := newMCPTestWorld(t)
	session := connectMCPClient(t, w.ctx, w.mcpSrv.URL, w.readToken)

	item := func(args map[string]any) map[string]any {
		t.Helper()
		res, out, text := callTool(t, w.ctx, session, ToolListPRs, args)
		items, _ := out["items"].([]any)
		if res.IsError || len(items) != 1 {
			t.Fatalf("list_prs %v = %s", args, text)
		}
		return items[0].(map[string]any)
	}
	detail := item(map[string]any{"detail": true})
	if detail["title"] != "Edit CI" || detail["passes"] != false {
		t.Errorf("list_prs detail item = %v, want title and passes", detail)
	}
	for _, field := range []string{"outdated_by", "decided_in_pr", "released_by", "denied_by"} {
		if _, ok := detail[field]; !ok {
			t.Errorf("list_prs detail item lacks %s: %v", field, detail)
		}
	}
	small := item(map[string]any{})
	for _, field := range []string{"title", "passes", "outdated_by", "decided_in_pr", "released_by", "denied_by"} {
		if v, ok := small[field]; ok {
			t.Errorf("list_prs small item has %s = %v", field, v)
		}
	}
	if code := toolErrorCode(t, w.ctx, session, ToolListPRs, map[string]any{"status": "needs_release"}); code != problemCodeInvalidParameter {
		t.Errorf("list_prs needs_release code = %q, want invalid_parameter", code)
	}

	for _, args := range []map[string]any{
		{"owner": "acme", "repo": "app", "number": 1},
		{"owner": "acme", "repo": "app", "number": 1, "detail": true},
	} {
		res, out, text := callTool(t, w.ctx, session, ToolExplainHold, args)
		release, _ := out["release"].(map[string]any)
		if res.IsError || release["allowed"] != true {
			t.Fatalf("explain_hold %v = %s", args, text)
		}
		if _, ok := out["viewer"]; ok || strings.Contains(text, `"viewer"`) {
			t.Errorf("explain_hold %v carries viewer: %s", args, text)
		}
	}
}
