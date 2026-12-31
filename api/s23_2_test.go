package api

import (
	"testing"
)

// specOperations returns every operation in openapi.yaml keyed by operationId,
// with its path and method.
type specOpInfo struct {
	Path   string
	Method string
	Op     map[string]any
}

func specOperations(t *testing.T) map[string]specOpInfo {
	t.Helper()
	doc := loadYAMLValue(t, "openapi.yaml")
	root, ok := normalizeYAML(doc).(map[string]any)
	if !ok {
		t.Fatal("openapi.yaml is not an object")
	}
	paths, ok := root["paths"].(map[string]any)
	if !ok {
		t.Fatal("openapi.yaml paths is not an object")
	}
	out := map[string]specOpInfo{}
	for path, rawItem := range paths {
		item, ok := rawItem.(map[string]any)
		if !ok {
			t.Fatalf("path %s is not an object", path)
		}
		for _, method := range []string{"get", "post", "put", "patch", "delete", "head", "options"} {
			rawOp, ok := item[method]
			if !ok {
				continue
			}
			op, ok := rawOp.(map[string]any)
			if !ok {
				t.Fatalf("%s %s is not an object", method, path)
			}
			id, ok := op["operationId"].(string)
			if !ok || id == "" {
				t.Fatalf("%s %s has no operationId", method, path)
			}
			out[id] = specOpInfo{Path: path, Method: method, Op: op}
		}
	}
	return out
}

func TestS_23_2_OnlyTheDesignNamedEventStreamExists(t *testing.T) {
	ops := specOperations(t)
	want := map[string]struct{ method, path string }{
		"streamEvents":           {"get", "/events"},
		"listPRs":                {"get", "/prs"},
		"getPR":                  {"get", "/prs/{owner}/{repo}/{number}"},
		"getPRContent":           {"get", "/prs/{owner}/{repo}/{number}/content"},
		"getDecision":            {"get", "/decisions/{decision_id}"},
		"getPolicy":              {"get", "/policy"},
		"explainHold":            {"get", "/prs/{owner}/{repo}/{number}/explain"},
		"runDoctor":              {"get", "/doctor"},
		"beginSignIn":            {"post", "/auth/sign-in/begin"},
		"finishSignIn":           {"post", "/auth/sign-in/finish"},
		"getSession":             {"get", "/session"},
		"endSession":             {"delete", "/session"},
		"getSetupStatus":         {"get", "/setup"},
		"beginEnrollGitHubLink":  {"post", "/enroll/github/start"},
		"finishEnrollGitHubLink": {"post", "/enroll/github/finish"},
		"inspectEnrollInvite":    {"post", "/enroll/inspect"},
		"createEnrollInvite":     {"post", "/enroll/invites"},
		"redeemEnrollInvite":     {"post", "/enroll/redeem"},
		"finishEnroll":           {"post", "/enroll/register"},
		"listKeys":               {"get", "/keys"},
		"listPeople":             {"get", "/people"},
		"revokeKey":              {"post", "/keys/{credential_id}/revoke"},
		"beginAddKey":            {"post", "/keys/add/begin"},
		"confirmAddKey":          {"post", "/keys/add/confirm"},
		"beginDeny":              {"post", "/prs/{owner}/{repo}/{number}/deny/begin"},
		"finishDeny":             {"post", "/prs/{owner}/{repo}/{number}/deny/finish"},
		"beginRejectProposal":    {"post", "/proposals/{proposal_id}/reject/begin"},
		"finishRejectProposal":   {"post", "/proposals/{proposal_id}/reject/finish"},
		"finishAddKey":           {"post", "/keys/add/finish"},
		"createReleaseRequest":   {"post", "/release-requests"},
		"getReleaseRequest":      {"get", "/release-requests/{request_id}"},
		"approveReleaseRequest":  {"post", "/release-requests/{request_id}/approve"},
		"createProposal":         {"post", "/proposals"},
		"listProposals":          {"get", "/proposals"},
		"getProposal":            {"get", "/proposals/{proposal_id}"},
		"getProposalPolicy":      {"get", "/proposals/{proposal_id}/policy"},
		"approveProposal":        {"post", "/proposals/{proposal_id}/approve"},
	}
	if len(ops) != len(want) {
		t.Fatalf("operations = %v, want exactly %v", ops, want)
	}
	for id, w := range want {
		op, ok := ops[id]
		if !ok {
			t.Errorf("operations missing %s", id)
			continue
		}
		if op.Path != w.path || op.Method != w.method {
			t.Errorf("%s = %s %s, want %s %s", id, op.Method, op.Path, w.method, w.path)
		}
	}
	op, ok := ops["streamEvents"]
	if !ok {
		t.Fatalf("operations = %v, want streamEvents", ops)
	}
	responses, ok := op.Op["responses"].(map[string]any)
	if !ok {
		t.Fatal("streamEvents has no responses")
	}
	okResp, ok := responses["200"].(map[string]any)
	if !ok {
		t.Fatal("streamEvents has no 200 response")
	}
	content, ok := okResp["content"].(map[string]any)
	if !ok {
		t.Fatal("streamEvents 200 has no content")
	}
	sse, ok := content["text/event-stream"].(map[string]any)
	if !ok {
		t.Fatalf("streamEvents 200 content = %v, want text/event-stream", content)
	}
	dataSchema, ok := sse["x-mc-sse-data"].(map[string]any)
	if !ok {
		t.Fatalf("text/event-stream has no x-mc-sse-data schema")
	}
	ref, _ := dataSchema["$ref"].(string)
	if ref != "#/components/schemas/EventRecord" {
		t.Errorf("x-mc-sse-data $ref = %q, want EventRecord", ref)
	}
	if _, ok := content["application/json"]; !ok {
		t.Errorf("streamEvents 200 content = %v, want application/json page form", content)
	}
}
