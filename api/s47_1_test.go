package api

import (
	"sort"
	"strings"
	"testing"
)

type s471Op struct {
	method   string
	path     string
	security string
	fresh    bool
	codes    []string
}

var s471Expected = map[string]s471Op{
	"streamEvents": {"get", "/events", "bearer:read,session", false, []string{"unauthenticated", "insufficient_scope", "invalid_parameter", "invalid_cursor", "not_acceptable", "too_many_streams", "chain_invalid", "internal"}},
	"listPRs":      {"get", "/prs", "bearer:read,session", false, []string{"unauthenticated", "insufficient_scope", "invalid_parameter", "invalid_cursor", "internal"}},
	"getPR":        {"get", "/prs/{owner}/{repo}/{number}", "bearer:read,session", false, []string{"unauthenticated", "insufficient_scope", "invalid_parameter", "not_found", "chain_invalid", "internal"}},
	"getPRContent": {"get", "/prs/{owner}/{repo}/{number}/content", "bearer:read,session", false, []string{"unauthenticated", "insufficient_scope", "invalid_parameter", "not_found", "chain_invalid", "internal"}},
	"getDecision":  {"get", "/decisions/{decision_id}", "bearer:read,session", false, []string{"unauthenticated", "insufficient_scope", "invalid_parameter", "not_found", "chain_invalid", "internal"}},
	"beginSignIn":  {"post", "/auth/sign-in/begin", "none", false, []string{"invalid_parameter", "internal"}},
	"finishSignIn": {"post", "/auth/sign-in/finish", "none", false, []string{"unauthenticated", "invalid_parameter", "internal"}},
	"getSession":   {"get", "/session", "session", false, []string{"unauthenticated", "insufficient_scope", "invalid_parameter", "internal"}},
	"endSession":   {"delete", "/session", "session", false, []string{"unauthenticated", "insufficient_scope", "forbidden", "invalid_parameter", "internal"}},

	"beginEnrollGitHubLink":  {"post", "/enroll/github/start", "none", false, []string{"unauthenticated", "invalid_parameter", "internal"}},
	"finishEnrollGitHubLink": {"post", "/enroll/github/finish", "none", false, []string{"unauthenticated", "invalid_parameter", "forbidden", "internal"}},
	"createEnrollInvite":     {"post", "/enroll/invites", "session", false, []string{"unauthenticated", "insufficient_scope", "forbidden", "invalid_parameter", "not_found", "invalid_state", "internal", "not_implemented"}},
	"redeemEnrollInvite":     {"post", "/enroll/redeem", "none", false, []string{"unauthenticated", "invalid_parameter", "internal"}},
	"finishEnroll":           {"post", "/enroll/register", "none", false, []string{"unauthenticated", "invalid_parameter", "forbidden", "conflict", "internal"}},

	"listKeys":  {"get", "/keys", "bearer:read,session", false, []string{"unauthenticated", "insufficient_scope", "chain_invalid", "internal"}},
	"revokeKey": {"post", "/keys/{credential_id}/revoke", "session", false, []string{"unauthenticated", "insufficient_scope", "forbidden", "invalid_parameter", "not_found", "invalid_state", "conflict", "internal", "not_implemented"}},

	"createReleaseRequest":  {"post", "/release-requests", "bearer:propose,session", false, []string{"unauthenticated", "insufficient_scope", "forbidden", "invalid_parameter", "not_found", "invalid_state", "conflict", "chain_invalid", "internal"}},
	"getReleaseRequest":     {"get", "/release-requests/{request_id}", "bearer:read,session", false, []string{"unauthenticated", "insufficient_scope", "invalid_parameter", "not_found", "chain_invalid", "internal"}},
	"approveReleaseRequest": {"post", "/release-requests/{request_id}/approve", "session", true, []string{"unauthenticated", "insufficient_scope", "forbidden", "invalid_parameter", "not_found", "invalid_state", "conflict", "chain_invalid", "internal"}},

	"createProposal":  {"post", "/proposals", "bearer:propose,session", false, []string{"unauthenticated", "insufficient_scope", "forbidden", "invalid_parameter", "invalid_state", "conflict", "internal"}},
	"listProposals":   {"get", "/proposals", "bearer:read,session", false, []string{"unauthenticated", "insufficient_scope", "invalid_parameter", "invalid_cursor", "internal"}},
	"getProposal":     {"get", "/proposals/{proposal_id}", "bearer:read,session", false, []string{"unauthenticated", "insufficient_scope", "invalid_parameter", "not_found", "internal"}},
	"approveProposal": {"post", "/proposals/{proposal_id}/approve", "session", true, []string{"unauthenticated", "insufficient_scope", "forbidden", "invalid_parameter", "not_found", "invalid_state", "conflict", "internal"}},
}

func s471Strings(t *testing.T, raw any) []string {
	t.Helper()
	list, ok := raw.([]any)
	if !ok {
		t.Fatalf("value %v is not an array", raw)
	}
	out := make([]string, 0, len(list))
	for _, item := range list {
		s, ok := item.(string)
		if !ok {
			t.Fatalf("array item %v is not a string", item)
		}
		out = append(out, s)
	}
	return out
}

func s471SecuritySignature(t *testing.T, op map[string]any) string {
	t.Helper()
	raw, ok := op["security"]
	if !ok {
		return "MISSING"
	}
	list, ok := raw.([]any)
	if !ok {
		t.Fatalf("security = %v, want array", raw)
	}
	var parts []string
	for _, item := range list {
		entry, ok := item.(map[string]any)
		if !ok {
			t.Fatalf("security entry = %v, want object", item)
		}
		for scheme, scopesRaw := range entry {
			scopes := s471Strings(t, scopesRaw)
			switch scheme {
			case "bearer":
				sort.Strings(scopes)
				parts = append(parts, "bearer:"+strings.Join(scopes, "+"))
			case "session":
				if len(scopes) != 0 {
					t.Errorf("session security scopes = %v, want []", scopes)
				}
				parts = append(parts, "session")
			default:
				t.Errorf("unknown security scheme %q", scheme)
			}
		}
	}
	sort.Strings(parts)
	if len(parts) == 0 {
		return "none"
	}
	return strings.Join(parts, ",")
}

func s471Schema(t *testing.T, root map[string]any, name string) map[string]any {
	t.Helper()
	components, _ := root["components"].(map[string]any)
	schemas, _ := components["schemas"].(map[string]any)
	raw, ok := schemas[name]
	if !ok {
		t.Fatalf("components.schemas.%s missing", name)
	}
	schema, ok := raw.(map[string]any)
	if !ok {
		t.Fatalf("components.schemas.%s is not an object", name)
	}
	return schema
}

func s471PropertyPattern(t *testing.T, schema map[string]any, prop string) string {
	t.Helper()
	props, _ := schema["properties"].(map[string]any)
	raw, ok := props[prop].(map[string]any)
	if !ok {
		t.Fatalf("schema has no property %q", prop)
	}
	pattern, _ := raw["pattern"].(string)
	return pattern
}

func TestS_47_1_SpecDefinesM2OperationsCredentialsAndErrors(t *testing.T) {
	schema := compileOAS31Schema(t)
	doc := loadYAMLValue(t, "openapi.yaml")
	if err := schema.Validate(doc); err != nil {
		t.Fatalf("api/openapi.yaml does not validate against the OpenAPI 3.1 schema: %v", err)
	}
	root, ok := normalizeYAML(doc).(map[string]any)
	if !ok {
		t.Fatal("openapi.yaml is not an object")
	}

	components, _ := root["components"].(map[string]any)
	schemes, _ := components["securitySchemes"].(map[string]any)
	bearer, _ := schemes["bearer"].(map[string]any)
	if bearer["type"] != "http" || bearer["scheme"] != "bearer" {
		t.Errorf("bearer scheme = %v, want http bearer", bearer)
	}
	session, _ := schemes["session"].(map[string]any)
	if session["type"] != "apiKey" || session["in"] != "cookie" || session["name"] != "__Host-mc_session" {
		t.Errorf("session scheme = %v, want apiKey cookie __Host-mc_session", session)
	}

	problem := s471Schema(t, root, "Problem")
	problemProps, _ := problem["properties"].(map[string]any)
	codeProp, _ := problemProps["code"].(map[string]any)
	enum := s471Strings(t, codeProp["enum"])
	wantCodes := []string{
		"unauthenticated", "insufficient_scope", "forbidden", "invalid_parameter",
		"invalid_cursor", "not_found", "invalid_state", "conflict",
		"method_not_allowed", "not_acceptable", "too_many_streams",
		"not_implemented", "internal", "chain_invalid",
	}
	sort.Strings(enum)
	wantSorted := append([]string(nil), wantCodes...)
	sort.Strings(wantSorted)
	if strings.Join(enum, ",") != strings.Join(wantSorted, ",") {
		t.Errorf("Problem.code enum = %v, want %v", enum, wantSorted)
	}
	enumSet := map[string]bool{}
	for _, c := range wantCodes {
		enumSet[c] = true
	}

	ops := specOperations(t)
	if len(ops) != len(s471Expected) {
		t.Fatalf("spec has %d operations, want %d", len(ops), len(s471Expected))
	}
	for id, want := range s471Expected {
		info, ok := ops[id]
		if !ok {
			t.Errorf("spec missing operation %s", id)
			continue
		}
		if info.Method != want.method || info.Path != want.path {
			t.Errorf("%s = %s %s, want %s %s", id, info.Method, info.Path, want.method, want.path)
		}
		if got := s471SecuritySignature(t, info.Op); got != want.security {
			t.Errorf("%s security = %q, want %q", id, got, want.security)
		}
		freshRaw, hasFresh := info.Op["x-mc-fresh-assertion"]
		gotFresh := false
		if hasFresh {
			b, ok := freshRaw.(bool)
			if !ok {
				t.Errorf("%s x-mc-fresh-assertion is not a boolean: %v", id, freshRaw)
			}
			gotFresh = b
		}
		if gotFresh != want.fresh {
			t.Errorf("%s x-mc-fresh-assertion = %v, want %v", id, gotFresh, want.fresh)
		}
		rawCodes, ok := info.Op["x-mc-error-codes"]
		if !ok {
			t.Errorf("%s has no x-mc-error-codes", id)
			continue
		}
		codes := s471Strings(t, rawCodes)
		for _, c := range codes {
			if !enumSet[c] {
				t.Errorf("%s x-mc-error-codes contains %q not in Problem.code enum", id, c)
			}
		}
		sort.Strings(codes)
		wantCodesOp := append([]string(nil), want.codes...)
		sort.Strings(wantCodesOp)
		if strings.Join(codes, ",") != strings.Join(wantCodesOp, ",") {
			t.Errorf("%s x-mc-error-codes = %v, want %v", id, codes, wantCodesOp)
		}
		if want.method != "get" {
			params, _ := info.Op["parameters"].([]any)
			hasIdem := false
			for _, rawParam := range params {
				param, _ := rawParam.(map[string]any)
				name, _ := param["name"].(string)
				location, _ := param["in"].(string)
				if location == "header" && strings.EqualFold(name, "Idempotency-Key") {
					if param["required"] == true {
						t.Errorf("%s Idempotency-Key must be optional", id)
					}
					hasIdem = true
				}
			}
			if !hasIdem {
				t.Errorf("%s non-GET operation does not declare Idempotency-Key", id)
			}
		}
		responses, _ := info.Op["responses"].(map[string]any)
		hasSuccess := false
		for code := range responses {
			if strings.HasPrefix(code, "2") {
				hasSuccess = true
			}
		}
		if !hasSuccess {
			t.Errorf("%s has no 2xx response", id)
		}
		def, _ := responses["default"].(map[string]any)
		defContent, _ := def["content"].(map[string]any)
		if _, ok := defContent["application/problem+json"]; !ok {
			t.Errorf("%s default response is not application/problem+json", id)
		}
	}

	// Required M2 component schemas and stable id/token patterns.
	for _, name := range []string{
		"WebAuthnAssertion", "WebAuthnAttestation", "WebAuthnRequestOptions",
		"WebAuthnCreationOptions", "SignInBeginResponse", "SignInFinishRequest",
		"Session", "Person", "PersonSummary", "EnrollGitHubStartRequest",
		"EnrollGitHubStartResponse", "EnrollGitHubFinishRequest",
		"EnrollGitHubFinishResponse", "InviteToken", "EnrollInviteCreateRequest",
		"EnrollmentInvite", "EnrollRedeemRequest", "EnrollRedeemResponse",
		"EnrollRegisterRequest", "EnrollRegisterResponse", "CredentialSummary",
		"KeyList", "AssertionApprovalRequest", "Approval", "QuorumState",
		"ReleaseAction", "ReleaseRequest", "ProposalAction", "PolicyDocument",
		"Proposal", "CreateProposalRequest", "ProposalSummary", "ProposalList",
	} {
		s471Schema(t, root, name)
	}
	patternCases := []struct {
		schema, prop, want string
	}{
		{"Person", "person_id", `^per_[0-9a-f]{32}$`},
		{"Proposal", "proposal_id", `^prp_[0-9a-f]{32}$`},
		{"ReleaseRequest", "release_request_id", `^rrq_[0-9a-f]{32}$`},
		{"EnrollmentInvite", "invite_id", `^inv_[0-9a-f]{32}$`},
		{"SignInBeginResponse", "challenge_id", `^chl_[0-9a-f]{32}$`},
		{"InviteToken", "", ""},
		{"ReleaseRequest", "digest", `^[A-Za-z0-9_-]{43}$`},
		{"CredentialSummary", "credential_id", `^[A-Za-z0-9_-]{1,1365}$`},
	}
	for _, tc := range patternCases {
		if tc.prop == "" {
			s := s471Schema(t, root, tc.schema)
			if got, _ := s["pattern"].(string); got != `^[A-Za-z0-9_-]{43}$` {
				t.Errorf("%s pattern = %q", tc.schema, got)
			}
			continue
		}
		if got := s471PropertyPattern(t, s471Schema(t, root, tc.schema), tc.prop); got != tc.want {
			t.Errorf("%s.%s pattern = %q, want %q", tc.schema, tc.prop, got, tc.want)
		}
	}

	// Creation options are flat fields the UI maps to navigator.credentials.
	creation := s471Schema(t, root, "WebAuthnCreationOptions")
	creationRequired := s471Strings(t, creation["required"])
	needCreation := []string{
		"challenge", "rp_id", "rp_name", "user_id", "user_name", "user_display_name",
		"timeout_ms", "attestation", "resident_key", "user_verification", "exclude_credential_ids",
	}
	reqSet := map[string]bool{}
	for _, r := range creationRequired {
		reqSet[r] = true
	}
	for _, r := range needCreation {
		if !reqSet[r] {
			t.Errorf("WebAuthnCreationOptions missing required %q", r)
		}
	}

	// ReleaseAction mirrors engine.ReleaseAction exactly.
	releaseAction := s471Schema(t, root, "ReleaseAction")
	releaseRequired := s471Strings(t, releaseAction["required"])
	sort.Strings(releaseRequired)
	wantRelease := []string{"action", "org", "repo", "pr", "head", "base", "decision", "policy_hash", "nonce", "expires"}
	sort.Strings(wantRelease)
	if strings.Join(releaseRequired, ",") != strings.Join(wantRelease, ",") {
		t.Errorf("ReleaseAction required = %v, want %v", releaseRequired, wantRelease)
	}

	// PolicyDocument carries the optional governance block.
	policyDoc := s471Schema(t, root, "PolicyDocument")
	policyProps, _ := policyDoc["properties"].(map[string]any)
	if _, ok := policyProps["governance"]; !ok {
		t.Errorf("PolicyDocument missing governance property")
	}
	gov := s471Schema(t, root, "PolicyGovernance")
	govProps, _ := gov["properties"].(map[string]any)
	for _, name := range []string{"admins", "admin_quorum", "enrollment_delay_seconds", "change_delay_seconds"} {
		if _, ok := govProps[name]; !ok {
			t.Errorf("PolicyGovernance missing %s", name)
		}
	}

	// ProposalAction is a discriminated union of the four action types.
	action := s471Schema(t, root, "ProposalAction")
	oneOf, _ := action["oneOf"].([]any)
	if len(oneOf) != 4 {
		t.Errorf("ProposalAction oneOf has %d entries, want 4", len(oneOf))
	}
	disc, _ := action["discriminator"].(map[string]any)
	if disc["propertyName"] != "type" {
		t.Errorf("ProposalAction discriminator propertyName = %v", disc["propertyName"])
	}
	mapping, _ := disc["mapping"].(map[string]any)
	for _, typ := range []string{"policy.change", "person.add", "key.enroll", "key.revoke"} {
		if _, ok := mapping[typ]; !ok {
			t.Errorf("ProposalAction discriminator mapping missing %s", typ)
		}
	}
}
