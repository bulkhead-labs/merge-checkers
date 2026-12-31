package api

import (
	"fmt"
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
	"streamEvents":         {"get", "/events", "bearer:read,session", false, []string{"unauthenticated", "insufficient_scope", "invalid_parameter", "invalid_cursor", "not_acceptable", "too_many_streams", "chain_invalid", "internal"}},
	"listPRs":              {"get", "/prs", "bearer:read,session", false, []string{"unauthenticated", "insufficient_scope", "invalid_parameter", "invalid_cursor", "chain_invalid", "internal"}},
	"getPR":                {"get", "/prs/{owner}/{repo}/{number}", "bearer:read,session", false, []string{"unauthenticated", "insufficient_scope", "invalid_parameter", "not_found", "chain_invalid", "internal"}},
	"getPRContent":         {"get", "/prs/{owner}/{repo}/{number}/content", "bearer:read,session", false, []string{"unauthenticated", "insufficient_scope", "invalid_parameter", "not_found", "chain_invalid", "internal"}},
	"getDecision":          {"get", "/decisions/{decision_id}", "bearer:read,session", false, []string{"unauthenticated", "insufficient_scope", "invalid_parameter", "not_found", "chain_invalid", "internal"}},
	"getPolicy":            {"get", "/policy", "bearer:read,session", false, []string{"unauthenticated", "insufficient_scope", "not_found", "chain_invalid", "internal"}},
	"explainHold":          {"get", "/prs/{owner}/{repo}/{number}/explain", "bearer:read,session", false, []string{"unauthenticated", "insufficient_scope", "invalid_parameter", "not_found", "chain_invalid", "internal"}},
	"beginDeny":            {"post", "/prs/{owner}/{repo}/{number}/deny/begin", "session", false, []string{"unauthenticated", "insufficient_scope", "forbidden", "invalid_parameter", "not_found", "invalid_state", "chain_invalid", "internal"}},
	"finishDeny":           {"post", "/prs/{owner}/{repo}/{number}/deny/finish", "session", true, []string{"unauthenticated", "insufficient_scope", "forbidden", "invalid_parameter", "not_found", "invalid_state", "conflict", "chain_invalid", "internal"}},
	"beginRejectProposal":  {"post", "/proposals/{proposal_id}/reject/begin", "session", false, []string{"unauthenticated", "insufficient_scope", "forbidden", "invalid_parameter", "not_found", "invalid_state", "chain_invalid", "internal"}},
	"finishRejectProposal": {"post", "/proposals/{proposal_id}/reject/finish", "session", true, []string{"unauthenticated", "insufficient_scope", "forbidden", "invalid_parameter", "not_found", "invalid_state", "chain_invalid", "internal"}},
	"runDoctor":            {"get", "/doctor", "bearer:read,session", false, []string{"unauthenticated", "insufficient_scope", "invalid_parameter", "internal"}},
	"beginSignIn":          {"post", "/auth/sign-in/begin", "none", false, []string{"invalid_parameter", "internal"}},
	"finishSignIn":         {"post", "/auth/sign-in/finish", "none", false, []string{"unauthenticated", "invalid_parameter", "internal"}},
	"getSession":           {"get", "/session", "session", false, []string{"unauthenticated", "insufficient_scope", "invalid_parameter", "internal"}},
	"endSession":           {"delete", "/session", "session", false, []string{"unauthenticated", "insufficient_scope", "forbidden", "invalid_parameter", "internal"}},
	"getSetupStatus":       {"get", "/setup", "none", false, []string{"internal"}},

	"beginEnrollGitHubLink":  {"post", "/enroll/github/start", "none", false, []string{"unauthenticated", "invalid_parameter", "internal"}},
	"finishEnrollGitHubLink": {"post", "/enroll/github/finish", "none", false, []string{"unauthenticated", "invalid_parameter", "forbidden", "internal"}},
	"inspectEnrollInvite":    {"post", "/enroll/inspect", "none", false, []string{"unauthenticated", "invalid_parameter", "chain_invalid", "internal"}},
	"createEnrollInvite":     {"post", "/enroll/invites", "session", false, []string{"unauthenticated", "insufficient_scope", "forbidden", "invalid_parameter", "not_found", "invalid_state", "chain_invalid", "internal"}},
	"redeemEnrollInvite":     {"post", "/enroll/redeem", "none", false, []string{"unauthenticated", "invalid_parameter", "internal"}},
	"finishEnroll":           {"post", "/enroll/register", "none", false, []string{"unauthenticated", "invalid_parameter", "forbidden", "conflict", "internal"}},

	"listKeys":      {"get", "/keys", "bearer:read,session", false, []string{"unauthenticated", "insufficient_scope", "chain_invalid", "internal"}},
	"listPeople":    {"get", "/people", "bearer:read,session", false, []string{"unauthenticated", "insufficient_scope", "chain_invalid", "internal"}},
	"revokeKey":     {"post", "/keys/{credential_id}/revoke", "session", false, []string{"unauthenticated", "insufficient_scope", "forbidden", "invalid_parameter", "not_found", "invalid_state", "conflict", "chain_invalid", "internal"}},
	"beginAddKey":   {"post", "/keys/add/begin", "session", false, []string{"unauthenticated", "insufficient_scope", "forbidden", "invalid_parameter", "invalid_state", "chain_invalid", "internal"}},
	"confirmAddKey": {"post", "/keys/add/confirm", "session", true, []string{"unauthenticated", "insufficient_scope", "forbidden", "invalid_parameter", "invalid_state", "chain_invalid", "internal"}},
	"finishAddKey":  {"post", "/keys/add/finish", "session", false, []string{"unauthenticated", "insufficient_scope", "forbidden", "invalid_parameter", "invalid_state", "conflict", "chain_invalid", "internal"}},

	"createReleaseRequest":  {"post", "/release-requests", "bearer:propose,session", false, []string{"unauthenticated", "insufficient_scope", "forbidden", "invalid_parameter", "not_found", "invalid_state", "conflict", "chain_invalid", "internal"}},
	"getReleaseRequest":     {"get", "/release-requests/{request_id}", "bearer:read,session", false, []string{"unauthenticated", "insufficient_scope", "invalid_parameter", "not_found", "chain_invalid", "internal"}},
	"approveReleaseRequest": {"post", "/release-requests/{request_id}/approve", "session", true, []string{"unauthenticated", "insufficient_scope", "forbidden", "invalid_parameter", "not_found", "invalid_state", "conflict", "chain_invalid", "internal"}},

	"createProposal":    {"post", "/proposals", "bearer:propose,session", false, []string{"unauthenticated", "insufficient_scope", "forbidden", "invalid_parameter", "invalid_state", "conflict", "internal"}},
	"listProposals":     {"get", "/proposals", "bearer:read,session", false, []string{"unauthenticated", "insufficient_scope", "invalid_parameter", "invalid_cursor", "internal"}},
	"getProposal":       {"get", "/proposals/{proposal_id}", "bearer:read,session", false, []string{"unauthenticated", "insufficient_scope", "invalid_parameter", "not_found", "internal"}},
	"getProposalPolicy": {"get", "/proposals/{proposal_id}/policy", "bearer:read,session", false, []string{"unauthenticated", "insufficient_scope", "invalid_parameter", "not_found", "chain_invalid", "internal"}},
	"approveProposal":   {"post", "/proposals/{proposal_id}/approve", "session", true, []string{"unauthenticated", "insufficient_scope", "forbidden", "invalid_parameter", "not_found", "invalid_state", "conflict", "internal"}},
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

func s471Property(t *testing.T, schema map[string]any, prop string) map[string]any {
	t.Helper()
	props, _ := schema["properties"].(map[string]any)
	raw, ok := props[prop].(map[string]any)
	if !ok {
		t.Fatalf("schema has no property %q", prop)
	}
	return raw
}

func s471PropertyPattern(t *testing.T, schema map[string]any, prop string) string {
	t.Helper()
	pattern, _ := s471Property(t, schema, prop)["pattern"].(string)
	return pattern
}

func s471PropertyRef(t *testing.T, schema map[string]any, prop string) string {
	t.Helper()
	ref, _ := s471Property(t, schema, prop)["$ref"].(string)
	return ref
}

func s471Discriminator(t *testing.T, schema map[string]any, wantProp string, wantMapping map[string]string) {
	t.Helper()
	disc, _ := schema["discriminator"].(map[string]any)
	if disc["propertyName"] != wantProp {
		t.Errorf("discriminator propertyName = %v, want %q", disc["propertyName"], wantProp)
	}
	mapping, _ := disc["mapping"].(map[string]any)
	if len(mapping) != len(wantMapping) {
		t.Errorf("discriminator mapping has %d entries, want %d", len(mapping), len(wantMapping))
	}
	for key, wantRef := range wantMapping {
		if mapping[key] != wantRef {
			t.Errorf("discriminator mapping[%q] = %v, want %q", key, mapping[key], wantRef)
		}
	}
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
		"EnrollGitHubFinishResponse", "InviteToken", "SetupStatus", "EnrollInspectRequest",
		"EnrollInviteInspection", "EnrollInviteInspectionKind", "EnrollInviteCreateRequest",
		"EnrollmentInvite", "EnrollRedeemRequest", "EnrollRedeemResponse",
		"EnrollRegisterRequest", "EnrollRegisterResponse", "CredentialSummary",
		"KeyList", "AssertionApprovalRequest", "Approval", "QuorumState",
		"ReleaseAction", "ReleaseRequest", "ProposalAction",
		"PolicyChangeAction", "PersonAddAction", "KeyEnrollAction", "KeyRevokeAction",
		"ProposalActionRequest",
		"PolicyChangeActionRequest", "PersonAddActionRequest",
		"KeyEnrollActionRequest", "KeyRevokeActionRequest",
		"PolicyDocument",
		"Proposal", "CreateProposalRequest", "ProposalSummary", "ProposalList",
		"ProposalEffect", "ProposalPolicyDiff", "PolicyDiffChange", "PolicyDiffOmitted", "ProposalPolicy", "PolicyEffect",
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
			if got, _ := s["pattern"].(string); got != `^(?:[A-Za-z0-9_-]{43}|[A-Za-z0-9 -]{20,64})$` {
				t.Errorf("%s pattern = %q", tc.schema, got)
			}
			continue
		}
		if got := s471PropertyPattern(t, s471Schema(t, root, tc.schema), tc.prop); got != tc.want {
			t.Errorf("%s.%s pattern = %q, want %q", tc.schema, tc.prop, got, tc.want)
		}
	}

	sessionSchema := s471Schema(t, root, "Session")
	sessionRequired := s471Strings(t, sessionSchema["required"])
	hasOrgRequired := false
	for _, r := range sessionRequired {
		if r == "org" {
			hasOrgRequired = true
		}
	}
	if !hasOrgRequired || s471Property(t, sessionSchema, "org")["type"] != "string" {
		t.Errorf("Session must require a string org property: required=%v", sessionRequired)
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
	wantRelease := []string{"action", "org", "repo", "pr", "head", "base", "base_ref", "decision", "policy_hash", "nonce", "expires", "overrules"}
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
	for _, name := range []string{"admins", "admin_quorum", "enrollment_delay_seconds", "change_delay_seconds", "person_add_rounds"} {
		if _, ok := govProps[name]; !ok {
			t.Errorf("PolicyGovernance missing %s", name)
		}
	}
	rounds := s471Property(t, gov, "person_add_rounds")
	if rounds["type"] != "integer" || fmt.Sprint(rounds["minimum"]) != "1" || fmt.Sprint(rounds["maximum"]) != "2" {
		t.Errorf("PolicyGovernance.person_add_rounds = %v, want integer 1..2", rounds)
	}

	// ProposalAction is the signed response union discriminated by action.
	action := s471Schema(t, root, "ProposalAction")
	oneOf, _ := action["oneOf"].([]any)
	if len(oneOf) != 4 {
		t.Errorf("ProposalAction oneOf has %d entries, want 4", len(oneOf))
	}
	s471Discriminator(t, action, "action", map[string]string{
		"policy.change": "#/components/schemas/PolicyChangeAction",
		"person.add":    "#/components/schemas/PersonAddAction",
		"key.enroll":    "#/components/schemas/KeyEnrollAction",
		"key.revoke":    "#/components/schemas/KeyRevokeAction",
	})

	// ProposalActionRequest is the create-request union discriminated by type.
	requestAction := s471Schema(t, root, "ProposalActionRequest")
	requestOneOf, _ := requestAction["oneOf"].([]any)
	if len(requestOneOf) != 4 {
		t.Errorf("ProposalActionRequest oneOf has %d entries, want 4", len(requestOneOf))
	}
	s471Discriminator(t, requestAction, "type", map[string]string{
		"policy.change": "#/components/schemas/PolicyChangeActionRequest",
		"person.add":    "#/components/schemas/PersonAddActionRequest",
		"key.enroll":    "#/components/schemas/KeyEnrollActionRequest",
		"key.revoke":    "#/components/schemas/KeyRevokeActionRequest",
	})
	if got := s471PropertyRef(t, s471Schema(t, root, "CreateProposalRequest"), "action"); got != "#/components/schemas/ProposalActionRequest" {
		t.Errorf("CreateProposalRequest.action ref = %q, want ProposalActionRequest", got)
	}
	if got := s471PropertyRef(t, s471Schema(t, root, "Proposal"), "action"); got != "#/components/schemas/ProposalAction" {
		t.Errorf("Proposal.action ref = %q, want ProposalAction", got)
	}
	if got := s471PropertyRef(t, s471Schema(t, root, "ProposalSummary"), "action"); got != "#/components/schemas/ProposalAction" {
		t.Errorf("ProposalSummary.action ref = %q, want ProposalAction", got)
	}

	// Signed response branches match engine.ProposalAction and
	// facts.ValidateProposalAction exactly: six common fields plus type fields.
	commonSigned := []string{"action", "org", "base_policy_hash", "applies_at", "nonce", "expires"}
	signedCases := []struct {
		schema         string
		action         string
		typeFields     []string
		optionalFields []string
	}{
		{"PolicyChangeAction", "policy.change", []string{"policy_hash"}, nil},
		{"PersonAddAction", "person.add", []string{"github_login", "roles"}, []string{"first_key"}},
		{"KeyEnrollAction", "key.enroll", []string{"person_id"}, nil},
		{"KeyRevokeAction", "key.revoke", []string{"credential_id"}, nil},
	}
	patternCasesSigned := []struct {
		schema, prop, want string
	}{
		{"PolicyChangeAction", "base_policy_hash", `^[0-9a-f]{64}$`},
		{"PolicyChangeAction", "nonce", `^[A-Za-z0-9_-]{43}$`},
		{"PolicyChangeAction", "policy_hash", `^[0-9a-f]{64}$`},
		{"PersonAddAction", "base_policy_hash", `^[0-9a-f]{64}$`},
		{"PersonAddAction", "nonce", `^[A-Za-z0-9_-]{43}$`},
		{"KeyEnrollAction", "base_policy_hash", `^[0-9a-f]{64}$`},
		{"KeyEnrollAction", "nonce", `^[A-Za-z0-9_-]{43}$`},
		{"KeyEnrollAction", "person_id", `^per_[0-9a-f]{32}$`},
		{"KeyRevokeAction", "base_policy_hash", `^[0-9a-f]{64}$`},
		{"KeyRevokeAction", "nonce", `^[A-Za-z0-9_-]{43}$`},
		{"KeyRevokeAction", "credential_id", `^[A-Za-z0-9_-]{1,1365}$`},
	}
	for _, tc := range signedCases {
		branch := s471Schema(t, root, tc.schema)
		required := s471Strings(t, branch["required"])
		wantRequired := append(append([]string{}, commonSigned...), tc.typeFields...)
		sort.Strings(required)
		sort.Strings(wantRequired)
		if strings.Join(required, ",") != strings.Join(wantRequired, ",") {
			t.Errorf("%s required = %v, want %v", tc.schema, required, wantRequired)
		}
		props, _ := branch["properties"].(map[string]any)
		wantProps := append(append([]string{}, commonSigned...), tc.typeFields...)
		wantProps = append(wantProps, tc.optionalFields...)
		sort.Strings(wantProps)
		var gotProps []string
		for prop := range props {
			gotProps = append(gotProps, prop)
		}
		sort.Strings(gotProps)
		if strings.Join(gotProps, ",") != strings.Join(wantProps, ",") {
			t.Errorf("%s properties = %v, want %v", tc.schema, gotProps, wantProps)
		}
		for _, forbidden := range []string{"type", "policy"} {
			if _, ok := props[forbidden]; ok {
				t.Errorf("%s response schema has forbidden property %q", tc.schema, forbidden)
			}
		}
		actionProp := s471Property(t, branch, "action")
		if actionProp["type"] != "string" {
			t.Errorf("%s.action type = %v, want string", tc.schema, actionProp["type"])
		}
		if enum := s471Strings(t, actionProp["enum"]); len(enum) != 1 || enum[0] != tc.action {
			t.Errorf("%s.action enum = %v, want [%s]", tc.schema, enum, tc.action)
		}
		if s471Property(t, branch, "org")["type"] != "string" {
			t.Errorf("%s.org type = %v, want string", tc.schema, s471Property(t, branch, "org")["type"])
		}
		for _, field := range []string{"applies_at", "expires"} {
			prop := s471Property(t, branch, field)
			if prop["type"] != "integer" || prop["format"] != "int64" {
				t.Errorf("%s.%s type/format = %v/%v, want integer/int64", tc.schema, field, prop["type"], prop["format"])
			}
			if fmt.Sprint(prop["minimum"]) != "1" || fmt.Sprint(prop["maximum"]) != "9007199254740991" {
				t.Errorf("%s.%s bounds = %v..%v, want 1..9007199254740991", tc.schema, field, prop["minimum"], prop["maximum"])
			}
		}
	}
	for _, tc := range patternCasesSigned {
		if got := s471PropertyPattern(t, s471Schema(t, root, tc.schema), tc.prop); got != tc.want {
			t.Errorf("%s.%s pattern = %q, want %q", tc.schema, tc.prop, got, tc.want)
		}
	}
	personAdd := s471Schema(t, root, "PersonAddAction")
	if s471Property(t, personAdd, "github_login")["type"] != "string" {
		t.Errorf("PersonAddAction.github_login type = %v, want string", s471Property(t, personAdd, "github_login")["type"])
	}
	if s471Property(t, personAdd, "first_key")["type"] != "boolean" {
		t.Errorf("PersonAddAction.first_key type = %v, want boolean", s471Property(t, personAdd, "first_key")["type"])
	}
	roles := s471Property(t, personAdd, "roles")
	if roles["type"] != "array" || fmt.Sprint(roles["minItems"]) != "1" || roles["uniqueItems"] != true {
		t.Errorf("PersonAddAction.roles constraints = %v", roles)
	}
	roleItems, _ := roles["items"].(map[string]any)
	if roleItems["$ref"] != "#/components/schemas/PersonRole" {
		t.Errorf("PersonAddAction.roles items ref = %v, want PersonRole", roleItems["$ref"])
	}

	// Request branches keep the create-request shape discriminated by type.
	requestCases := []struct {
		schema    string
		action    string
		reqFields []string
	}{
		{"PolicyChangeActionRequest", "policy.change", []string{"type", "policy"}},
		{"PersonAddActionRequest", "person.add", []string{"type", "github_login", "roles"}},
		{"KeyEnrollActionRequest", "key.enroll", []string{"type", "person_id"}},
		{"KeyRevokeActionRequest", "key.revoke", []string{"type", "credential_id"}},
	}
	for _, tc := range requestCases {
		branch := s471Schema(t, root, tc.schema)
		required := s471Strings(t, branch["required"])
		want := append([]string(nil), tc.reqFields...)
		sort.Strings(required)
		sort.Strings(want)
		if strings.Join(required, ",") != strings.Join(want, ",") {
			t.Errorf("%s required = %v, want %v", tc.schema, required, want)
		}
		typeProp := s471Property(t, branch, "type")
		if typeProp["type"] != "string" {
			t.Errorf("%s.type type = %v, want string", tc.schema, typeProp["type"])
		}
		if enum := s471Strings(t, typeProp["enum"]); len(enum) != 1 || enum[0] != tc.action {
			t.Errorf("%s.type enum = %v, want [%s]", tc.schema, enum, tc.action)
		}
		for _, field := range tc.reqFields[1:] {
			s471Property(t, branch, field)
		}
	}
	if got := s471PropertyRef(t, s471Schema(t, root, "PolicyChangeActionRequest"), "policy"); got != "#/components/schemas/PolicyDocument" {
		t.Errorf("PolicyChangeActionRequest.policy ref = %q", got)
	}
	requestRoles := s471Property(t, s471Schema(t, root, "PersonAddActionRequest"), "roles")
	if _, ok := requestRoles["minItems"]; ok {
		t.Errorf("PersonAddActionRequest.roles unexpectedly has minItems: %v", requestRoles)
	}
	if _, ok := requestRoles["uniqueItems"]; ok {
		t.Errorf("PersonAddActionRequest.roles unexpectedly has uniqueItems: %v", requestRoles)
	}
}
