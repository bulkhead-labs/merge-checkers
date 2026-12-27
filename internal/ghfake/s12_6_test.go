package ghfake_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/bulkhead-labs/merge-checkers/internal/ghfake"
	"github.com/google/go-github/v93/github"
	"github.com/santhosh-tekuri/jsonschema/v6"
)

type specOperation struct {
	Method string
	Path   string
	Op     map[string]any
}

func loadSlice(t *testing.T) (map[string]any, map[string]specOperation) {
	t.Helper()
	var doc map[string]any
	if err := json.Unmarshal(ghfake.SpecSliceForTest(), &doc); err != nil {
		t.Fatalf("parse slice: %v", err)
	}
	ops := map[string]specOperation{}
	paths, _ := doc["paths"].(map[string]any)
	for p, rawItem := range paths {
		item, _ := rawItem.(map[string]any)
		for method, rawOp := range item {
			op, ok := rawOp.(map[string]any)
			if !ok {
				continue
			}
			id, _ := op["operationId"].(string)
			if id != "" {
				ops[id] = specOperation{Method: strings.ToUpper(method), Path: p, Op: op}
			}
		}
	}
	return doc, ops
}

func resolveSliceRef(doc map[string]any, v any) any {
	for depth := 0; depth < 30; depth++ {
		m, ok := v.(map[string]any)
		if !ok {
			return v
		}
		ref, _ := m["$ref"].(string)
		if !strings.HasPrefix(ref, "#/") {
			return v
		}
		var cur any = doc
		for _, part := range strings.Split(ref[2:], "/") {
			part = strings.ReplaceAll(part, "~1", "/")
			part = strings.ReplaceAll(part, "~0", "~")
			cm, ok := cur.(map[string]any)
			if !ok {
				return v
			}
			cur = cm[part]
		}
		v = cur
	}
	return v
}

func TestS_12_6_RoutesMatchGitHubDescription(t *testing.T) {
	_, ops := loadSlice(t)
	routes := ghfake.RoutesForTest()
	routeOps := map[string]bool{}
	for _, r := range routes {
		if routeOps[r.OperationID] {
			t.Errorf("duplicate operationId in route table: %s", r.OperationID)
		}
		routeOps[r.OperationID] = true
		loc, ok := ops[r.OperationID]
		if !ok {
			t.Errorf("route %s %s operationId %q not in slice", r.Method, r.Pattern, r.OperationID)
			continue
		}
		if loc.Method != r.Method {
			t.Errorf("%s: route method %s, slice method %s", r.OperationID, r.Method, loc.Method)
		}
		if loc.Path != r.Pattern {
			t.Errorf("%s: route path %s, slice path %s", r.OperationID, r.Pattern, loc.Path)
		}
	}
	for id := range ops {
		if !routeOps[id] {
			t.Errorf("slice operation %q is not in the route table (slice should be pruned to the table)", id)
		}
	}
}

func successBodyFor(op string, mainSHA string) any {
	switch op {
	case "repos/create-in-org":
		return map[string]any{"name": "api-created", "private": true}
	case "pulls/create":
		return map[string]any{"title": "API PR", "head": "feature2", "base": "main"}
	case "pulls/update":
		return map[string]any{"title": "Retitled"}
	case "pulls/create-review":
		return map[string]any{"body": "ok", "event": "APPROVE"}
	case "checks/create":
		return map[string]any{"name": "merge-checkers", "head_sha": mainSHA, "status": "queued"}
	case "checks/update":
		return map[string]any{"status": "completed", "conclusion": "success"}
	case "apps/create-installation-access-token":
		return map[string]any{}
	case "git/create-ref":
		return map[string]any{"ref": "refs/heads/created", "sha": mainSHA}
	case "git/update-ref":
		return map[string]any{"sha": mainSHA, "force": true}
	case "pulls/merge":
		return map[string]any{"merge_method": "merge"}
	case "repos/create-repo-ruleset":
		return map[string]any{
			"name": "fixture", "target": "branch", "enforcement": "active",
			"conditions":    map[string]any{"ref_name": map[string]any{"include": []string{"~DEFAULT_BRANCH"}, "exclude": []string{"refs/heads/tmp/*"}}},
			"bypass_actors": []any{},
			"rules": []any{
				map[string]any{"type": "deletion"},
				map[string]any{"type": "non_fast_forward"},
				map[string]any{"type": "required_status_checks", "parameters": map[string]any{
					"required_status_checks":               []any{map[string]any{"context": "merge-checkers"}},
					"strict_required_status_checks_policy": false,
				}},
				map[string]any{"type": "pull_request", "parameters": map[string]any{
					"allowed_merge_methods":             []string{"merge", "squash", "rebase"},
					"dismiss_stale_reviews_on_push":     false,
					"require_code_owner_review":         false,
					"require_last_push_approval":        false,
					"required_approving_review_count":   0,
					"required_review_thread_resolution": false,
				}},
			},
		}
	case "repos/update-repo-ruleset":
		return successBodyFor("repos/create-repo-ruleset", mainSHA)
	case "repos/create-org-ruleset", "repos/update-org-ruleset":
		return map[string]any{
			"name": "org-fixture", "target": "branch", "enforcement": "active",
			"conditions": map[string]any{
				"ref_name":        map[string]any{"include": []string{"~DEFAULT_BRANCH"}, "exclude": []string{}},
				"repository_name": map[string]any{"include": []string{"~ALL"}, "exclude": []string{}},
			},
			"bypass_actors": []any{},
			"rules":         []any{map[string]any{"type": "deletion"}, map[string]any{"type": "non_fast_forward"}},
		}
	case "repos/create-webhook":
		return map[string]any{
			"config": map[string]any{"url": "http://127.0.0.1:1/hook", "content_type": "json", "secret": "fixture"},
			"events": []string{"push"}, "active": true,
		}
	case "repos/update-webhook":
		return map[string]any{"active": true}
	case "apps/update-webhook-config-for-app":
		return map[string]any{"url": "http://127.0.0.1:1/app-hook", "content_type": "json"}
	}
	return nil
}

func exerciseImplementedRoutes(t *testing.T) {
	t.Helper()
	env := startEnv(t)
	env.CreateOrg(t, "acme")
	env.User(t, "alice")
	env.SetOrgRole(t, "alice", "acme", "owner")
	env.CreateRepo(t, "acme", "r1", true)
	mainSHA := env.Push(t, "alice", "acme", "r1", "main", map[string]any{"README.md": "base\n"}, "base")
	env.Push(t, "alice", "acme", "r1", "feature", map[string]any{"README.md": "feature\n"}, "feature")
	env.Push(t, "alice", "acme", "r1", "feature2", map[string]any{"README.md": "feature2\n"}, "feature2")
	aliceToken := env.Token(t, "alice")
	aliceClient := env.Client(t, aliceToken)
	ctx := context.Background()
	pr, _, err := aliceClient.PullRequests.Create(ctx, "acme", "r1", github.CreatePullRequest{
		Title: github.String("Fixture PR"), Head: "feature", Base: "main",
	})
	if err != nil {
		t.Fatalf("fixture PR: %v", err)
	}
	_ = pr
	app := env.NewApp(t, allPermissions())
	inst := env.InstallApp(t, app, "acme", nil, nil)
	minter := newTokenMinter(t, env, app, inst.ID)
	oauthRedirect := env.URL + "/oauth/callback"
	oauthClientID, oauthSecret := env.EnableOAuth(t, app, []string{oauthRedirect})
	checksClient := env.Client(t, minter.token(map[string]string{"checks": "write"}, []string{"r1"}))
	run, _, err := checksClient.Checks.CreateCheckRun(ctx, "acme", "r1", github.CreateCheckRunOptions{
		Name: "merge-checkers", HeadSHA: mainSHA, Status: github.String("completed"), Conclusion: github.String("success"),
	})
	if err != nil {
		t.Fatalf("fixture check run: %v", err)
	}
	runID := run.GetID()
	trueVal := true
	if err := env.Fake.SetBranchProtection("acme", "r1", "main", ghfake.BranchProtection{
		RequiredStatusChecks: []ghfake.RequiredStatusCheck{{Context: "merge-checkers"}},
		EnforceAdmins:        &trueVal,
	}); err != nil {
		t.Fatalf("seed branch protection: %v", err)
	}
	for _, route := range ghfake.RoutesForTest() {
		if route.Stub {
			continue
		}
		if route.OperationID == "apps/create-from-manifest" {
			manifestJSON, _ := json.Marshal(map[string]any{
				"name": "Merge Checkers",
				"url":  "http://127.0.0.1:1",
				"hook_attributes": map[string]any{
					"url": "http://127.0.0.1:1/webhooks/github", "active": true,
				},
				"redirect_url":             "http://127.0.0.1:1/manifest/callback",
				"callback_urls":            []string{"http://127.0.0.1:1/enroll/github/callback"},
				"public":                   false,
				"request_oauth_on_install": false,
				"default_permissions": map[string]string{
					"checks": "write", "pull_requests": "write", "contents": "read",
					"members": "read", "administration": "read", "organization_administration": "read",
					"organization_rulesets": "read",
				},
				"default_events": []string{"push", "pull_request", "pull_request_review", "check_run", "repository_ruleset"},
			})
			form := url.Values{"manifest": {string(manifestJSON)}}
			manifestReq, err := http.NewRequest("POST", env.URL+"/organizations/acme/settings/apps/new?state=manifest-state", strings.NewReader(form.Encode()))
			if err != nil {
				t.Fatalf("manifest request: %v", err)
			}
			manifestReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			noRedirect := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
			manifestResp, err := noRedirect.Do(manifestReq)
			if err != nil {
				t.Fatalf("manifest form POST: %v", err)
			}
			manifestBody, _ := io.ReadAll(manifestResp.Body)
			_ = manifestResp.Body.Close()
			if manifestResp.StatusCode != http.StatusFound {
				t.Fatalf("manifest form POST status = %d, want 302; body=%s", manifestResp.StatusCode, manifestBody)
			}
			loc, err := url.Parse(manifestResp.Header.Get("Location"))
			if err != nil {
				t.Fatalf("manifest redirect location: %v", err)
			}
			code := loc.Query().Get("code")
			if code == "" {
				t.Fatalf("manifest redirect missing code: %s", manifestResp.Header.Get("Location"))
			}
			path := strings.ReplaceAll(route.Pattern, "{code}", url.PathEscape(code))
			res := doAPI(t, env, route.Method, path, "", nil, nil)
			if res.Status < 200 || res.Status >= 300 {
				t.Errorf("implemented route %s %s (%s) status = %d, want 2xx; body=%s", route.Method, route.Pattern, route.OperationID, res.Status, res.Body)
			}
			continue
		}
		if route.Auth == "app_basic" {
			ghuToken := oauthSignInAndToken(t, env, oauthClientID, oauthSecret, oauthRedirect, "alice")
			path := strings.ReplaceAll(route.Pattern, "{client_id}", oauthClientID)
			basic := "Basic " + base64.StdEncoding.EncodeToString([]byte(oauthClientID+":"+oauthSecret))
			res := doAPI(t, env, route.Method, path, "", map[string]string{"Authorization": basic}, map[string]any{"access_token": ghuToken})
			if res.Status < 200 || res.Status >= 300 {
				t.Errorf("implemented route %s %s (%s) status = %d, want 2xx; body=%s", route.Method, route.Pattern, route.OperationID, res.Status, res.Body)
			}
			continue
		}
		var token string
		switch route.Auth {
		case "app_jwt":
			token = minter.jwt
		case "user":
			token = aliceToken
		case "installation", "installation|user":
			if route.Permission == "" {
				token = minter.token(nil, []string{"r1"})
			} else if route.Level == "admin" {
				token = aliceToken
			} else {
				token = minter.token(map[string]string{route.Permission: route.Level}, []string{"r1"})
			}
		}
		if route.OperationID == "pulls/merge" {
			token = aliceToken
		}
		path := fixtureRoutePath(t, env, route.Pattern, "r1", inst.ID, runID)
		body := successBodyFor(route.OperationID, mainSHA)
		if body == nil && (route.Method == "POST" || route.Method == "PATCH" || route.Method == "PUT") {
			body = map[string]any{}
		}
		res := doAPI(t, env, route.Method, path, token, nil, body)
		if res.Status < 200 || res.Status >= 300 {
			t.Errorf("implemented route %s %s (%s) status = %d, want 2xx; body=%s", route.Method, route.Pattern, route.OperationID, res.Status, res.Body)
		}
	}
}

func absolutizeRefs(v any, base string) any {
	switch x := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, child := range x {
			if k == "$ref" {
				if s, ok := child.(string); ok && strings.HasPrefix(s, "#/") {
					out[k] = base + s
					continue
				}
			}
			out[k] = absolutizeRefs(child, base)
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, child := range x {
			out[i] = absolutizeRefs(child, base)
		}
		return out
	default:
		return v
	}
}

const sliceResourceID = "https://ghfake.test/slice.json"

func TestS_12_6_ResponsesValidateAgainstDescription(t *testing.T) {
	// Drive every implemented route successfully so this test also works when
	// run on its own; S-12-1..3 have already appended their recordings too.
	exerciseImplementedRoutes(t)

	sliceRaw, ops := loadSlice(t)
	docVal, err := jsonschema.UnmarshalJSON(bytes.NewReader(ghfake.SpecSliceForTest()))
	if err != nil {
		t.Fatalf("decode slice for validator: %v", err)
	}
	compiler := jsonschema.NewCompiler()
	if err := compiler.AddResource(sliceResourceID, docVal); err != nil {
		t.Fatalf("add slice resource: %v", err)
	}
	compiled := map[string]*jsonschema.Schema{}
	compileSchema := func(id string, schema map[string]any) *jsonschema.Schema {
		t.Helper()
		if sch, ok := compiled[id]; ok {
			return sch
		}
		encoded, err := json.Marshal(absolutizeRefs(schema, sliceResourceID))
		if err != nil {
			t.Fatalf("marshal schema %s: %v", id, err)
		}
		val, err := jsonschema.UnmarshalJSON(bytes.NewReader(encoded))
		if err != nil {
			t.Fatalf("decode schema %s: %v", id, err)
		}
		resourceID := "https://ghfake.test/compiled/" + id
		if err := compiler.AddResource(resourceID, val); err != nil {
			t.Fatalf("add schema %s: %v", id, err)
		}
		sch, err := compiler.Compile(resourceID)
		if err != nil {
			t.Fatalf("compile schema %s: %v", id, err)
		}
		compiled[id] = sch
		return sch
	}

	var checkExtra func(value any, schema any, path string) error
	var chooseAndCheck func(value any, alts []any, path string) error
	chooseAndCheck = func(value any, alts []any, path string) error {
		var lastErr error
		for i, alt := range alts {
			if err := checkExtra(value, alt, path); err == nil {
				return nil
			} else {
				lastErr = fmt.Errorf("branch %d: %w", i, err)
			}
		}
		return lastErr
	}
	checkExtra = func(value any, schemaAny any, path string) error {
		schema, _ := resolveSliceRef(sliceRaw, schemaAny).(map[string]any)
		if schema == nil {
			return nil
		}
		if all, ok := schema["allOf"].([]any); ok {
			merged := map[string]any{}
			for k, v := range schema {
				if k != "allOf" {
					merged[k] = v
				}
			}
			props := map[string]any{}
			if existing, ok := merged["properties"].(map[string]any); ok {
				for k, v := range existing {
					props[k] = v
				}
			}
			for _, sub := range all {
				resolved, _ := resolveSliceRef(sliceRaw, sub).(map[string]any)
				if resolved == nil {
					continue
				}
				if sp, ok := resolved["properties"].(map[string]any); ok {
					for k, v := range sp {
						props[k] = v
					}
				}
				if a, ok := resolved["additionalProperties"]; ok {
					if boolA, isBool := a.(bool); isBool && !boolA {
						merged["additionalProperties"] = false
					} else if _, isMap := a.(map[string]any); isMap {
						merged["additionalProperties"] = a
					}
				}
			}
			if len(props) > 0 {
				merged["properties"] = props
			}
			schema = merged
		}
		if alts, ok := schema["oneOf"].([]any); ok {
			return chooseAndCheck(value, alts, path)
		}
		if alts, ok := schema["anyOf"].([]any); ok {
			return chooseAndCheck(value, alts, path)
		}
		if value == nil {
			return nil
		}
		switch val := value.(type) {
		case map[string]any:
			props, _ := schema["properties"].(map[string]any)
			addl, hasAddl := schema["additionalProperties"]
			for key, child := range val {
				childPath := path + "." + key
				if propSchema, ok := props[key]; ok {
					if err := checkExtra(child, propSchema, childPath); err != nil {
						return err
					}
					continue
				}
				if hasAddl {
					switch a := addl.(type) {
					case bool:
						if a {
							continue
						}
						return fmt.Errorf("extra key %s not in schema", childPath)
					case map[string]any:
						if err := checkExtra(child, a, childPath); err != nil {
							return err
						}
						continue
					}
				}
				if props != nil {
					return fmt.Errorf("extra key %s not in schema", childPath)
				}
				if schema["type"] == "object" || schema["additionalProperties"] == false {
					return fmt.Errorf("extra key %s not in schema", childPath)
				}
			}
		case []any:
			if items, ok := schema["items"]; ok {
				for i, child := range val {
					if err := checkExtra(child, items, fmt.Sprintf("%s[%d]", path, i)); err != nil {
						return err
					}
				}
			}
		}
		return nil
	}
	records := apiRecorder.snapshot()
	validated := 0
	for _, rec := range records {
		if rec.StatusCode < 200 || rec.StatusCode >= 300 {
			continue
		}
		if !strings.HasPrefix(strings.ToLower(rec.ContentType), "application/json") {
			continue
		}
		if rec.OperationID == "" {
			continue
		}
		loc, ok := ops[rec.OperationID]
		if !ok {
			t.Errorf("recorded operation %q not in slice", rec.OperationID)
			continue
		}
		responses, _ := loc.Op["responses"].(map[string]any)
		rawResp, ok := responses[fmt.Sprintf("%d", rec.StatusCode)]
		if !ok {
			t.Errorf("%s: status %d not in description responses", rec.OperationID, rec.StatusCode)
			continue
		}
		respObj, _ := resolveSliceRef(sliceRaw, rawResp).(map[string]any)
		content, _ := respObj["content"].(map[string]any)
		media, ok := content["application/json"].(map[string]any)
		if !ok {
			t.Errorf("%s status %d: no application/json response schema", rec.OperationID, rec.StatusCode)
			continue
		}
		schemaMap, ok := media["schema"].(map[string]any)
		if !ok {
			t.Errorf("%s status %d: response schema is not an object", rec.OperationID, rec.StatusCode)
			continue
		}
		id := fmt.Sprintf("%s/%d", strings.ReplaceAll(rec.OperationID, "/", "_"), rec.StatusCode)
		sch := compileSchema(id, schemaMap)
		value, err := jsonschema.UnmarshalJSON(bytes.NewReader(rec.Body))
		if err != nil {
			t.Errorf("%s %s status %d: response is not JSON: %v; body=%s", rec.Method, rec.Path, rec.StatusCode, err, rec.Body)
			continue
		}
		if err := sch.Validate(value); err != nil {
			t.Errorf("%s %s status %d does not validate against %s: %v\nbody=%s", rec.Method, rec.Path, rec.StatusCode, rec.OperationID, err, rec.Body)
			continue
		}
		if err := checkExtra(value, schemaMap, rec.OperationID); err != nil {
			t.Errorf("%s %s status %d has extra/invalid keys: %v\nbody=%s", rec.Method, rec.Path, rec.StatusCode, err, rec.Body)
			continue
		}
		validated++
	}
	if validated == 0 {
		t.Fatal("no successful JSON responses were recorded to validate")
	}
	t.Logf("validated %d recorded success responses against the slice", validated)
}

func TestS_12_6_UnimplementedIsNeverSuccess(t *testing.T) {
	env := startEnv(t)
	env.CreateOrg(t, "acme")
	env.User(t, "alice")
	env.SetOrgRole(t, "alice", "acme", "owner")
	env.CreateRepo(t, "acme", "r1", true)
	env.Push(t, "alice", "acme", "r1", "main", map[string]any{"README.md": "base\n"}, "base")
	env.Push(t, "alice", "acme", "r1", "feature", map[string]any{"README.md": "feature\n"}, "feature")
	aliceToken := env.Token(t, "alice")
	app := env.NewApp(t, allPermissions())
	inst := env.InstallApp(t, app, "acme", nil, nil)
	minter := newTokenMinter(t, env, app, inst.ID)

	for _, route := range ghfake.RoutesForTest() {
		if !route.Stub {
			continue
		}
		name := route.Method + " " + route.Pattern
		t.Run(name, func(t *testing.T) {
			token := minter.jwt
			switch route.Auth {
			case "installation", "installation|user":
				if route.Level == "admin" {
					token = aliceToken
				} else {
					token = minter.token(map[string]string{route.Permission: route.Level}, []string{"r1"})
				}
			case "user":
				token = aliceToken
			}
			res := routeRequest(t, env, route, "r1", token, inst.ID, 1)
			if res.Status != http.StatusNotImplemented {
				t.Fatalf("stub status = %d, want 501; body=%s", res.Status, res.Body)
			}
			var body struct {
				Message string `json:"message"`
				Status  int    `json:"status"`
			}
			decodeJSON(t, res.Body, &body)
			want := "ghfake: not implemented: " + route.Method + " " + route.Pattern
			if body.Message != want || body.Status != http.StatusNotImplemented {
				t.Errorf("stub body = %+v, want message %q status 501", body, want)
			}
			var errResp github.ErrorResponse
			if err := json.Unmarshal(res.Body, &errResp); err != nil || errResp.Message != want {
				t.Errorf("stub body does not decode as github.ErrorResponse: %v (%s)", err, res.Body)
			}
		})
	}

	// Unknown path -> 404 GitHub-shaped.
	res := doAPI(t, env, "GET", "/does/not/exist", aliceToken, nil, nil)
	if res.Status != http.StatusNotFound {
		t.Errorf("unknown path status = %d, want 404", res.Status)
	}
	assertErrorShape(t, res, http.StatusNotFound)

	// Unknown body key -> 422 naming the key.
	checksToken := minter.token(map[string]string{"checks": "write"}, []string{"r1"})
	res = doAPI(t, env, "POST", "/repos/acme/r1/check-runs", checksToken, nil, map[string]any{
		"name": "merge-checkers", "head_sha": "0000000000000000000000000000000000000000", "bogus": true,
	})
	if res.Status != http.StatusUnprocessableEntity {
		t.Errorf("unknown body key status = %d, want 422; body=%s", res.Status, res.Body)
	} else {
		var msg struct {
			Message string `json:"message"`
		}
		decodeJSON(t, res.Body, &msg)
		if msg.Message != `"bogus" is not a permitted key` {
			t.Errorf("unknown body key message = %q, want %q", msg.Message, `"bogus" is not a permitted key`)
		}
	}

	// Documented but unimplemented top-level field and nested output field -> 501.
	res = doAPI(t, env, "POST", "/repos/acme/r1/check-runs", checksToken, nil, map[string]any{
		"name": "merge-checkers", "head_sha": "0000000000000000000000000000000000000000", "actions": []any{},
	})
	if res.Status != http.StatusNotImplemented || !strings.Contains(string(res.Body), "actions") {
		t.Errorf("actions field status=%d body=%s, want 501 naming actions", res.Status, res.Body)
	}
	res = doAPI(t, env, "POST", "/repos/acme/r1/check-runs", checksToken, nil, map[string]any{
		"name": "merge-checkers", "head_sha": "0000000000000000000000000000000000000000",
		"output": map[string]any{"summary": "x", "annotations": []any{}},
	})
	if res.Status != http.StatusNotImplemented || !strings.Contains(string(res.Body), "output.annotations") {
		t.Errorf("output.annotations status=%d body=%s, want 501 naming output.annotations", res.Status, res.Body)
	}
	res = doAPI(t, env, "POST", "/repos/acme/r1/pulls", aliceToken, nil, map[string]any{
		"title": "x", "head": "feature", "base": "main", "head_repo": "acme/r1",
	})
	if res.Status != http.StatusNotImplemented || !strings.Contains(string(res.Body), "head_repo") {
		t.Errorf("head_repo status=%d body=%s, want 501 naming head_repo", res.Status, res.Body)
	}

	// Unsupported Accept -> 415; bad API version -> 400.
	res = doAPI(t, env, "GET", "/repos/acme/r1", aliceToken, map[string]string{"Accept": "text/plain"}, nil)
	if res.Status != http.StatusUnsupportedMediaType {
		t.Errorf("unsupported Accept status = %d, want 415; body=%s", res.Status, res.Body)
	}
	assertErrorShape(t, res, http.StatusUnsupportedMediaType)
	res = doAPI(t, env, "GET", "/repos/acme/r1", aliceToken, map[string]string{"X-GitHub-Api-Version": "1999-01-01"}, nil)
	if res.Status != http.StatusBadRequest {
		t.Errorf("bad API version status = %d, want 400; body=%s", res.Status, res.Body)
	}
	assertErrorShape(t, res, http.StatusBadRequest)
}

func assertErrorShape(t *testing.T, res httpResult, wantStatus int) {
	t.Helper()
	if res.Status != wantStatus {
		t.Fatalf("status = %d, want %d; body=%s", res.Status, wantStatus, res.Body)
	}
	var raw map[string]any
	decodeJSON(t, res.Body, &raw)
	if msg, _ := raw["message"].(string); msg == "" {
		t.Errorf("error body missing message: %s", res.Body)
	}
	if _, ok := raw["documentation_url"].(string); !ok {
		t.Errorf("error body missing documentation_url: %s", res.Body)
	}
	if status, ok := raw["status"].(float64); !ok || int(status) != wantStatus {
		t.Errorf("error body status = %v, want %d; body=%s", raw["status"], wantStatus, res.Body)
	}
	var errResp github.ErrorResponse
	if err := json.Unmarshal(res.Body, &errResp); err != nil || errResp.Message == "" {
		t.Errorf("error body does not decode as github.ErrorResponse: %v (%s)", err, res.Body)
	}
}

func TestS_12_6_ErrorBodiesGitHubShaped(t *testing.T) {
	// Ensure there is at least one error body even when run alone.
	env := startEnv(t)
	mustStatus(t, doAPI(t, env, "GET", "/app", "", nil, nil), http.StatusUnauthorized)
	doAPI(t, env, "GET", "/nope", "", nil, nil)

	records := apiRecorder.snapshot()
	seenErrors := 0
	for _, rec := range records {
		if rec.StatusCode < 400 {
			continue
		}
		seenErrors++
		var raw map[string]any
		if err := json.Unmarshal(rec.Body, &raw); err != nil {
			t.Errorf("%s %s status %d: error body is not JSON: %v; body=%s", rec.Method, rec.Path, rec.StatusCode, err, rec.Body)
			continue
		}
		msg, _ := raw["message"].(string)
		if msg == "" {
			t.Errorf("%s %s status %d: missing message; body=%s", rec.Method, rec.Path, rec.StatusCode, rec.Body)
		}
		if _, ok := raw["documentation_url"].(string); !ok {
			t.Errorf("%s %s status %d: missing documentation_url; body=%s", rec.Method, rec.Path, rec.StatusCode, rec.Body)
		}
		if status, ok := raw["status"].(float64); !ok || int(status) != rec.StatusCode {
			t.Errorf("%s %s: body status %v != HTTP status %d; body=%s", rec.Method, rec.Path, raw["status"], rec.StatusCode, rec.Body)
		}
		var errResp github.ErrorResponse
		if err := json.Unmarshal(rec.Body, &errResp); err != nil || errResp.Message == "" {
			t.Errorf("%s %s: does not decode as github.ErrorResponse: %v; body=%s", rec.Method, rec.Path, err, rec.Body)
		}
		if rec.StatusCode == http.StatusUnprocessableEntity {
			if errs, ok := raw["errors"].([]any); ok {
				for _, e := range errs {
					em, _ := e.(map[string]any)
					if em["resource"] == nil || em["field"] == nil || em["code"] == nil {
						t.Errorf("%s %s: 422 error item missing resource/field/code: %v", rec.Method, rec.Path, em)
					}
				}
			}
		}
	}
	if seenErrors == 0 {
		t.Fatal("no error responses were recorded")
	}
	t.Logf("validated %d recorded error bodies", seenErrors)
}
