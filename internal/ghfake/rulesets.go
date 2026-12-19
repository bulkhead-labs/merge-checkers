package ghfake

import (
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strconv"
)

func (f *Fake) rulesetWriteAllowed(rc *reqCtx, repo *Repo) *apiError {
	if rc.auth.Kind != authUser {
		return nil
	}
	role := f.effectiveRepoRole(repo, rc.auth.UserLogin)
	if !roleAtLeast(role, "admin") {
		return refusalAdminRequired()
	}
	return nil
}

func (f *Fake) effectiveRepoRole(repo *Repo, login string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return effectiveRepoRoleLocked(f.store.state, repo, login)
}

func actorLogin(rc *reqCtx) string {
	if rc.auth.Kind == authUser {
		return rc.auth.UserLogin
	}
	rc.f.mu.Lock()
	defer rc.f.mu.Unlock()
	if app := rc.f.store.state.Apps[rc.auth.AppID]; app != nil {
		return app.Slug + "[bot]"
	}
	return "ghfake[bot]"
}

func copyRuleset(rs *Ruleset) *Ruleset {
	if rs == nil {
		return nil
	}
	c := *rs
	if rs.BypassActors != nil {
		c.BypassActors = make([]BypassActor, len(rs.BypassActors))
		for i, a := range rs.BypassActors {
			ca := a
			if a.ActorID != nil {
				v := *a.ActorID
				ca.ActorID = &v
			}
			c.BypassActors[i] = ca
		}
	}
	if rs.Conditions.RefName != nil {
		rn := &RefNameCondition{
			Include: append([]string(nil), rs.Conditions.RefName.Include...),
			Exclude: append([]string(nil), rs.Conditions.RefName.Exclude...),
		}
		c.Conditions.RefName = rn
	}
	if rs.Rules != nil {
		c.Rules = make([]RulesetRule, len(rs.Rules))
		for i, r := range rs.Rules {
			cr := r
			if r.Parameters != nil {
				p := *r.Parameters
				p.RequiredStatusChecks = append([]RequiredStatusCheck(nil), r.Parameters.RequiredStatusChecks...)
				for j := range p.RequiredStatusChecks {
					if r.Parameters.RequiredStatusChecks[j].IntegrationID != nil {
						v := *r.Parameters.RequiredStatusChecks[j].IntegrationID
						p.RequiredStatusChecks[j].IntegrationID = &v
					}
				}
				p.AllowedMergeMethods = append([]string(nil), r.Parameters.AllowedMergeMethods...)
				if r.Parameters.StrictRequiredStatusChecksPolicy != nil {
					v := *r.Parameters.StrictRequiredStatusChecksPolicy
					p.StrictRequiredStatusChecksPolicy = &v
				}
				if r.Parameters.DoNotEnforceOnCreate != nil {
					v := *r.Parameters.DoNotEnforceOnCreate
					p.DoNotEnforceOnCreate = &v
				}
				cr.Parameters = &p
			}
			c.Rules[i] = cr
		}
	}
	return &c
}

func (f *Fake) rulesetJSON(rs *Ruleset, repo *Repo, base string) map[string]any {
	actors := make([]any, 0, len(rs.BypassActors))
	for _, a := range rs.BypassActors {
		var actorID any
		if a.ActorID != nil {
			actorID = *a.ActorID
		}
		actors = append(actors, map[string]any{
			"actor_id":    actorID,
			"actor_type":  a.ActorType,
			"bypass_mode": a.BypassMode,
		})
	}
	rules := make([]any, 0, len(rs.Rules))
	for _, r := range rs.Rules {
		entry := map[string]any{"type": r.Type}
		if r.Parameters != nil {
			switch r.Type {
			case "required_status_checks":
				checks := make([]any, 0, len(r.Parameters.RequiredStatusChecks))
				for _, c := range r.Parameters.RequiredStatusChecks {
					item := map[string]any{"context": c.Context}
					if c.IntegrationID != nil {
						item["integration_id"] = *c.IntegrationID
					}
					checks = append(checks, item)
				}
				strict := false
				if r.Parameters.StrictRequiredStatusChecksPolicy != nil {
					strict = *r.Parameters.StrictRequiredStatusChecksPolicy
				}
				params := map[string]any{
					"required_status_checks":               checks,
					"strict_required_status_checks_policy": strict,
				}
				if r.Parameters.DoNotEnforceOnCreate != nil {
					params["do_not_enforce_on_create"] = *r.Parameters.DoNotEnforceOnCreate
				}
				entry["parameters"] = params
			case "pull_request":
				params := map[string]any{
					"dismiss_stale_reviews_on_push":     r.Parameters.DismissStaleReviewsOnPush,
					"require_code_owner_review":         r.Parameters.RequireCodeOwnerReview,
					"require_last_push_approval":        r.Parameters.RequireLastPushApproval,
					"required_approving_review_count":   r.Parameters.RequiredApprovingReviewCount,
					"required_review_thread_resolution": r.Parameters.RequiredReviewThreadResolution,
				}
				if r.Parameters.AllowedMergeMethods != nil {
					params["allowed_merge_methods"] = append([]string{}, r.Parameters.AllowedMergeMethods...)
				}
				entry["parameters"] = params
			}
		}
		rules = append(rules, entry)
	}
	apiRepo := base + "/api/v3/repos/" + escPath(repo.Owner, repo.Name)
	htmlRepo := base + "/" + escPath(repo.Owner, repo.Name)
	rsURL := apiRepo + "/rulesets/" + strconv.FormatInt(rs.ID, 10)
	htmlURL := htmlRepo + "/rules/settings/" + strconv.FormatInt(rs.ID, 10)
	out := map[string]any{
		"id":                      rs.ID,
		"name":                    rs.Name,
		"target":                  rs.Target,
		"source_type":             rs.SourceType,
		"source":                  rs.Source,
		"enforcement":             rs.Enforcement,
		"bypass_actors":           actors,
		"current_user_can_bypass": "never",
		"node_id":                 nodeID("RRS", rs.ID),
		"_links": map[string]any{
			"self": map[string]any{"href": rsURL},
			"html": map[string]any{"href": htmlURL},
		},
		"rules":      rules,
		"created_at": formatTime(rs.CreatedAt),
		"updated_at": formatTime(rs.UpdatedAt),
	}
	if rs.Conditions.RefName != nil {
		include := append([]string{}, rs.Conditions.RefName.Include...)
		exclude := append([]string{}, rs.Conditions.RefName.Exclude...)
		out["conditions"] = map[string]any{
			"ref_name": map[string]any{
				"include": include,
				"exclude": exclude,
			},
		}
	}
	return out
}

func (f *Fake) emitRulesetEvent(action string, rs *Ruleset, repo *Repo, sender string) {
	payload := map[string]any{
		"action": action,
		"repository_ruleset": map[string]any{
			"id":          rs.ID,
			"name":        rs.Name,
			"target":      rs.Target,
			"source_type": rs.SourceType,
			"source":      rs.Source,
			"enforcement": rs.Enforcement,
		},
		"repository": repoEventPayload(repo),
		"sender":     senderPayload(sender),
	}
	f.emit(Event{Type: "repository_ruleset", Action: action, Repo: repoKey(repo.Owner, repo.Name), Payload: payload})
}

func (f *Fake) handleListRepoRulesets(rc *reqCtx) *apiError {
	repo := f.repoCopy(rc.params["owner"], rc.params["repo"])
	if repo == nil {
		return refusalNotFound
	}
	rk := repoKey(repo.Owner, repo.Name)
	f.mu.Lock()
	var list []*Ruleset
	for _, rs := range f.store.state.Rulesets {
		if rs.Repo == rk {
			list = append(list, copyRuleset(rs))
		}
	}
	f.mu.Unlock()
	sort.Slice(list, func(i, j int) bool { return list[i].ID < list[j].ID })
	out := make([]any, 0, len(list))
	for _, rs := range list {
		out = append(out, f.rulesetJSON(rs, repo, rc.base))
	}
	writeJSON(rc.w, http.StatusOK, out)
	return nil
}

func (f *Fake) handleGetRepoRuleset(rc *reqCtx) *apiError {
	repo := f.repoCopy(rc.params["owner"], rc.params["repo"])
	if repo == nil {
		return refusalNotFound
	}
	id, err := strconv.ParseInt(rc.params["ruleset_id"], 10, 64)
	if err != nil {
		return refusalNotFound
	}
	rk := repoKey(repo.Owner, repo.Name)
	f.mu.Lock()
	rs := f.store.state.Rulesets[id]
	var cp *Ruleset
	if rs != nil && rs.Repo == rk {
		cp = copyRuleset(rs)
	}
	f.mu.Unlock()
	if cp == nil {
		return refusalNotFound
	}
	writeJSON(rc.w, http.StatusOK, f.rulesetJSON(cp, repo, rc.base))
	return nil
}

func (f *Fake) handleCreateRepoRuleset(rc *reqCtx) *apiError {
	repo := f.repoCopy(rc.params["owner"], rc.params["repo"])
	if repo == nil {
		return refusalNotFound
	}
	if apiErr := f.rulesetWriteAllowed(rc, repo); apiErr != nil {
		return apiErr
	}
	raw, apiErr := readRulesetBody(rc)
	if apiErr != nil {
		return apiErr
	}
	rs, apiErr := f.parseRulesetBody(raw, nil)
	if apiErr != nil {
		return apiErr
	}
	rk := repoKey(repo.Owner, repo.Name)
	now := f.nowFunc()
	f.mu.Lock()
	rs.ID = f.store.state.nextID("ruleset")
	rs.Repo = rk
	rs.SourceType = "Repository"
	rs.Source = repo.Owner + "/" + repo.Name
	rs.CreatedAt = now
	rs.UpdatedAt = now
	f.store.state.Rulesets[rs.ID] = rs
	if err := f.persistLocked(); err != nil {
		f.mu.Unlock()
		return newAPIError(http.StatusInternalServerError, "Internal error")
	}
	cp := copyRuleset(rs)
	f.mu.Unlock()
	f.emitRulesetEvent("created", cp, repo, actorLogin(rc))
	writeJSON(rc.w, http.StatusCreated, f.rulesetJSON(cp, repo, rc.base))
	return nil
}

func (f *Fake) handleUpdateRepoRuleset(rc *reqCtx) *apiError {
	repo := f.repoCopy(rc.params["owner"], rc.params["repo"])
	if repo == nil {
		return refusalNotFound
	}
	if apiErr := f.rulesetWriteAllowed(rc, repo); apiErr != nil {
		return apiErr
	}
	id, err := strconv.ParseInt(rc.params["ruleset_id"], 10, 64)
	if err != nil {
		return refusalNotFound
	}
	rk := repoKey(repo.Owner, repo.Name)
	f.mu.Lock()
	existing := f.store.state.Rulesets[id]
	var existingCopy *Ruleset
	if existing != nil && existing.Repo == rk {
		existingCopy = copyRuleset(existing)
	}
	f.mu.Unlock()
	if existingCopy == nil {
		return refusalNotFound
	}
	raw, apiErr := readRulesetBody(rc)
	if apiErr != nil {
		return apiErr
	}
	rs, apiErr := f.parseRulesetBody(raw, existingCopy)
	if apiErr != nil {
		return apiErr
	}
	now := f.nowFunc()
	f.mu.Lock()
	stored := f.store.state.Rulesets[id]
	if stored == nil || stored.Repo != rk {
		f.mu.Unlock()
		return refusalNotFound
	}
	rs.ID = id
	rs.Repo = rk
	rs.SourceType = "Repository"
	rs.Source = repo.Owner + "/" + repo.Name
	rs.CreatedAt = stored.CreatedAt
	rs.UpdatedAt = now
	f.store.state.Rulesets[id] = rs
	if err := f.persistLocked(); err != nil {
		f.mu.Unlock()
		return newAPIError(http.StatusInternalServerError, "Internal error")
	}
	cp := copyRuleset(rs)
	f.mu.Unlock()
	f.emitRulesetEvent("edited", cp, repo, actorLogin(rc))
	writeJSON(rc.w, http.StatusOK, f.rulesetJSON(cp, repo, rc.base))
	return nil
}

func (f *Fake) handleDeleteRepoRuleset(rc *reqCtx) *apiError {
	repo := f.repoCopy(rc.params["owner"], rc.params["repo"])
	if repo == nil {
		return refusalNotFound
	}
	if apiErr := f.rulesetWriteAllowed(rc, repo); apiErr != nil {
		return apiErr
	}
	id, err := strconv.ParseInt(rc.params["ruleset_id"], 10, 64)
	if err != nil {
		return refusalNotFound
	}
	rk := repoKey(repo.Owner, repo.Name)
	f.mu.Lock()
	stored := f.store.state.Rulesets[id]
	if stored == nil || stored.Repo != rk {
		f.mu.Unlock()
		return refusalNotFound
	}
	cp := copyRuleset(stored)
	delete(f.store.state.Rulesets, id)
	if err := f.persistLocked(); err != nil {
		f.mu.Unlock()
		return newAPIError(http.StatusInternalServerError, "Internal error")
	}
	f.mu.Unlock()
	f.emitRulesetEvent("deleted", cp, repo, actorLogin(rc))
	rc.w.WriteHeader(http.StatusNoContent)
	return nil
}

// readRulesetBody accepts the slice's request fields and ignores the read-only
// response fields go-github always includes when a RepositoryRuleset value is
// sent back (source is not omitempty there).
func readRulesetBody(rc *reqCtx) (map[string]json.RawMessage, *apiError) {
	raw, apiErr := readBodyRaw(rc.r)
	if apiErr != nil {
		return nil, apiErr
	}
	allowed := map[string]bool{
		"name": true, "target": true, "enforcement": true,
		"bypass_actors": true, "conditions": true, "rules": true,
		"source": true, "source_type": true, "id": true, "node_id": true,
		"_links": true, "current_user_can_bypass": true,
		"created_at": true, "updated_at": true,
	}
	for key := range raw {
		if !allowed[key] {
			return nil, validationError(fmt.Sprintf("%q is not a permitted key", key),
				apiErrorItem{Resource: "Field", Field: key, Code: "invalid"})
		}
	}
	return raw, nil
}

func invalidField(field string) *apiError {
	return validationError("Validation Failed", apiErrorItem{Resource: "RepositoryRuleset", Field: field, Code: "invalid"})
}

func decodeStrictNestedMap(raw json.RawMessage, field string, allowed map[string]bool) (map[string]json.RawMessage, *apiError) {
	if string(raw) == "null" {
		return map[string]json.RawMessage{}, nil
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(raw, &obj); err != nil || obj == nil {
		return nil, invalidField(field)
	}
	for k := range obj {
		if !allowed[k] {
			return nil, invalidField(field + "." + k)
		}
	}
	return obj, nil
}

func decodeBoolJSON(raw json.RawMessage, field string) (bool, *apiError) {
	var b bool
	if err := json.Unmarshal(raw, &b); err != nil {
		return false, invalidField(field)
	}
	return b, nil
}

func decodeIntJSON(raw json.RawMessage, field string) (int64, *apiError) {
	var n int64
	if err := json.Unmarshal(raw, &n); err != nil {
		return 0, invalidField(field)
	}
	return n, nil
}

func decodeStringArray(raw json.RawMessage, field string) ([]string, *apiError) {
	var list []string
	if err := json.Unmarshal(raw, &list); err != nil {
		return nil, invalidField(field)
	}
	if list == nil {
		list = []string{}
	}
	return list, nil
}

func (f *Fake) parseRulesetBody(raw map[string]json.RawMessage, existing *Ruleset) (*Ruleset, *apiError) {
	rs := &Ruleset{Target: "branch", Enforcement: "active"}
	if existing != nil {
		rs = copyRuleset(existing)
	}
	if data, ok := raw["name"]; ok {
		if err := json.Unmarshal(data, &rs.Name); err != nil || rs.Name == "" {
			return nil, invalidField("name")
		}
	} else if existing == nil {
		return nil, invalidField("name")
	}
	if data, ok := raw["target"]; ok {
		var target string
		if err := json.Unmarshal(data, &target); err != nil {
			return nil, invalidField("target")
		}
		if target != "branch" {
			return nil, invalidField("target")
		}
		rs.Target = target
	}
	if rs.Target == "" {
		rs.Target = "branch"
	}
	if data, ok := raw["enforcement"]; ok {
		var enf string
		if err := json.Unmarshal(data, &enf); err != nil {
			return nil, invalidField("enforcement")
		}
		if enf != "active" && enf != "disabled" {
			return nil, invalidField("enforcement")
		}
		rs.Enforcement = enf
	} else if existing == nil {
		return nil, invalidField("enforcement")
	}
	if data, ok := raw["bypass_actors"]; ok {
		actors, apiErr := f.parseBypassActors(data)
		if apiErr != nil {
			return nil, apiErr
		}
		rs.BypassActors = actors
	}
	if data, ok := raw["conditions"]; ok {
		cond, apiErr := parseRulesetConditions(data)
		if apiErr != nil {
			return nil, apiErr
		}
		rs.Conditions = cond
	}
	if data, ok := raw["rules"]; ok {
		rules, apiErr := parseRulesetRules(data)
		if apiErr != nil {
			return nil, apiErr
		}
		rs.Rules = rules
	}
	return rs, nil
}

func (f *Fake) parseBypassActors(raw json.RawMessage) ([]BypassActor, *apiError) {
	if string(raw) == "null" {
		return nil, nil
	}
	var list []json.RawMessage
	if err := json.Unmarshal(raw, &list); err != nil {
		return nil, invalidField("bypass_actors")
	}
	out := make([]BypassActor, 0, len(list))
	for _, item := range list {
		allowed := map[string]bool{"actor_id": true, "actor_type": true, "bypass_mode": true}
		obj, apiErr := decodeStrictNestedMap(item, "bypass_actors", allowed)
		if apiErr != nil {
			return nil, apiErr
		}
		data, ok := obj["actor_type"]
		if !ok {
			return nil, invalidField("bypass_actors.actor_type")
		}
		var actorType string
		if err := json.Unmarshal(data, &actorType); err != nil {
			return nil, invalidField("bypass_actors.actor_type")
		}
		switch actorType {
		case "Integration", "OrganizationAdmin", "RepositoryRole":
		default:
			return nil, invalidField("bypass_actors.actor_type")
		}
		mode := "always"
		if data, ok := obj["bypass_mode"]; ok && string(data) != "null" {
			if err := json.Unmarshal(data, &mode); err != nil {
				return nil, invalidField("bypass_actors.bypass_mode")
			}
		}
		if mode != "always" && mode != "pull_request" {
			return nil, invalidField("bypass_actors.bypass_mode")
		}
		actor := BypassActor{ActorType: actorType, BypassMode: mode}
		if actorType == "Integration" || actorType == "RepositoryRole" {
			data, ok := obj["actor_id"]
			if !ok || string(data) == "null" {
				return nil, invalidField("bypass_actors.actor_id")
			}
			id, apiErr := decodeIntJSON(data, "bypass_actors.actor_id")
			if apiErr != nil {
				return nil, apiErr
			}
			if actorType == "RepositoryRole" && id != 2 && id != 4 && id != 5 {
				return nil, invalidField("bypass_actors.actor_id")
			}
			if actorType == "Integration" && id <= 0 {
				return nil, invalidField("bypass_actors.actor_id")
			}
			actor.ActorID = &id
		}
		out = append(out, actor)
	}
	return out, nil
}

func parseRulesetConditions(raw json.RawMessage) (RulesetConditions, *apiError) {
	var cond RulesetConditions
	if string(raw) == "null" {
		return cond, nil
	}
	allowed := map[string]bool{"ref_name": true}
	obj, apiErr := decodeStrictNestedMap(raw, "conditions", allowed)
	if apiErr != nil {
		return cond, apiErr
	}
	data, ok := obj["ref_name"]
	if !ok || string(data) == "null" {
		return cond, nil
	}
	refAllowed := map[string]bool{"include": true, "exclude": true}
	refObj, apiErr := decodeStrictNestedMap(data, "conditions.ref_name", refAllowed)
	if apiErr != nil {
		return cond, apiErr
	}
	rn := &RefNameCondition{}
	if data, ok := refObj["include"]; ok {
		inc, apiErr := decodeStringArray(data, "conditions.ref_name.include")
		if apiErr != nil {
			return cond, apiErr
		}
		rn.Include = inc
	}
	if data, ok := refObj["exclude"]; ok {
		exc, apiErr := decodeStringArray(data, "conditions.ref_name.exclude")
		if apiErr != nil {
			return cond, apiErr
		}
		rn.Exclude = exc
	}
	cond.RefName = rn
	return cond, nil
}

func parseRulesetRules(raw json.RawMessage) ([]RulesetRule, *apiError) {
	if string(raw) == "null" {
		return nil, nil
	}
	var list []json.RawMessage
	if err := json.Unmarshal(raw, &list); err != nil {
		return nil, invalidField("rules")
	}
	out := make([]RulesetRule, 0, len(list))
	for _, item := range list {
		allowed := map[string]bool{"type": true, "parameters": true}
		obj, apiErr := decodeStrictNestedMap(item, "rules", allowed)
		if apiErr != nil {
			return nil, apiErr
		}
		data, ok := obj["type"]
		if !ok {
			return nil, invalidField("rules.type")
		}
		var typ string
		if err := json.Unmarshal(data, &typ); err != nil {
			return nil, invalidField("rules.type")
		}
		rule := RulesetRule{Type: typ}
		switch typ {
		case "deletion", "non_fast_forward":
			if p, ok := obj["parameters"]; ok && string(p) != "null" {
				params, apiErr := decodeStrictNestedMap(p, "rules.parameters", map[string]bool{})
				if apiErr != nil {
					return nil, apiErr
				}
				if len(params) > 0 {
					return nil, invalidField("rules.parameters")
				}
			}
		case "required_status_checks":
			p, ok := obj["parameters"]
			if !ok || string(p) == "null" {
				return nil, invalidField("rules.parameters")
			}
			params, apiErr := parseRequiredStatusChecksParams(p)
			if apiErr != nil {
				return nil, apiErr
			}
			rule.Parameters = params
		case "pull_request":
			p, ok := obj["parameters"]
			if !ok || string(p) == "null" {
				return nil, invalidField("rules.parameters")
			}
			params, apiErr := parsePullRequestParams(p)
			if apiErr != nil {
				return nil, apiErr
			}
			rule.Parameters = params
		default:
			return nil, invalidField("rules.type")
		}
		out = append(out, rule)
	}
	return out, nil
}

func parseRequiredStatusChecksParams(raw json.RawMessage) (*RulesetRuleParameters, *apiError) {
	allowed := map[string]bool{
		"required_status_checks":               true,
		"strict_required_status_checks_policy": true,
		"do_not_enforce_on_create":             true,
	}
	obj, apiErr := decodeStrictNestedMap(raw, "rules.parameters", allowed)
	if apiErr != nil {
		return nil, apiErr
	}
	p := &RulesetRuleParameters{}
	data, ok := obj["required_status_checks"]
	if !ok || string(data) == "null" {
		return nil, invalidField("required_status_checks")
	}
	var checks []json.RawMessage
	if err := json.Unmarshal(data, &checks); err != nil {
		return nil, invalidField("required_status_checks")
	}
	for _, item := range checks {
		itemObj, apiErr := decodeStrictNestedMap(item, "required_status_checks", map[string]bool{"context": true, "integration_id": true})
		if apiErr != nil {
			return nil, apiErr
		}
		var c RequiredStatusCheck
		ctxRaw, ok := itemObj["context"]
		if !ok {
			return nil, invalidField("required_status_checks.context")
		}
		if err := json.Unmarshal(ctxRaw, &c.Context); err != nil || c.Context == "" {
			return nil, invalidField("required_status_checks.context")
		}
		if data, ok := itemObj["integration_id"]; ok && string(data) != "null" {
			id, apiErr := decodeIntJSON(data, "required_status_checks.integration_id")
			if apiErr != nil {
				return nil, apiErr
			}
			if id <= 0 {
				return nil, invalidField("required_status_checks.integration_id")
			}
			c.IntegrationID = &id
		}
		p.RequiredStatusChecks = append(p.RequiredStatusChecks, c)
	}
	strict := false
	if data, ok := obj["strict_required_status_checks_policy"]; ok {
		b, apiErr := decodeBoolJSON(data, "strict_required_status_checks_policy")
		if apiErr != nil {
			return nil, apiErr
		}
		strict = b
	}
	p.StrictRequiredStatusChecksPolicy = &strict
	if data, ok := obj["do_not_enforce_on_create"]; ok && string(data) != "null" {
		b, apiErr := decodeBoolJSON(data, "do_not_enforce_on_create")
		if apiErr != nil {
			return nil, apiErr
		}
		p.DoNotEnforceOnCreate = &b
	}
	return p, nil
}

func parsePullRequestParams(raw json.RawMessage) (*RulesetRuleParameters, *apiError) {
	allowed := map[string]bool{
		"allowed_merge_methods":             true,
		"dismiss_stale_reviews_on_push":     true,
		"require_code_owner_review":         true,
		"require_last_push_approval":        true,
		"required_approving_review_count":   true,
		"required_review_thread_resolution": true,
	}
	obj, apiErr := decodeStrictNestedMap(raw, "rules.parameters", allowed)
	if apiErr != nil {
		return nil, apiErr
	}
	p := &RulesetRuleParameters{}
	if data, ok := obj["allowed_merge_methods"]; ok && string(data) != "null" {
		methods, apiErr := decodeStringArray(data, "allowed_merge_methods")
		if apiErr != nil {
			return nil, apiErr
		}
		for _, m := range methods {
			if m != "merge" && m != "squash" && m != "rebase" {
				return nil, invalidField("allowed_merge_methods")
			}
		}
		p.AllowedMergeMethods = methods
	}
	for _, field := range []string{
		"dismiss_stale_reviews_on_push",
		"require_code_owner_review",
		"require_last_push_approval",
		"required_review_thread_resolution",
	} {
		if data, ok := obj[field]; ok {
			b, apiErr := decodeBoolJSON(data, field)
			if apiErr != nil {
				return nil, apiErr
			}
			if b {
				return nil, invalidField(field)
			}
		}
	}
	if data, ok := obj["required_approving_review_count"]; ok {
		n, apiErr := decodeIntJSON(data, "required_approving_review_count")
		if apiErr != nil {
			return nil, apiErr
		}
		if n != 0 {
			return nil, invalidField("required_approving_review_count")
		}
	}
	return p, nil
}
