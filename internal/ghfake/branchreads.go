package ghfake

import (
	"net/http"
	"sort"
	"strings"
)

func (f *Fake) canSeeOrgPlan(rc *reqCtx, org string) bool {
	if rc.auth.Kind == authUser {
		f.mu.Lock()
		role := orgRoleLocked(f.store.state, org, rc.auth.UserLogin)
		f.mu.Unlock()
		return roleAtLeast(role, "admin")
	}
	if rc.auth.Kind == authInstallation {
		if !permissionAtLeast(rc.auth.Permissions, "organization_administration", "read") {
			return false
		}
		f.mu.Lock()
		inst := f.store.state.Installations[rc.auth.InstallationID]
		ok := inst != nil && strings.EqualFold(inst.Account, org)
		f.mu.Unlock()
		return ok
	}
	return false
}

func (f *Fake) branchProtectionJSON(bp BranchProtection, repo *Repo, branch, base string) map[string]any {
	apiRepo := base + "/api/v3/repos/" + escPath(repo.Owner, repo.Name)
	apiBranch := apiRepo + "/branches/" + escPath(branch)
	protURL := apiBranch + "/protection"
	checks := make([]any, 0, len(bp.RequiredStatusChecks))
	for _, c := range bp.RequiredStatusChecks {
		var appID any
		if c.IntegrationID != nil {
			appID = *c.IntegrationID
		}
		checks = append(checks, map[string]any{"context": c.Context, "app_id": appID})
	}
	contexts := append([]string{}, bp.Contexts...)
	enabled := false
	if bp.EnforceAdmins != nil {
		enabled = *bp.EnforceAdmins
	}
	out := map[string]any{
		"url":     protURL,
		"name":    branch,
		"enabled": true,
		"required_status_checks": map[string]any{
			"url":          protURL + "/required_status_checks",
			"strict":       bp.Strict,
			"contexts":     contexts,
			"checks":       checks,
			"contexts_url": protURL + "/required_status_checks/contexts",
		},
		"enforce_admins": map[string]any{
			"url":     protURL + "/enforce_admins",
			"enabled": enabled,
		},
		"allow_force_pushes": map[string]any{"enabled": bp.AllowForcePushes},
		"allow_deletions":    map[string]any{"enabled": bp.AllowDeletions},
		"protection_url":     protURL,
	}
	if len(bp.BypassUsers) > 0 {
		users := make([]any, 0, len(bp.BypassUsers))
		for _, login := range bp.BypassUsers {
			f.mu.Lock()
			u := f.userLocked(login)
			var id int64 = 1
			if u != nil {
				id = u.ID
			}
			f.mu.Unlock()
			users = append(users, simpleUserWithBase(base, login, id, "User"))
		}
		out["required_pull_request_reviews"] = map[string]any{
			"url":                             protURL + "/required_pull_request_reviews",
			"dismiss_stale_reviews":           false,
			"require_code_owner_reviews":      false,
			"required_approving_review_count": 0,
			"bypass_pull_request_allowances": map[string]any{
				"users": users,
				"teams": []any{},
				"apps":  []any{},
			},
		}
	}
	return out
}

func (f *Fake) handleGetBranchProtection(rc *reqCtx) *apiError {
	repo := f.repoCopy(rc.params["owner"], rc.params["repo"])
	if repo == nil {
		return refusalNotFound
	}
	if !f.planAllowsRepoRulesets(repo.Owner, repo.Private) {
		return refusalRepoRulesetPlanLimit()
	}
	branch := rc.params["branch"]
	if err := validateBranchName(branch); err != nil {
		return refusalNotFound
	}
	f.mu.Lock()
	bp := f.store.state.BranchProtections[branchProtectionKey(repo.Owner, repo.Name, branch)]
	var cp *BranchProtection
	if bp != nil {
		c := copyBranchProtection(bp)
		cp = &c
	}
	f.mu.Unlock()
	if cp == nil {
		return newAPIError(http.StatusNotFound, "Branch not protected")
	}
	writeJSON(rc.w, http.StatusOK, f.branchProtectionJSON(*cp, repo, branch, rc.base))
	return nil
}

func (f *Fake) handleGetBranchRules(rc *reqCtx) *apiError {
	repo := f.repoCopy(rc.params["owner"], rc.params["repo"])
	if repo == nil {
		return refusalNotFound
	}
	if !f.planAllowsRepoRulesets(repo.Owner, repo.Private) {
		return refusalRepoRulesetPlanLimit()
	}
	branch := rc.params["branch"]
	if err := validateBranchName(branch); err != nil {
		return refusalNotFound
	}
	ref := "refs/heads/" + branch
	rk := repoKey(repo.Owner, repo.Name)
	f.mu.Lock()
	var list []*Ruleset
	for _, rs := range f.store.state.Rulesets {
		if rs.Enforcement != "active" {
			continue
		}
		if rs.Target != "" && rs.Target != "branch" {
			continue
		}
		matches := rs.Repo == rk
		if !matches && rs.Org != "" && lower(rs.Org) == lower(repo.Owner) {
			matches = rulesetMatchesRepo(rs, repo)
		}
		if matches && rulesetMatchesRef(rs, repo, ref) {
			list = append(list, copyRuleset(rs))
		}
	}
	f.mu.Unlock()
	sort.Slice(list, func(i, j int) bool { return list[i].ID < list[j].ID })
	out := make([]any, 0)
	for _, rs := range list {
		sourceType := rs.SourceType
		if sourceType == "" {
			if rs.Org != "" {
				sourceType = "Organization"
			} else {
				sourceType = "Repository"
			}
		}
		source := rs.Source
		if source == "" {
			if rs.Org != "" {
				source = rs.Org
			} else {
				source = repo.Owner + "/" + repo.Name
			}
		}
		for _, r := range rs.Rules {
			entry := ruleJSON(r)
			entry["ruleset_source_type"] = sourceType
			entry["ruleset_source"] = source
			entry["ruleset_id"] = rs.ID
			out = append(out, entry)
		}
	}
	writeJSON(rc.w, http.StatusOK, out)
	return nil
}
