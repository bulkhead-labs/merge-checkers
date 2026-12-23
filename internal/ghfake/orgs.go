package ghfake

import (
	"net/http"
	"sort"
)

func (f *Fake) handleGetOrg(rc *reqCtx) *apiError {
	org := rc.params["org"]
	f.mu.Lock()
	o := f.orgLocked(org)
	var cp *Org
	if o != nil {
		c := *o
		cp = &c
	}
	f.mu.Unlock()
	if cp == nil {
		return refusalNotFound
	}
	writeJSON(rc.w, http.StatusOK, organizationJSON(cp, rc.base, f.canSeeOrgPlan(rc, cp.Login)))
	return nil
}

func (f *Fake) handleListOrgRepos(rc *reqCtx) *apiError {
	pp, apiErr := parsePageParams(rc.r)
	if apiErr != nil {
		return apiErr
	}
	org := rc.params["org"]
	f.mu.Lock()
	o := f.orgLocked(org)
	if o == nil {
		f.mu.Unlock()
		return refusalNotFound
	}
	var list []*Repo
	for _, repo := range f.store.state.Repos {
		if lower(repo.Owner) != lower(org) {
			continue
		}
		if rc.auth.Kind == authInstallation {
			if !rc.auth.AllRepos && !rc.auth.RepoIDs[repo.ID] {
				continue
			}
		}
		list = append(list, copyRepo(repo))
	}
	f.mu.Unlock()
	sort.Slice(list, func(i, j int) bool { return list[i].ID < list[j].ID })
	total := len(list)
	start, end := pageBounds(total, pp)
	out := make([]any, 0, end-start)
	for _, r := range list[start:end] {
		out = append(out, f.repoJSON(r, "minimal", rc.base))
	}
	setLinkHeader(rc.w, rc.r, total, pp)
	writeJSON(rc.w, http.StatusOK, out)
	return nil
}

func (f *Fake) handleCreateRepo(rc *reqCtx) *apiError {
	org := rc.params["org"]
	implemented := map[string]bool{"name": true, "private": true, "description": true}
	raw, apiErr := decodeStrictBody(rc, implemented)
	if apiErr != nil {
		return apiErr
	}
	var name string
	if apiErr := decodeBodyField(raw, "name", &name); apiErr != nil {
		return apiErr
	}
	if _, ok := raw["name"]; !ok || name == "" {
		return validationError("Validation Failed", apiErrorItem{Resource: "Repository", Field: "name", Code: "missing"})
	}
	if err := validateOwnerOrRepoName("repo", name); err != nil {
		return validationError("Validation Failed", apiErrorItem{Resource: "Repository", Field: "name", Code: "invalid"})
	}
	private := false
	if apiErr := decodeBodyField(raw, "private", &private); apiErr != nil {
		return apiErr
	}
	description := ""
	if apiErr := decodeBodyField(raw, "description", &description); apiErr != nil {
		return apiErr
	}
	f.mu.Lock()
	if f.orgLocked(org) == nil {
		f.mu.Unlock()
		return refusalNotFound
	}
	repo, apiErr := f.createRepoLocked(org, name, private, description)
	if apiErr != nil {
		f.mu.Unlock()
		return apiErr
	}
	cp := copyRepo(repo)
	f.mu.Unlock()
	writeJSON(rc.w, http.StatusCreated, f.repoJSON(cp, "full", rc.base))
	return nil
}

func (f *Fake) handleGetUser(rc *reqCtx) *apiError {
	login := rc.auth.UserLogin
	f.mu.Lock()
	u := f.userLocked(login)
	var cp *User
	if u != nil {
		c := *u
		cp = &c
	}
	f.mu.Unlock()
	if cp == nil {
		return refusalNotFound
	}
	writeJSON(rc.w, http.StatusOK, privateUserMap(rc.base, cp))
	return nil
}
