package ghfake

import (
	"net/http"
	"sort"
	"strconv"
)

func (f *Fake) handleGetApp(rc *reqCtx) *apiError {
	f.mu.Lock()
	app := f.store.state.Apps[rc.auth.AppID]
	var cp *App
	if app != nil {
		cp = copyApp(app)
	}
	f.mu.Unlock()
	if cp == nil {
		return refusalNotFound
	}
	writeJSON(rc.w, http.StatusOK, f.integrationJSON(cp, rc.base))
	return nil
}

func (f *Fake) handleListInstallations(rc *reqCtx) *apiError {
	pp, apiErr := parsePageParams(rc.r)
	if apiErr != nil {
		return apiErr
	}
	f.mu.Lock()
	var list []*Installation
	for _, inst := range f.store.state.Installations {
		if inst.AppID == rc.auth.AppID {
			list = append(list, copyInstallation(inst))
		}
	}
	app := copyApp(f.store.state.Apps[rc.auth.AppID])
	f.mu.Unlock()
	sort.Slice(list, func(i, j int) bool { return list[i].ID < list[j].ID })
	total := len(list)
	start, end := pageBounds(total, pp)
	out := make([]any, 0, end-start)
	for _, inst := range list[start:end] {
		out = append(out, f.installationJSON(inst, app, rc.base))
	}
	setLinkHeader(rc.w, rc.r, total, pp)
	writeJSON(rc.w, http.StatusOK, out)
	return nil
}

func (f *Fake) handleListOrgInstallations(rc *reqCtx) *apiError {
	pp, apiErr := parsePageParams(rc.r)
	if apiErr != nil {
		return apiErr
	}
	org := rc.params["org"]
	type pair struct {
		inst *Installation
		app  *App
	}
	f.mu.Lock()
	var list []pair
	for _, inst := range f.store.state.Installations {
		if lower(inst.Account) != lower(org) {
			continue
		}
		list = append(list, pair{inst: copyInstallation(inst), app: copyApp(f.store.state.Apps[inst.AppID])})
	}
	f.mu.Unlock()
	sort.Slice(list, func(i, j int) bool { return list[i].inst.ID < list[j].inst.ID })
	total := len(list)
	start, end := pageBounds(total, pp)
	out := make([]any, 0, end-start)
	for _, p := range list[start:end] {
		out = append(out, f.installationJSON(p.inst, p.app, rc.base))
	}
	setLinkHeader(rc.w, rc.r, total, pp)
	writeJSON(rc.w, http.StatusOK, map[string]any{
		"total_count":   total,
		"installations": out,
	})
	return nil
}

func (f *Fake) handleGetInstallation(rc *reqCtx) *apiError {
	id, err := strconv.ParseInt(rc.params["installation_id"], 10, 64)
	if err != nil {
		return refusalNotFound
	}
	f.mu.Lock()
	inst := f.store.state.Installations[id]
	var cp *Installation
	var app *App
	if inst != nil && inst.AppID == rc.auth.AppID {
		cp = copyInstallation(inst)
		app = copyApp(f.store.state.Apps[inst.AppID])
	}
	f.mu.Unlock()
	if cp == nil {
		return refusalNotFound
	}
	writeJSON(rc.w, http.StatusOK, f.installationJSON(cp, app, rc.base))
	return nil
}

func (f *Fake) handleGetRepoInstallation(rc *reqCtx) *apiError {
	owner, name := rc.params["owner"], rc.params["repo"]
	f.mu.Lock()
	repo := f.repoByOwnerNameLocked(owner, name)
	var found *Installation
	var app *App
	if repo != nil {
		for _, inst := range f.store.state.Installations {
			if inst.AppID == rc.auth.AppID && installationCoversRepoLocked(inst, repo) {
				found = copyInstallation(inst)
				app = copyApp(f.store.state.Apps[inst.AppID])
				break
			}
		}
	}
	f.mu.Unlock()
	if found == nil {
		return refusalNotFound
	}
	writeJSON(rc.w, http.StatusOK, f.installationJSON(found, app, rc.base))
	return nil
}

func (f *Fake) handleGetOrgInstallation(rc *reqCtx) *apiError {
	org := rc.params["org"]
	f.mu.Lock()
	var found *Installation
	var app *App
	for _, inst := range f.store.state.Installations {
		if inst.AppID == rc.auth.AppID && lower(inst.Account) == lower(org) {
			found = copyInstallation(inst)
			app = copyApp(f.store.state.Apps[inst.AppID])
			break
		}
	}
	f.mu.Unlock()
	if found == nil {
		return refusalNotFound
	}
	writeJSON(rc.w, http.StatusOK, f.installationJSON(found, app, rc.base))
	return nil
}

func (f *Fake) handleCreateInstallationToken(rc *reqCtx) *apiError {
	id, err := strconv.ParseInt(rc.params["installation_id"], 10, 64)
	if err != nil {
		return refusalNotFound
	}
	implemented := map[string]bool{"permissions": true, "repositories": true, "repository_ids": true}
	raw, apiErr := decodeStrictBody(rc, implemented)
	if apiErr != nil {
		return apiErr
	}
	var req installationTokenRequest
	if err := decodeBodyField(raw, "permissions", &req.Permissions); err != nil {
		return err
	}
	if err := decodeBodyField(raw, "repositories", &req.Repositories); err != nil {
		return err
	}
	if err := decodeBodyField(raw, "repository_ids", &req.RepositoryIDs); err != nil {
		return err
	}
	f.mu.Lock()
	inst := f.store.state.Installations[id]
	if inst == nil || inst.AppID != rc.auth.AppID {
		f.mu.Unlock()
		return refusalNotFound
	}
	if inst.Suspended {
		f.mu.Unlock()
		return refusalInstallSuspended
	}
	app := copyApp(f.store.state.Apps[rc.auth.AppID])
	if app == nil {
		f.mu.Unlock()
		return refusalNotFound
	}
	token, rec, repos, apiErr := f.createInstallationTokenLocked(app, inst, req)
	if apiErr != nil {
		f.mu.Unlock()
		return apiErr
	}
	recCopy := *rec
	repoCopies := make([]*Repo, 0, len(repos))
	for _, r := range repos {
		repoCopies = append(repoCopies, copyRepo(r))
	}
	f.mu.Unlock()
	writeJSON(rc.w, http.StatusCreated, installationTokenJSON(token, &recCopy, repoCopies, rc.base, f))
	return nil
}

func (f *Fake) handleListInstallationRepos(rc *reqCtx) *apiError {
	pp, apiErr := parsePageParams(rc.r)
	if apiErr != nil {
		return apiErr
	}
	f.mu.Lock()
	inst := f.store.state.Installations[rc.auth.InstallationID]
	if inst == nil {
		f.mu.Unlock()
		return refusalNotFound
	}
	instCopy := copyInstallation(inst)
	all := installationReposLocked(f.store.state, instCopy)
	var repos []*Repo
	for _, r := range all {
		if rc.auth.AllRepos {
			repos = append(repos, copyRepo(r))
		} else if rc.auth.RepoIDs[r.ID] {
			repos = append(repos, copyRepo(r))
		}
	}
	f.mu.Unlock()
	total := len(repos)
	start, end := pageBounds(total, pp)
	out := make([]any, 0, end-start)
	for _, r := range repos[start:end] {
		out = append(out, f.repoJSON(r, "repository", rc.base))
	}
	setLinkHeader(rc.w, rc.r, total, pp)
	selection := "selected"
	if instCopy.RepositorySelection == "all" && rc.auth.AllRepos {
		selection = "all"
	}
	writeJSON(rc.w, http.StatusOK, map[string]any{
		"total_count":          total,
		"repositories":         out,
		"repository_selection": selection,
	})
	return nil
}
