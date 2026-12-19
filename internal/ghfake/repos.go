package ghfake

import (
	"net/http"
	"strings"
)

func (f *Fake) repoCopy(owner, name string) *Repo {
	f.mu.Lock()
	defer f.mu.Unlock()
	return copyRepo(f.repoByOwnerNameLocked(owner, name))
}

func (f *Fake) handleGetRepo(rc *reqCtx) *apiError {
	repo := f.repoCopy(rc.params["owner"], rc.params["repo"])
	if repo == nil {
		return refusalNotFound
	}
	writeJSON(rc.w, http.StatusOK, f.repoJSON(repo, "full", rc.base))
	return nil
}

func (f *Fake) handleGetBranch(rc *reqCtx) *apiError {
	repo := f.repoCopy(rc.params["owner"], rc.params["repo"])
	if repo == nil {
		return refusalNotFound
	}
	branch := rc.params["branch"]
	if err := validateBranchName(branch); err != nil {
		return refusalNotFound
	}
	dir := f.store.repoDir(repo.Owner, repo.Name)
	sha, err := f.git.resolveBranch(dir, branch)
	if err != nil {
		return newAPIError(http.StatusNotFound, "Branch not found")
	}
	info, err := f.git.commitInfo(dir, sha)
	if err != nil {
		return refusalNotFound
	}
	apiRepo := rc.apiURL("/repos/" + escPath(repo.Owner, repo.Name))
	branchURL := apiRepo + "/branches/" + escPath(branch)
	writeJSON(rc.w, http.StatusOK, map[string]any{
		"name":       branch,
		"commit":     f.commitJSON(repo, info, rc.base),
		"protected":  false,
		"protection": map[string]any{},
		"_links": map[string]any{
			"html": rc.htmlURL("/" + escPath(repo.Owner, repo.Name) + "/tree/" + escPath(branch)),
			"self": branchURL,
		},
		"protection_url": branchURL + "/protection",
	})
	return nil
}

func (f *Fake) handleGetRef(rc *reqCtx) *apiError {
	repo := f.repoCopy(rc.params["owner"], rc.params["repo"])
	if repo == nil {
		return refusalNotFound
	}
	raw := strings.TrimPrefix(rc.params["ref"], "/")
	full := raw
	switch {
	case strings.HasPrefix(raw, "refs/"):
		full = raw
	case strings.HasPrefix(raw, "heads/") || strings.HasPrefix(raw, "tags/"):
		full = "refs/" + raw
	default:
		full = "refs/heads/" + raw
	}
	if err := f.git.checkRefFormat(full); err != nil {
		return refusalNotFound
	}
	dir := f.store.repoDir(repo.Owner, repo.Name)
	sha, err := f.git.resolveCommit(dir, full)
	if err != nil {
		return refusalNotFound
	}
	apiRepo := rc.apiURL("/repos/" + escPath(repo.Owner, repo.Name))
	writeJSON(rc.w, http.StatusOK, map[string]any{
		"ref":     full,
		"node_id": nodeID("R", 0),
		"url":     apiRepo + "/git/" + escPath(full),
		"object": map[string]any{
			"sha":  sha,
			"type": "commit",
			"url":  apiRepo + "/git/commits/" + sha,
		},
	})
	return nil
}

func (f *Fake) handleGetCommit(rc *reqCtx) *apiError {
	repo := f.repoCopy(rc.params["owner"], rc.params["repo"])
	if repo == nil {
		return refusalNotFound
	}
	dir := f.store.repoDir(repo.Owner, repo.Name)
	ref := rc.params["ref"]
	sha, err := f.git.resolveCommit(dir, ref)
	if err != nil {
		return newAPIError(http.StatusNotFound, "No commit found for SHA: "+ref)
	}
	info, err := f.git.commitInfo(dir, sha)
	if err != nil {
		return refusalNotFound
	}
	writeJSON(rc.w, http.StatusOK, f.commitJSON(repo, info, rc.base))
	return nil
}
