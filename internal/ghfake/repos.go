package ghfake

import (
	"fmt"
	"net/http"
	"os"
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

// RenameRepo renames a repository while keeping its numeric ID, matching
// GitHub: the bare git directory, stored state keys, PRs, reviews, check runs,
// rulesets, hooks, activities and installation repo lists all move to the new
// name. The old name is released and a later CreateRepo with that name gets a
// new ID.
func (f *Fake) RenameRepo(owner, name, newName string) (*Repo, error) {
	if err := validateOwnerOrRepoName("repo", newName); err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	repo := f.repoByOwnerNameLocked(owner, name)
	if repo == nil {
		return nil, fmt.Errorf("ghfake: unknown repo %s/%s", owner, name)
	}
	oldRK := repoKey(repo.Owner, repo.Name)
	newRK := repoKey(repo.Owner, newName)
	if oldRK != newRK && f.store.state.Repos[newRK] != nil {
		return nil, fmt.Errorf("ghfake: repo %s/%s already exists", repo.Owner, newName)
	}
	now := f.nowFunc()
	oldFull := repo.Owner + "/" + repo.Name
	newFull := repo.Owner + "/" + newName
	oldDir := f.store.repoDir(repo.Owner, repo.Name)
	newDir := f.store.repoDir(repo.Owner, newName)
	movedDir := false
	if oldDir != newDir {
		if err := os.Rename(oldDir, newDir); err != nil {
			return nil, fmt.Errorf("ghfake: rename repo dir: %w", err)
		}
		movedDir = true
	}
	restoreDir := func() {
		if movedDir {
			_ = os.Rename(newDir, oldDir)
		}
	}
	delete(f.store.state.Repos, oldRK)
	repo.Name = newName
	repo.UpdatedAt = now
	wasOldRK := func(rk string) bool { return lower(rk) == oldRK }
	// Pull requests, reviews and check runs are keyed by "<repo>#<n>" or "<repo>#<id>".
	prs := make(map[string]*PullRequest, len(f.store.state.PullRequests))
	for _, p := range f.store.state.PullRequests {
		if wasOldRK(p.Repo) {
			p.Repo = newRK
		}
		if p.HeadRepo != "" && strings.EqualFold(p.HeadRepo, oldFull) {
			p.HeadRepo = newFull
		}
		prs[prKey(p.Repo, p.Number)] = p
	}
	f.store.state.PullRequests = prs
	reviews := make(map[string][]*PullReview, len(f.store.state.Reviews))
	for _, list := range f.store.state.Reviews {
		for _, r := range list {
			if wasOldRK(r.Repo) {
				r.Repo = newRK
			}
			reviews[prKey(r.Repo, r.Number)] = append(reviews[prKey(r.Repo, r.Number)], r)
		}
	}
	f.store.state.Reviews = reviews
	checks := make(map[string]*CheckRun, len(f.store.state.CheckRuns))
	for _, run := range f.store.state.CheckRuns {
		if wasOldRK(run.Repo) {
			run.Repo = newRK
		}
		checks[checkRunKey(run.Repo, run.ID)] = run
	}
	f.store.state.CheckRuns = checks
	if m := f.store.state.RepoRoles[oldRK]; m != nil {
		f.store.state.RepoRoles[newRK] = m
		if newRK != oldRK {
			delete(f.store.state.RepoRoles, oldRK)
		}
	}
	if oldRK != newRK {
		for k, bp := range f.store.state.BranchProtections {
			if strings.HasPrefix(k, oldRK+"@") {
				delete(f.store.state.BranchProtections, k)
				bp.Repo = newRK
				f.store.state.BranchProtections[branchProtectionKey(repo.Owner, newName, bp.Branch)] = bp
			}
		}
		if acts := f.store.state.Activities[oldRK]; acts != nil {
			f.store.state.Activities[newRK] = acts
			delete(f.store.state.Activities, oldRK)
		}
	}
	for _, r := range f.store.state.Rulesets {
		if wasOldRK(r.Repo) {
			r.Repo = newRK
		}
	}
	for _, h := range f.store.state.Hooks {
		if wasOldRK(h.Repo) {
			h.Repo = newRK
		}
	}
	for _, inst := range f.store.state.Installations {
		for i, full := range inst.Repos {
			if strings.EqualFold(full, oldFull) {
				inst.Repos[i] = newFull
			}
		}
	}
	f.store.state.Repos[newRK] = repo
	if err := f.persistLocked(); err != nil {
		f.store.state.Repos[oldRK] = repo
		if oldRK != newRK {
			delete(f.store.state.Repos, newRK)
		}
		repo.Name = oldFull[strings.LastIndex(oldFull, "/")+1:]
		restoreDir()
		return nil, err
	}
	return copyRepo(repo), nil
}

// GetRepo returns a copy of a repository by owner and name.
func (f *Fake) GetRepo(owner, name string) (*Repo, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	repo := f.repoByOwnerNameLocked(owner, name)
	if repo == nil {
		return nil, fmt.Errorf("ghfake: unknown repo %s/%s", owner, name)
	}
	return copyRepo(repo), nil
}
