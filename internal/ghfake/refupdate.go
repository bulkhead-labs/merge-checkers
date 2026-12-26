package ghfake

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
)

// refUpdateCtx describes one logical ref-update operation. Every path that
// moves a ref goes through updateRefs.
type refUpdateCtx struct {
	Actor          *pushActor
	Path           string // "push", "merge" or "api"
	CheckSHA       string // commit whose checks count (merge uses PR head)
	MergeMethod    string
	StrictBaseTip  string
	MergeBaseRef   string
	PushData       []byte
	PushPackOffset int
	PushExtraEnv   []string
}

type refUpdateResult struct {
	Refusals []PushRefusal
	Output   []byte
	Written  bool
	Err      *apiError
}

func (f *Fake) actorForAPI(rc *reqCtx, repo *Repo) *pushActor {
	if rc.auth.Kind == authInstallation {
		return &pushActor{
			Kind:           authInstallation,
			Permissions:    copyPermissions(rc.auth.Permissions),
			InstallationID: rc.auth.InstallationID,
			AppID:          rc.auth.AppID,
		}
	}
	role := f.effectiveRepoRole(repo, rc.auth.UserLogin)
	return &pushActor{Kind: authUser, Login: rc.auth.UserLogin, RepoRole: role}
}

// updateRefs is the one ref-update point. It takes the repo lock and delegates
// to updateRefsLocked, which re-reads each ref, checks permissions and rules
// and only then writes.
func (f *Fake) updateRefs(repo *Repo, rc refUpdateCtx, updates []RefUpdate) refUpdateResult {
	unlock := f.repoLock(repoKey(repo.Owner, repo.Name))
	defer unlock()
	return f.updateRefsLocked(repo, rc, updates)
}

func (f *Fake) updateRefsLocked(repo *Repo, rc refUpdateCtx, updates []RefUpdate) refUpdateResult {
	var res refUpdateResult
	dir := f.store.repoDir(repo.Owner, repo.Name)

	var objectEnv []string
	if rc.Path == "push" {
		needPack := false
		for _, u := range updates {
			if !isZeroSHA(u.New) {
				needPack = true
				break
			}
		}
		packStart := rc.PushPackOffset
		if packStart < 0 || packStart > len(rc.PushData) {
			packStart = len(rc.PushData)
		}
		pack := rc.PushData[packStart:]
		if needPack && len(pack) > 0 {
			qdir, err := os.MkdirTemp(f.store.dir, "quarantine-*")
			if err != nil {
				res.Err = newAPIError(http.StatusInternalServerError, "Internal error")
				return res
			}
			_ = os.Chmod(qdir, 0o700)
			defer os.RemoveAll(qdir)
			if err := f.git.indexPack(dir, qdir, pack); err != nil {
				for _, u := range updates {
					res.Refusals = append(res.Refusals, PushRefusal{Ref: u.Ref, Reason: ruleReasonEvaluatorErr})
				}
				return res
			}
			objectEnv = []string{
				"GIT_OBJECT_DIRECTORY=" + qdir,
				"GIT_ALTERNATE_OBJECT_DIRECTORIES=" + filepath.Join(dir, "objects"),
			}
		}
	}

	reasons := make([]string, len(updates))
	anyRefused := false
	canWrite := false
	if rc.Actor != nil {
		switch rc.Actor.Kind {
		case authInstallation:
			canWrite = permissionAtLeast(rc.Actor.Permissions, "contents", "write")
		case authUser:
			canWrite = roleAtLeast(rc.Actor.RepoRole, "write")
		}
	}
	for i, u := range updates {
		if !canWrite {
			reasons[i] = "permission denied"
			anyRefused = true
			continue
		}
		if err := f.git.checkRefFormat(u.Ref); err != nil {
			reasons[i] = "invalid ref"
			anyRefused = true
			continue
		}
		current, err := f.git.revParseRef(dir, u.Ref, nil)
		if err != nil {
			if len(u.Old) == 40 || len(u.Old) == 64 {
				current = strings.Repeat("0", len(u.Old))
			} else {
				current = strings.Repeat("0", 40)
			}
		}
		if !strings.EqualFold(current, u.Old) {
			reasons[i] = "stale info"
			anyRefused = true
			continue
		}
		if reason := f.evaluateRules(repo, rc.Actor, rc.Path, u, rc.CheckSHA, rc.MergeMethod, rc.StrictBaseTip, objectEnv); reason != "" {
			reasons[i] = reason
			anyRefused = true
			continue
		}
	}
	if anyRefused {
		for i, u := range updates {
			reason := reasons[i]
			if reason == "" {
				reason = pushDeclinedReason
			}
			res.Refusals = append(res.Refusals, PushRefusal{Ref: u.Ref, Reason: reason})
		}
		return res
	}

	if rc.Path == "push" {
		out, errOut, err := f.git.run(dir, rc.PushData, rc.PushExtraEnv, "receive-pack", "--stateless-rpc", dir)
		if err != nil {
			_ = errOut
			res.Err = newAPIError(http.StatusInternalServerError, "git receive-pack failed")
			return res
		}
		res.Output = out
		res.Written = true
		// receive-pack exits 0 even when git refuses individual ref updates
		// (deleting the current branch, a ref-name conflict). Re-read each
		// requested ref under the repo lock and pass on only what took effect.
		if applied := f.appliedRefUpdates(dir, updates); len(applied) > 0 {
			f.afterPush(repo, applied, rc.Actor)
		}
		return res
	}

	var b strings.Builder
	for _, u := range updates {
		if isZeroSHA(u.New) {
			b.WriteString("delete " + u.Ref + " " + u.Old + "\n")
		} else {
			b.WriteString("update " + u.Ref + " " + u.New + " " + u.Old + "\n")
		}
	}
	_, errOut, err := f.git.run(dir, []byte(b.String()), nil, "update-ref", "--stdin")
	if err != nil {
		_ = errOut
		res.Err = newAPIError(http.StatusInternalServerError, "git update-ref failed")
		return res
	}
	res.Written = true
	if rc.Path == "api" {
		f.afterRefChange(repo, updates, rc.Actor)
	}
	return res
}

// appliedRefUpdates re-reads each requested update after receive-pack and
// returns only the updates whose final ref value matches what was requested.
// A no-op update (Old == New) is not a change and is skipped.
func (f *Fake) appliedRefUpdates(dir string, updates []RefUpdate) []RefUpdate {
	applied := make([]RefUpdate, 0, len(updates))
	for _, u := range updates {
		if strings.EqualFold(u.Old, u.New) {
			continue
		}
		cur, err := f.git.revParseRef(dir, u.Ref, nil)
		if isZeroSHA(u.New) {
			if err != nil || cur == "" {
				applied = append(applied, u)
			}
			continue
		}
		if err == nil && strings.EqualFold(cur, u.New) {
			applied = append(applied, u)
		}
	}
	return applied
}

func (f *Fake) advertiseGitRefs(repo *Repo, service string, extraEnv []string) ([]byte, error) {
	dir := f.store.repoDir(repo.Owner, repo.Name)
	if service == "git-upload-pack" {
		out, _, err := f.git.run("", nil, extraEnv, "upload-pack", "--stateless-rpc", "--advertise-refs", dir)
		return out, err
	}
	out, _, err := f.git.run("", nil, extraEnv, "receive-pack", "--stateless-rpc", "--advertise-refs", dir)
	return out, err
}

func normalizeAPIRef(raw string) string {
	raw = strings.TrimPrefix(raw, "/")
	switch {
	case strings.HasPrefix(raw, "refs/"):
		return raw
	case strings.HasPrefix(raw, "heads/") || strings.HasPrefix(raw, "tags/"):
		return "refs/" + raw
	default:
		return "refs/heads/" + raw
	}
}

func (f *Fake) refJSON(repo *Repo, full, sha, base string) map[string]any {
	apiRepo := base + "/api/v3/repos/" + escPath(repo.Owner, repo.Name)
	return map[string]any{
		"ref":     full,
		"node_id": nodeID("R", 0),
		"url":     apiRepo + "/git/" + escPath(full),
		"object": map[string]any{
			"sha":  sha,
			"type": "commit",
			"url":  apiRepo + "/git/commits/" + sha,
		},
	}
}

func (f *Fake) handleCreateRef(rc *reqCtx) *apiError {
	repo := f.repoCopy(rc.params["owner"], rc.params["repo"])
	if repo == nil {
		return refusalNotFound
	}
	implemented := map[string]bool{"ref": true, "sha": true}
	raw, apiErr := decodeStrictBody(rc, implemented)
	if apiErr != nil {
		return apiErr
	}
	var ref, sha string
	if apiErr := decodeBodyField(raw, "ref", &ref); apiErr != nil {
		return apiErr
	}
	if apiErr := decodeBodyField(raw, "sha", &sha); apiErr != nil {
		return apiErr
	}
	if _, ok := raw["ref"]; !ok || ref == "" {
		return validationError("Validation Failed", apiErrorItem{Resource: "Reference", Field: "ref", Code: "missing"})
	}
	if _, ok := raw["sha"]; !ok || sha == "" {
		return validationError("Validation Failed", apiErrorItem{Resource: "Reference", Field: "sha", Code: "missing"})
	}
	if !strings.HasPrefix(ref, "refs/") || f.git.checkRefFormat(ref) != nil {
		return validationError("Validation Failed", apiErrorItem{Resource: "Reference", Field: "ref", Code: "invalid"})
	}
	dir := f.store.repoDir(repo.Owner, repo.Name)
	newSHA, err := f.git.resolveCommit(dir, sha)
	if err != nil {
		return refusalNoCommit(sha)
	}
	if cur, err := f.git.revParseRef(dir, ref, nil); err == nil && cur != "" {
		return validationError("Reference already exists", apiErrorItem{Resource: "Reference", Field: "ref", Code: "custom"})
	}
	zero := strings.Repeat("0", len(newSHA))
	actor := f.actorForAPI(rc, repo)
	res := f.updateRefs(repo, refUpdateCtx{Actor: actor, Path: "api"}, []RefUpdate{{Old: zero, New: newSHA, Ref: ref}})
	if res.Err != nil {
		return res.Err
	}
	if len(res.Refusals) > 0 {
		if res.Refusals[0].Reason == "stale info" {
			return validationError("Reference already exists", apiErrorItem{Resource: "Reference", Field: "ref", Code: "custom"})
		}
		return refusalAPIUpdate(res.Refusals[0].Reason)
	}
	writeJSON(rc.w, http.StatusCreated, f.refJSON(repo, ref, newSHA, rc.base))
	return nil
}

func (f *Fake) handleUpdateRef(rc *reqCtx) *apiError {
	repo := f.repoCopy(rc.params["owner"], rc.params["repo"])
	if repo == nil {
		return refusalNotFound
	}
	implemented := map[string]bool{"sha": true, "force": true}
	raw, apiErr := decodeStrictBody(rc, implemented)
	if apiErr != nil {
		return apiErr
	}
	var sha string
	if apiErr := decodeBodyField(raw, "sha", &sha); apiErr != nil {
		return apiErr
	}
	if _, ok := raw["sha"]; !ok || sha == "" {
		return validationError("Validation Failed", apiErrorItem{Resource: "Reference", Field: "sha", Code: "missing"})
	}
	force := false
	if apiErr := decodeBodyField(raw, "force", &force); apiErr != nil {
		return apiErr
	}
	ref := normalizeAPIRef(rc.params["ref"])
	if !strings.HasPrefix(ref, "refs/") || f.git.checkRefFormat(ref) != nil {
		return validationError("Validation Failed", apiErrorItem{Resource: "Reference", Field: "ref", Code: "invalid"})
	}
	dir := f.store.repoDir(repo.Owner, repo.Name)
	newSHA, err := f.git.resolveCommit(dir, sha)
	if err != nil {
		return refusalNoCommit(sha)
	}
	oldSHA, err := f.git.revParseRef(dir, ref, nil)
	if err != nil {
		return validationError("Reference does not exist", apiErrorItem{Resource: "Reference", Field: "ref", Code: "custom"})
	}
	actor := f.actorForAPI(rc, repo)
	if !force && oldSHA != newSHA {
		ok, err := f.git.isAncestor(dir, nil, oldSHA, newSHA)
		if err != nil || !ok {
			if reason := f.evaluateRules(repo, actor, "api", RefUpdate{Old: oldSHA, New: newSHA, Ref: ref}, "", "", "", nil); reason != "" {
				return refusalAPIUpdate(reason)
			}
			return validationError("Validation Failed", apiErrorItem{Resource: "Reference", Field: "sha", Code: "custom"})
		}
	}
	res := f.updateRefs(repo, refUpdateCtx{Actor: actor, Path: "api"}, []RefUpdate{{Old: oldSHA, New: newSHA, Ref: ref}})
	if res.Err != nil {
		return res.Err
	}
	if len(res.Refusals) > 0 {
		return refusalAPIUpdate(res.Refusals[0].Reason)
	}
	writeJSON(rc.w, http.StatusOK, f.refJSON(repo, ref, newSHA, rc.base))
	return nil
}

func (f *Fake) handleDeleteRef(rc *reqCtx) *apiError {
	repo := f.repoCopy(rc.params["owner"], rc.params["repo"])
	if repo == nil {
		return refusalNotFound
	}
	ref := normalizeAPIRef(rc.params["ref"])
	if !strings.HasPrefix(ref, "refs/") || f.git.checkRefFormat(ref) != nil {
		return validationError("Validation Failed", apiErrorItem{Resource: "Reference", Field: "ref", Code: "invalid"})
	}
	dir := f.store.repoDir(repo.Owner, repo.Name)
	oldSHA, err := f.git.revParseRef(dir, ref, nil)
	if err != nil {
		return validationError("Reference does not exist", apiErrorItem{Resource: "Reference", Field: "ref", Code: "custom"})
	}
	zero := strings.Repeat("0", len(oldSHA))
	actor := f.actorForAPI(rc, repo)
	res := f.updateRefs(repo, refUpdateCtx{Actor: actor, Path: "api"}, []RefUpdate{{Old: oldSHA, New: zero, Ref: ref}})
	if res.Err != nil {
		return res.Err
	}
	if len(res.Refusals) > 0 {
		return refusalAPIUpdate(res.Refusals[0].Reason)
	}
	rc.w.WriteHeader(http.StatusNoContent)
	return nil
}
