package ghfake

import (
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
)

func (f *Fake) handleMergePull(rc *reqCtx) *apiError {
	repo := f.repoCopy(rc.params["owner"], rc.params["repo"])
	if repo == nil {
		return refusalNotFound
	}
	num, err := strconv.Atoi(rc.params["pull_number"])
	if err != nil {
		return refusalNotFound
	}
	if rc.auth.Kind == authInstallation && !permissionAtLeast(rc.auth.Permissions, "contents", "write") {
		return refusalPermission("contents", "write")
	}
	implemented := map[string]bool{
		"commit_title": true, "commit_message": true, "sha": true, "merge_method": true,
	}
	raw, apiErr := decodeStrictBody(rc, implemented)
	if apiErr != nil {
		return apiErr
	}
	var commitTitle, commitMessage, wantSHA, method string
	if apiErr := decodeBodyField(raw, "commit_title", &commitTitle); apiErr != nil {
		return apiErr
	}
	if apiErr := decodeBodyField(raw, "commit_message", &commitMessage); apiErr != nil {
		return apiErr
	}
	if apiErr := decodeBodyField(raw, "sha", &wantSHA); apiErr != nil {
		return apiErr
	}
	if apiErr := decodeBodyField(raw, "merge_method", &method); apiErr != nil {
		return apiErr
	}
	if method == "" {
		method = "merge"
	}
	if method != "merge" && method != "squash" && method != "rebase" {
		return validationError("Validation Failed", apiErrorItem{Resource: "PullRequest", Field: "merge_method", Code: "invalid"})
	}

	rk := repoKey(repo.Owner, repo.Name)
	unlock := f.repoLock(rk)

	f.mu.Lock()
	stored := f.store.state.PullRequests[prKey(rk, num)]
	var p *PullRequest
	if stored != nil {
		c := *stored
		if stored.Body != nil {
			b := *stored.Body
			c.Body = &b
		}
		p = &c
	}
	f.mu.Unlock()
	if p == nil {
		unlock()
		return refusalNotFound
	}
	if p.State != "open" || p.Merged {
		unlock()
		return newAPIError(http.StatusMethodNotAllowed, "Pull Request is not mergeable")
	}
	if p.Draft {
		unlock()
		return newAPIError(http.StatusMethodNotAllowed, "Draft pull requests cannot be merged")
	}
	dir := f.store.repoDir(repo.Owner, repo.Name)
	headTip, err := f.git.resolveBranch(dir, p.HeadRef)
	if err != nil || !strings.EqualFold(headTip, p.HeadSHA) {
		unlock()
		return newAPIError(http.StatusConflict, "Head branch was modified. Review and try the merge again.")
	}
	if wantSHA != "" && !strings.EqualFold(wantSHA, p.HeadSHA) {
		unlock()
		return newAPIError(http.StatusConflict, "Head branch was modified. Review and try the merge again.")
	}
	baseTip, err := f.git.resolveBranch(dir, p.BaseRef)
	if err != nil {
		unlock()
		return newAPIError(http.StatusMethodNotAllowed, "Pull Request is not mergeable")
	}

	now := f.nowFunc()
	sender := actorLogin(rc)
	ident := f.identityForLogin(sender)
	mergeCommit, buildErr := f.buildMergeCommit(repo, p, dir, baseTip, headTip, method, commitTitle, commitMessage, now)
	if buildErr != nil {
		unlock()
		return buildErr
	}
	baseRef := "refs/heads/" + p.BaseRef
	actor := f.actorForAPI(rc, repo)
	res := f.updateRefsLocked(repo, refUpdateCtx{
		Actor:         actor,
		Path:          "merge",
		CheckSHA:      p.HeadSHA,
		MergeMethod:   method,
		StrictBaseTip: baseTip,
		MergeBaseRef:  baseRef,
	}, []RefUpdate{{Old: baseTip, New: mergeCommit, Ref: baseRef}})
	if res.Err != nil {
		unlock()
		return res.Err
	}
	if len(res.Refusals) > 0 {
		unlock()
		return refusalMergeRuleViolations([]string{res.Refusals[0].Reason})
	}

	mergedAt := f.nowFunc()
	type syncEvent struct {
		pr PullRequest
	}
	var syncs []syncEvent
	f.mu.Lock()
	storedPR := f.store.state.PullRequests[prKey(rk, num)]
	if storedPR == nil {
		f.mu.Unlock()
		unlock()
		return newAPIError(http.StatusInternalServerError, "Internal error")
	}
	baseBranch := storedPR.BaseRef
	storedPR.State = "closed"
	storedPR.Merged = true
	storedPR.MergedAt = &mergedAt
	storedPR.ClosedAt = &mergedAt
	storedPR.MergedBy = sender
	storedPR.MergeCommitSHA = mergeCommit
	// Real GitHub keeps the PR's base SHA at the base tip it merged against
	// rather than pointing it at the merge commit; backtests compare
	// base...head by SHA, so refresh a stale base SHA (for example after a
	// base merge without an open-PR push refresh) to keep the merge-time diff.
	storedPR.BaseSHA = baseTip
	storedPR.UpdatedAt = mergedAt
	if storedRepo := f.store.state.Repos[rk]; storedRepo != nil {
		storedRepo.PushedAt = &mergedAt
		storedRepo.UpdatedAt = mergedAt
	}
	// The merge moved baseBranch. Refresh other open PRs that use it as
	// their base SHA, and PRs whose head lives in this repo on that branch
	// (for example dev -> main while feat -> dev merges); fork heads are
	// unrelated to a base-repo branch of the same name.
	for _, other := range f.store.state.PullRequests {
		if other.Repo != rk || other.State != "open" || other.Number == num {
			continue
		}
		changed := false
		if other.BaseRef == baseBranch && other.BaseSHA != mergeCommit {
			other.BaseSHA = mergeCommit
			changed = true
		}
		if other.HeadRepo == "" && other.HeadRef == baseBranch && other.HeadSHA != mergeCommit {
			other.HeadSHA = mergeCommit
			changed = true
			otherCopy := *other
			if other.Body != nil {
				b := *other.Body
				otherCopy.Body = &b
			}
			syncs = append(syncs, syncEvent{pr: otherCopy})
		}
		if changed {
			other.UpdatedAt = mergedAt
		}
	}
	f.appendActivityLocked(rk, baseTip, mergeCommit, baseRef, "pr_merge", ident, mergedAt)
	if err := f.persistLocked(); err != nil {
		f.mu.Unlock()
		unlock()
		return newAPIError(http.StatusInternalServerError, "Internal error")
	}
	cp := *storedPR
	if storedPR.Body != nil {
		b := *storedPR.Body
		cp.Body = &b
	}
	f.mu.Unlock()
	unlock()

	pushPayload := map[string]any{
		"ref":        baseRef,
		"before":     baseTip,
		"after":      mergeCommit,
		"created":    false,
		"deleted":    false,
		"forced":     false,
		"repository": repoEventPayload(repo),
		"sender":     ident.webhookUser(),
		"pusher":     ident.pusherPayload(),
	}
	f.emit(Event{Type: "push", Repo: rk, Payload: pushPayload})
	for _, s := range syncs {
		payload := f.prEventPayload(&s.pr, repo)
		payload["action"] = "synchronize"
		payload["sender"] = ident.webhookUser()
		f.emit(Event{Type: "pull_request", Action: "synchronize", Repo: rk, Payload: payload})
	}
	closedPayload := f.prEventPayload(&cp, repo)
	closedPayload["action"] = "closed"
	closedPayload["sender"] = ident.webhookUser()
	f.emit(Event{Type: "pull_request", Action: "closed", Repo: rk, Payload: closedPayload})
	writeJSON(rc.w, http.StatusOK, map[string]any{
		"sha":     mergeCommit,
		"merged":  true,
		"message": "Pull Request successfully merged",
	})
	return nil
}

func (f *Fake) buildMergeCommit(repo *Repo, p *PullRequest, dir, baseTip, headTip, method, commitTitle, commitMessage string, now time.Time) (string, *apiError) {
	switch method {
	case "merge", "squash":
		tree, conflict, err := f.git.mergeTreeWriteTree(dir, nil, baseTip, headTip)
		if err != nil {
			return "", newAPIError(http.StatusInternalServerError, "Internal error")
		}
		if conflict {
			return "", newAPIError(http.StatusMethodNotAllowed, "Merge conflict")
		}
		var parents []string
		title := commitTitle
		if method == "merge" {
			parents = []string{baseTip, headTip}
			if title == "" {
				title = fmt.Sprintf("Merge pull request #%d from %s/%s", p.Number, repo.Owner, p.HeadRef)
			}
		} else {
			parents = []string{baseTip}
			if title == "" {
				title = p.Title
			}
		}
		body := commitMessage
		if body == "" && commitTitle == "" && method == "merge" {
			body = p.Title
		}
		message := title
		if body != "" {
			message += "\n\n" + body
		}
		sha, err := f.git.commitTree(dir, tree, parents, message, nil, now)
		if err != nil {
			return "", newAPIError(http.StatusInternalServerError, "Internal error")
		}
		return sha, nil
	case "rebase":
		mergeBase, err := f.git.mergeBase(dir, baseTip, headTip)
		if err != nil {
			return "", newAPIError(http.StatusMethodNotAllowed, "Merge conflict")
		}
		commits, err := f.git.revListRange(dir, mergeBase, headTip)
		if err != nil || len(commits) == 0 {
			return "", newAPIError(http.StatusMethodNotAllowed, "Merge conflict")
		}
		current := baseTip
		prevParent := mergeBase
		for _, c := range commits {
			info, err := f.git.commitInfo(dir, c)
			if err != nil {
				return "", newAPIError(http.StatusInternalServerError, "Internal error")
			}
			if len(info.Parents) != 1 || !strings.EqualFold(info.Parents[0], prevParent) {
				return "", newAPIError(http.StatusMethodNotAllowed, "Rebase merge is not supported for non-linear histories")
			}
			tree, conflict, err := f.git.mergeTreeWriteTree(dir, nil, "--merge-base="+info.Parents[0], current, c)
			if err != nil {
				return "", newAPIError(http.StatusInternalServerError, "Internal error")
			}
			if conflict {
				return "", newAPIError(http.StatusMethodNotAllowed, "Merge conflict")
			}
			author := &gitAuthor{Name: info.AuthorName, Email: info.AuthorEmail, Date: now}
			if t, err := time.Parse(time.RFC3339, info.AuthorDate); err == nil {
				author.Date = t
			}
			sha, err := f.git.commitTree(dir, tree, []string{current}, info.Message, author, now)
			if err != nil {
				return "", newAPIError(http.StatusInternalServerError, "Internal error")
			}
			current = sha
			prevParent = c
		}
		return current, nil
	}
	return "", newAPIError(http.StatusMethodNotAllowed, "Pull Request is not mergeable")
}
