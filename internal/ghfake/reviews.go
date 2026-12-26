package ghfake

import (
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
)

func (f *Fake) reviewJSON(r *PullReview, repo *Repo, base string) map[string]any {
	apiRepo := base + "/api/v3/repos/" + escPath(repo.Owner, repo.Name)
	htmlRepo := base + "/" + escPath(repo.Owner, repo.Name)
	prAPI := apiRepo + "/pulls/" + strconv.Itoa(r.Number)
	prHTML := htmlRepo + "/pull/" + strconv.Itoa(r.Number)
	htmlURL := prHTML + "#pullrequestreview-" + strconv.FormatInt(r.ID, 10)
	var commitID any
	if r.CommitID != "" {
		commitID = r.CommitID
	}
	association := "NONE"
	f.mu.Lock()
	if f.orgLocked(repo.Owner) != nil {
		if orgRoleLocked(f.store.state, repo.Owner, r.User) != "" {
			association = "MEMBER"
		}
		if strings.EqualFold(r.User, repo.Owner) {
			association = "OWNER"
		}
	}
	f.mu.Unlock()
	return map[string]any{
		"id":                 r.ID,
		"node_id":            nodeID("PRR", r.ID),
		"user":               f.userMap(base, r.User),
		"body":               r.Body,
		"state":              r.State,
		"html_url":           htmlURL,
		"pull_request_url":   prAPI,
		"submitted_at":       formatTime(r.SubmittedAt),
		"commit_id":          commitID,
		"author_association": association,
		"_links": map[string]any{
			"html":         map[string]any{"href": htmlURL},
			"pull_request": map[string]any{"href": prAPI},
		},
	}
}

func (f *Fake) handleListPullReviews(rc *reqCtx) *apiError {
	repo := f.repoCopy(rc.params["owner"], rc.params["repo"])
	if repo == nil {
		return refusalNotFound
	}
	pp, apiErr := parsePageParams(rc.r)
	if apiErr != nil {
		return apiErr
	}
	num, err := strconv.Atoi(rc.params["pull_number"])
	if err != nil {
		return refusalNotFound
	}
	rk := repoKey(repo.Owner, repo.Name)
	if f.pullByNumber(rk, num) == nil {
		return refusalNotFound
	}
	f.mu.Lock()
	stored := f.store.state.Reviews[prKey(rk, num)]
	list := make([]*PullReview, 0, len(stored))
	for _, r := range stored {
		c := *r
		list = append(list, &c)
	}
	f.mu.Unlock()
	sort.Slice(list, func(i, j int) bool { return list[i].ID < list[j].ID })
	total := len(list)
	start, end := pageBounds(total, pp)
	out := make([]any, 0, end-start)
	for _, r := range list[start:end] {
		out = append(out, f.reviewJSON(r, repo, rc.base))
	}
	setLinkHeader(rc.w, rc.r, total, pp)
	writeJSON(rc.w, http.StatusOK, out)
	return nil
}

func (f *Fake) handleCreatePullReview(rc *reqCtx) *apiError {
	repo := f.repoCopy(rc.params["owner"], rc.params["repo"])
	if repo == nil {
		return refusalNotFound
	}
	num, err := strconv.Atoi(rc.params["pull_number"])
	if err != nil {
		return refusalNotFound
	}
	rk := repoKey(repo.Owner, repo.Name)
	p := f.pullByNumber(rk, num)
	if p == nil {
		return refusalNotFound
	}
	implemented := map[string]bool{"body": true, "event": true, "commit_id": true}
	raw, apiErr := decodeStrictBody(rc, implemented)
	if apiErr != nil {
		return apiErr
	}
	var body, event, commitID string
	if apiErr := decodeBodyField(raw, "body", &body); apiErr != nil {
		return apiErr
	}
	if apiErr := decodeBodyField(raw, "event", &event); apiErr != nil {
		return apiErr
	}
	if apiErr := decodeBodyField(raw, "commit_id", &commitID); apiErr != nil {
		return apiErr
	}
	var state string
	switch event {
	case "APPROVE":
		state = "APPROVED"
	case "REQUEST_CHANGES":
		state = "CHANGES_REQUESTED"
	case "COMMENT":
		state = "COMMENTED"
	default:
		return validationError("Validation Failed", apiErrorItem{Resource: "PullRequestReview", Field: "event", Code: "invalid"})
	}
	if event == "REQUEST_CHANGES" && body == "" {
		return validationError("Validation Failed", apiErrorItem{Resource: "PullRequestReview", Field: "body", Code: "missing"})
	}
	if commitID == "" {
		commitID = p.HeadSHA
	} else {
		dir := f.store.repoDir(repo.Owner, repo.Name)
		resolved, err := f.git.resolveCommit(dir, commitID)
		if err != nil {
			return validationError("Validation Failed", apiErrorItem{Resource: "PullRequestReview", Field: "commit_id", Code: "invalid"})
		}
		commitID = resolved
	}
	user := rc.auth.UserLogin
	f.mu.Lock()
	if user == "" {
		user = "ghfake[bot]"
		if app := f.store.state.Apps[rc.auth.AppID]; app != nil {
			user = app.Slug + "[bot]"
		}
	}
	now := f.nowFunc()
	id := f.store.state.nextID("pull_request_review")
	r := &PullReview{
		ID:          id,
		Repo:        rk,
		Number:      num,
		User:        user,
		Body:        body,
		State:       state,
		CommitID:    commitID,
		SubmittedAt: now,
	}
	f.store.state.Reviews[prKey(rk, num)] = append(f.store.state.Reviews[prKey(rk, num)], r)
	if err := f.persistLocked(); err != nil {
		f.mu.Unlock()
		return newAPIError(http.StatusInternalServerError, "Internal error")
	}
	cp := *r
	f.mu.Unlock()
	payload := map[string]any{
		"action": "submitted",
		"review": f.reviewJSON(&cp, repo, rc.base),
		"pull_request": map[string]any{
			"id":     p.ID,
			"number": p.Number,
			"state":  p.State,
			"title":  p.Title,
			"head":   map[string]any{"ref": p.HeadRef, "sha": p.HeadSHA},
			"base":   map[string]any{"ref": p.BaseRef, "sha": p.BaseSHA},
			"user":   f.webhookUserPayload(p.User),
		},
		"repository": repoEventPayload(repo),
		"sender":     f.webhookUserPayload(user),
	}
	f.emit(Event{Type: "pull_request_review", Action: "submitted", Repo: rk, Payload: payload})
	writeJSON(rc.w, http.StatusOK, f.reviewJSON(&cp, repo, rc.base))
	return nil
}

var _ = fmt.Sprintf
