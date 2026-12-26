package ghfake

import (
	"encoding/json"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"
)

const maxPullFiles = 3000

func (f *Fake) pullByNumber(repoKeyName string, number int) *PullRequest {
	f.mu.Lock()
	defer f.mu.Unlock()
	p := f.store.state.PullRequests[prKey(repoKeyName, number)]
	if p == nil {
		return nil
	}
	c := *p
	if p.Body != nil {
		b := *p.Body
		c.Body = &b
	}
	return &c
}

// effectiveBaseSHA returns the base commit a PR's diff is computed against.
// Open and closed-unmerged PRs follow the current base branch tip; a merged
// PR keeps its earlier base SHA, like real GitHub, so its diff stays non-empty
// after the merge commit moves the base branch.
func (f *Fake) effectiveBaseSHA(dir string, p *PullRequest) string {
	if p.Merged {
		return p.BaseSHA
	}
	baseSHA := p.BaseSHA
	if cur, err := f.git.resolveBranch(dir, p.BaseRef); err == nil && cur != "" {
		baseSHA = cur
	}
	return baseSHA
}

func prDiffInfo(f *Fake, repo *Repo, p *PullRequest) (mergeBase, headSHA string, files []*DiffFile, err error) {
	dir := f.store.repoDir(repo.Owner, repo.Name)
	headSHA, err = f.git.resolveCommit(dir, p.HeadSHA)
	if err != nil {
		return "", "", nil, err
	}
	baseSHA := f.effectiveBaseSHA(dir, p)
	mergeBase, err = f.git.mergeBase(dir, baseSHA, headSHA)
	if err != nil {
		return "", "", nil, err
	}
	files, err = f.git.diffEntries(dir, mergeBase, headSHA)
	if err != nil {
		return "", "", nil, err
	}
	return mergeBase, headSHA, files, nil
}

func (f *Fake) handleCreatePull(rc *reqCtx) *apiError {
	repo := f.repoCopy(rc.params["owner"], rc.params["repo"])
	if repo == nil {
		return refusalNotFound
	}
	implemented := map[string]bool{"title": true, "head": true, "base": true, "body": true}
	raw, apiErr := decodeStrictBody(rc, implemented)
	if apiErr != nil {
		return apiErr
	}
	var title, head, base string
	if apiErr := decodeBodyField(raw, "title", &title); apiErr != nil {
		return apiErr
	}
	if apiErr := decodeBodyField(raw, "head", &head); apiErr != nil {
		return apiErr
	}
	if apiErr := decodeBodyField(raw, "base", &base); apiErr != nil {
		return apiErr
	}
	if _, ok := raw["base"]; !ok || base == "" {
		return validationError("Validation Failed", apiErrorItem{Resource: "PullRequest", Field: "base", Code: "missing"})
	}
	if _, ok := raw["head"]; !ok || head == "" {
		return validationError("Validation Failed", apiErrorItem{Resource: "PullRequest", Field: "head", Code: "missing"})
	}
	if strings.Contains(head, ":") {
		return newAPIError(http.StatusNotImplemented, "ghfake: not implemented: cross-repo pull request")
	}
	if err := validateBranchName(head); err != nil {
		return validationError("Validation Failed", apiErrorItem{Resource: "PullRequest", Field: "head", Code: "invalid"})
	}
	if err := validateBranchName(base); err != nil {
		return validationError("Validation Failed", apiErrorItem{Resource: "PullRequest", Field: "base", Code: "invalid"})
	}
	if _, ok := raw["title"]; !ok {
		return validationError("Validation Failed", apiErrorItem{Resource: "PullRequest", Field: "title", Code: "missing"})
	}
	if title == "" {
		return validationError("Validation Failed", apiErrorItem{Resource: "PullRequest", Field: "title", Code: "invalid"})
	}
	var body *string
	if _, ok := raw["body"]; ok {
		var b *string
		if err := json.Unmarshal(raw["body"], &b); err != nil {
			return validationError("Validation Failed", apiErrorItem{Resource: "Field", Field: "body", Code: "invalid"})
		}
		body = b
	}

	dir := f.store.repoDir(repo.Owner, repo.Name)
	headSHA, err := f.git.resolveBranch(dir, head)
	if err != nil {
		return validationError("Validation Failed", apiErrorItem{Resource: "PullRequest", Field: "head", Code: "invalid"})
	}
	baseSHA, err := f.git.resolveBranch(dir, base)
	if err != nil {
		return validationError("Validation Failed", apiErrorItem{Resource: "PullRequest", Field: "base", Code: "invalid"})
	}
	mergeBase, err := f.git.mergeBase(dir, baseSHA, headSHA)
	if err != nil {
		return validationError("Validation Failed", apiErrorItem{Resource: "PullRequest", Field: "head", Code: "custom"})
	}
	commits, err := f.git.revListRange(dir, mergeBase, headSHA)
	if err != nil || len(commits) == 0 {
		return validationError("Validation Failed", apiErrorItem{Resource: "PullRequest", Field: "head", Code: "custom"})
	}

	rk := repoKey(repo.Owner, repo.Name)
	f.mu.Lock()
	for _, existing := range f.store.state.PullRequests {
		if existing.Repo == rk && existing.State == "open" && existing.HeadRef == head && existing.BaseRef == base {
			f.mu.Unlock()
			return validationError("Validation Failed", apiErrorItem{Resource: "PullRequest", Field: "head", Code: "custom"})
		}
	}
	storedRepo := f.repoByOwnerNameLocked(repo.Owner, repo.Name)
	if storedRepo == nil {
		f.mu.Unlock()
		return refusalNotFound
	}
	if storedRepo.PRNext < 1 {
		storedRepo.PRNext = 1
	}
	number := storedRepo.PRNext
	storedRepo.PRNext++
	now := f.nowFunc()
	user := rc.auth.UserLogin
	if user == "" {
		user = "ghfake[bot]"
		if app := f.store.state.Apps[rc.auth.AppID]; app != nil {
			user = app.Slug + "[bot]"
		}
	}
	p := &PullRequest{
		ID:        f.store.state.nextID("pull_request"),
		Number:    number,
		Repo:      rk,
		Title:     title,
		Body:      body,
		State:     "open",
		User:      user,
		HeadRef:   head,
		HeadSHA:   headSHA,
		BaseRef:   base,
		BaseSHA:   baseSHA,
		CreatedAt: now,
		UpdatedAt: now,
	}
	f.store.state.PullRequests[prKey(rk, number)] = p
	if err := f.persistLocked(); err != nil {
		f.mu.Unlock()
		return newAPIError(http.StatusInternalServerError, "Internal error")
	}
	cp := *p
	f.mu.Unlock()
	payload := f.prEventPayload(&cp, repo)
	payload["action"] = "opened"
	f.emit(Event{Type: "pull_request", Action: "opened", Repo: rk, Payload: payload})
	writeJSON(rc.w, http.StatusCreated, f.prJSON(&cp, repo, rc.base, false))
	return nil
}

func (f *Fake) handleListPulls(rc *reqCtx) *apiError {
	repo := f.repoCopy(rc.params["owner"], rc.params["repo"])
	if repo == nil {
		return refusalNotFound
	}
	pp, apiErr := parsePageParams(rc.r)
	if apiErr != nil {
		return apiErr
	}
	q := rc.r.URL.Query()
	state := q.Get("state")
	if state == "" {
		state = "open"
	}
	if state != "open" && state != "closed" && state != "all" {
		return validationError("Validation Failed", apiErrorItem{Resource: "PullRequest", Field: "state", Code: "invalid"})
	}
	headFilter := q.Get("head")
	if idx := strings.Index(headFilter, ":"); idx >= 0 {
		headFilter = headFilter[idx+1:]
	}
	baseFilter := q.Get("base")
	sortBy := q.Get("sort")
	if sortBy == "" {
		sortBy = "created"
	}
	if sortBy != "created" && sortBy != "updated" && sortBy != "popularity" && sortBy != "long-running" {
		return validationError("Validation Failed", apiErrorItem{Resource: "PullRequest", Field: "sort", Code: "invalid"})
	}
	direction := q.Get("direction")
	if direction == "" {
		if sortBy == "created" {
			direction = "desc"
		} else {
			direction = "asc"
		}
	}
	if direction != "asc" && direction != "desc" {
		return validationError("Validation Failed", apiErrorItem{Resource: "PullRequest", Field: "direction", Code: "invalid"})
	}
	now := f.nowFunc()
	monthAgo := now.Add(-30 * 24 * time.Hour)
	rk := repoKey(repo.Owner, repo.Name)
	f.mu.Lock()
	var list []*PullRequest
	for _, p := range f.store.state.PullRequests {
		if p.Repo != rk {
			continue
		}
		if state != "all" && p.State != state {
			continue
		}
		if headFilter != "" && p.HeadRef != headFilter {
			continue
		}
		if baseFilter != "" && p.BaseRef != baseFilter {
			continue
		}
		if sortBy == "long-running" {
			// GitHub's long-running sort keeps PRs open for more than a month
			// with activity in the past month.
			if p.State != "open" || !p.CreatedAt.Before(monthAgo) || p.UpdatedAt.Before(monthAgo) {
				continue
			}
		}
		c := *p
		if p.Body != nil {
			b := *p.Body
			c.Body = &b
		}
		list = append(list, &c)
	}
	f.mu.Unlock()
	sort.Slice(list, func(i, j int) bool {
		var before, after bool
		switch sortBy {
		case "created", "long-running":
			before = list[i].CreatedAt.Before(list[j].CreatedAt)
			after = list[i].CreatedAt.After(list[j].CreatedAt)
		case "updated":
			before = list[i].UpdatedAt.Before(list[j].UpdatedAt)
			after = list[i].UpdatedAt.After(list[j].UpdatedAt)
		case "popularity":
			// ghfake does not model issue comments, so popularity ties and
			// falls through to the number tie-break.
		}
		if before != after {
			if direction == "desc" {
				return after
			}
			return before
		}
		if direction == "desc" {
			return list[i].Number > list[j].Number
		}
		return list[i].Number < list[j].Number
	})
	total := len(list)
	start, end := pageBounds(total, pp)
	out := make([]any, 0, end-start)
	for _, p := range list[start:end] {
		out = append(out, f.prJSON(p, repo, rc.base, true))
	}
	setLinkHeader(rc.w, rc.r, total, pp)
	writeJSON(rc.w, http.StatusOK, out)
	return nil
}

func (f *Fake) handleGetPull(rc *reqCtx) *apiError {
	repo := f.repoCopy(rc.params["owner"], rc.params["repo"])
	if repo == nil {
		return refusalNotFound
	}
	num, err := strconv.Atoi(rc.params["pull_number"])
	if err != nil {
		return refusalNotFound
	}
	p := f.pullByNumber(repoKey(repo.Owner, repo.Name), num)
	if p == nil {
		return refusalNotFound
	}
	if rc.media == mediaDiff || rc.media == mediaPatch {
		mergeBase, headSHA, _, err := prDiffInfo(f, repo, p)
		if err != nil {
			return newAPIError(http.StatusInternalServerError, "Internal error")
		}
		dir := f.store.repoDir(repo.Owner, repo.Name)
		if rc.media == mediaDiff {
			text, err := f.git.diffText(dir, mergeBase, headSHA)
			if err != nil {
				return newAPIError(http.StatusInternalServerError, "Internal error")
			}
			rc.w.Header().Set("Content-Type", "application/vnd.github.diff; charset=utf-8")
			rc.w.WriteHeader(http.StatusOK)
			_, _ = rc.w.Write([]byte(text))
			return nil
		}
		text, err := f.git.formatPatch(dir, mergeBase, headSHA)
		if err != nil {
			return newAPIError(http.StatusInternalServerError, "Internal error")
		}
		rc.w.Header().Set("Content-Type", "application/vnd.github.patch; charset=utf-8")
		rc.w.WriteHeader(http.StatusOK)
		_, _ = rc.w.Write([]byte(text))
		return nil
	}
	writeJSON(rc.w, http.StatusOK, f.prJSON(p, repo, rc.base, false))
	return nil
}

func (f *Fake) handleUpdatePull(rc *reqCtx) *apiError {
	repo := f.repoCopy(rc.params["owner"], rc.params["repo"])
	if repo == nil {
		return refusalNotFound
	}
	num, err := strconv.Atoi(rc.params["pull_number"])
	if err != nil {
		return refusalNotFound
	}
	rk := repoKey(repo.Owner, repo.Name)
	existing := f.pullByNumber(rk, num)
	if existing == nil {
		return refusalNotFound
	}
	implemented := map[string]bool{"title": true, "body": true, "state": true, "base": true}
	raw, apiErr := decodeStrictBody(rc, implemented)
	if apiErr != nil {
		return apiErr
	}
	var title string
	titleSet := false
	if _, ok := raw["title"]; ok {
		titleSet = true
		if apiErr := decodeBodyField(raw, "title", &title); apiErr != nil {
			return apiErr
		}
		if title == "" {
			return validationError("Validation Failed", apiErrorItem{Resource: "PullRequest", Field: "title", Code: "invalid"})
		}
	}
	var body *string
	bodySet := false
	if _, ok := raw["body"]; ok {
		bodySet = true
		if err := json.Unmarshal(raw["body"], &body); err != nil {
			return validationError("Validation Failed", apiErrorItem{Resource: "Field", Field: "body", Code: "invalid"})
		}
	}
	var state string
	stateSet := false
	if _, ok := raw["state"]; ok {
		stateSet = true
		if apiErr := decodeBodyField(raw, "state", &state); apiErr != nil {
			return apiErr
		}
		if state != "open" && state != "closed" {
			return validationError("Validation Failed", apiErrorItem{Resource: "PullRequest", Field: "state", Code: "invalid"})
		}
	}
	var base string
	baseSet := false
	if _, ok := raw["base"]; ok {
		baseSet = true
		if apiErr := decodeBodyField(raw, "base", &base); apiErr != nil {
			return apiErr
		}
		if err := validateBranchName(base); err != nil {
			return validationError("Validation Failed", apiErrorItem{Resource: "PullRequest", Field: "base", Code: "invalid"})
		}
	}
	now := f.nowFunc()
	dir := f.store.repoDir(repo.Owner, repo.Name)
	unlock := f.repoLock(rk)
	var baseSHA string
	if baseSet {
		sha, err := f.git.resolveBranch(dir, base)
		if err != nil {
			unlock()
			return validationError("Validation Failed", apiErrorItem{Resource: "PullRequest", Field: "base", Code: "invalid"})
		}
		baseSHA = sha
	}
	f.mu.Lock()
	p := f.store.state.PullRequests[prKey(rk, num)]
	if p == nil {
		f.mu.Unlock()
		unlock()
		return refusalNotFound
	}
	if baseSet && (p.State != "open" || p.Merged) {
		f.mu.Unlock()
		unlock()
		return validationError("Validation Failed", apiErrorItem{Resource: "PullRequest", Field: "base", Code: "invalid"})
	}
	oldBaseRef, oldBaseSHA := p.BaseRef, p.BaseSHA
	baseChanged := false
	if baseSet {
		if base != oldBaseRef {
			for _, other := range f.store.state.PullRequests {
				if other == p || other.Repo != rk || other.State != "open" || other.Merged {
					continue
				}
				if other.HeadRef == p.HeadRef && other.BaseRef == base {
					f.mu.Unlock()
					unlock()
					return validationError("Validation Failed", apiErrorItem{Resource: "PullRequest", Field: "base", Code: "custom"})
				}
			}
			// Match PR creation: the head must share history with the new
			// base and have at least one commit beyond it.
			mergeBase, err := f.git.mergeBase(dir, baseSHA, p.HeadSHA)
			if err != nil {
				f.mu.Unlock()
				unlock()
				return validationError("Validation Failed", apiErrorItem{Resource: "PullRequest", Field: "head", Code: "custom"})
			}
			commits, err := f.git.revListRange(dir, mergeBase, p.HeadSHA)
			if err != nil || len(commits) == 0 {
				f.mu.Unlock()
				unlock()
				return validationError("Validation Failed", apiErrorItem{Resource: "PullRequest", Field: "head", Code: "custom"})
			}
			p.BaseRef = base
			p.BaseSHA = baseSHA
			baseChanged = true
		} else if p.BaseSHA != baseSHA {
			// Same base ref: refresh a stale base SHA without emitting an
			// edited event (the base ref did not change).
			p.BaseSHA = baseSHA
		}
	}
	wasClosed := p.State == "closed"
	if titleSet {
		p.Title = title
	}
	if bodySet {
		p.Body = body
	}
	emittedClosed := false
	if stateSet {
		p.State = state
		if state == "closed" && !wasClosed {
			p.ClosedAt = &now
			emittedClosed = true
		}
		if state == "open" && wasClosed {
			p.ClosedAt = nil
		}
	}
	p.UpdatedAt = now
	if err := f.persistLocked(); err != nil {
		f.mu.Unlock()
		unlock()
		return newAPIError(http.StatusInternalServerError, "Internal error")
	}
	cp := *p
	if p.Body != nil {
		b := *p.Body
		cp.Body = &b
	}
	if p.ClosedAt != nil {
		t := *p.ClosedAt
		cp.ClosedAt = &t
	}
	f.mu.Unlock()
	unlock()
	if baseChanged {
		payload := f.prEventPayload(&cp, repo)
		payload["action"] = "edited"
		payload["changes"] = map[string]any{
			"base": map[string]any{
				"ref": map[string]any{"from": oldBaseRef},
				"sha": map[string]any{"from": oldBaseSHA},
			},
		}
		payload["sender"] = f.webhookUserPayload(actorLogin(rc))
		f.emit(Event{Type: "pull_request", Action: "edited", Repo: rk, Payload: payload})
	}
	if emittedClosed {
		payload := f.prEventPayload(&cp, repo)
		payload["action"] = "closed"
		payload["sender"] = f.webhookUserPayload(actorLogin(rc))
		f.emit(Event{Type: "pull_request", Action: "closed", Repo: rk, Payload: payload})
	}
	writeJSON(rc.w, http.StatusOK, f.prJSON(&cp, repo, rc.base, false))
	return nil
}

func (f *Fake) handleListPullFiles(rc *reqCtx) *apiError {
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
	p := f.pullByNumber(repoKey(repo.Owner, repo.Name), num)
	if p == nil {
		return refusalNotFound
	}
	_, headSHA, files, err := prDiffInfo(f, repo, p)
	if err != nil {
		return newAPIError(http.StatusInternalServerError, "Internal error")
	}
	total := len(files)
	if total > maxPullFiles {
		total = maxPullFiles
	}
	start, end := pageBounds(total, pp)
	out := make([]any, 0, end-start)
	for _, df := range files[start:end] {
		out = append(out, diffEntryMap(df, repo.Owner, repo.Name, headSHA, rc.base))
	}
	setLinkHeader(rc.w, rc.r, total, pp)
	writeJSON(rc.w, http.StatusOK, out)
	return nil
}

func (f *Fake) handleListPullCommits(rc *reqCtx) *apiError {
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
	p := f.pullByNumber(repoKey(repo.Owner, repo.Name), num)
	if p == nil {
		return refusalNotFound
	}
	mergeBase, headSHA, _, err := prDiffInfo(f, repo, p)
	if err != nil {
		return newAPIError(http.StatusInternalServerError, "Internal error")
	}
	dir := f.store.repoDir(repo.Owner, repo.Name)
	shas, err := f.git.revListRange(dir, mergeBase, headSHA)
	if err != nil {
		return newAPIError(http.StatusInternalServerError, "Internal error")
	}
	total := len(shas)
	start, end := pageBounds(total, pp)
	out := make([]any, 0, end-start)
	for _, sha := range shas[start:end] {
		info, err := f.git.commitInfo(dir, sha)
		if err != nil {
			return newAPIError(http.StatusInternalServerError, "Internal error")
		}
		out = append(out, f.commitJSON(repo, info, rc.base))
	}
	setLinkHeader(rc.w, rc.r, total, pp)
	writeJSON(rc.w, http.StatusOK, out)
	return nil
}
