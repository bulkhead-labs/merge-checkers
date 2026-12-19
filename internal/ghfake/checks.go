package ghfake

import (
	"encoding/json"
	"net/http"
	"sort"
	"strconv"
	"time"
)

var validCheckStatuses = map[string]bool{
	"queued":      true,
	"in_progress": true,
	"completed":   true,
}

var validCheckConclusions = map[string]bool{
	"action_required": true,
	"cancelled":       true,
	"failure":         true,
	"neutral":         true,
	"success":         true,
	"skipped":         true,
	"stale":           true,
	"timed_out":       true,
}

func parseCheckOutput(op string, raw map[string]json.RawMessage, field string) (*CheckOutput, *apiError) {
	data, ok := raw[field]
	if !ok {
		return nil, nil
	}
	implemented := map[string]bool{"title": true, "summary": true, "text": true}
	nested, apiErr := decodeStrictNested(op, field, data, implemented)
	if apiErr != nil {
		return nil, apiErr
	}
	out := &CheckOutput{}
	if _, ok := nested["title"]; ok {
		var s string
		if err := json.Unmarshal(nested["title"], &s); err != nil {
			return nil, validationError("Validation Failed", apiErrorItem{Resource: "CheckRun", Field: "output.title", Code: "invalid"})
		}
		out.Title = &s
	}
	if _, ok := nested["text"]; ok {
		var s string
		if err := json.Unmarshal(nested["text"], &s); err != nil {
			return nil, validationError("Validation Failed", apiErrorItem{Resource: "CheckRun", Field: "output.text", Code: "invalid"})
		}
		out.Text = &s
	}
	if v, ok := nested["summary"]; !ok {
		return nil, validationError("Validation Failed", apiErrorItem{Resource: "CheckRun", Field: "output.summary", Code: "missing"})
	} else {
		var s string
		if err := json.Unmarshal(v, &s); err != nil || s == "" {
			return nil, validationError("Validation Failed", apiErrorItem{Resource: "CheckRun", Field: "output.summary", Code: "invalid"})
		}
		out.Summary = &s
	}
	return out, nil
}

func parseTimeField(raw map[string]json.RawMessage, field string) (*time.Time, bool, *apiError) {
	data, ok := raw[field]
	if !ok {
		return nil, false, nil
	}
	var s string
	if err := json.Unmarshal(data, &s); err != nil {
		return nil, true, validationError("Validation Failed", apiErrorItem{Resource: "CheckRun", Field: field, Code: "invalid"})
	}
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return nil, true, validationError("Validation Failed", apiErrorItem{Resource: "CheckRun", Field: field, Code: "invalid"})
	}
	return &t, true, nil
}

func decodeNullableString(raw map[string]json.RawMessage, field string) (*string, bool) {
	data, ok := raw[field]
	if !ok {
		return nil, false
	}
	var p *string
	if err := json.Unmarshal(data, &p); err != nil {
		return nil, true
	}
	return p, true
}

func checkRunEventPayload(run *CheckRun, repo *Repo) map[string]any {
	conclusion := any(nil)
	if run.Conclusion != nil {
		conclusion = *run.Conclusion
	}
	return map[string]any{
		"action": runEventAction(run),
		"check_run": map[string]any{
			"id":         run.ID,
			"name":       run.Name,
			"head_sha":   run.HeadSHA,
			"status":     run.Status,
			"conclusion": conclusion,
			"app":        map[string]any{"id": run.AppID},
		},
		"repository": repoEventPayload(repo),
	}
}

func runEventAction(run *CheckRun) string {
	if run.Status == "completed" {
		return "completed"
	}
	return "created"
}

func (f *Fake) handleCreateCheckRun(rc *reqCtx) *apiError {
	repo := f.repoCopy(rc.params["owner"], rc.params["repo"])
	if repo == nil {
		return refusalNotFound
	}
	implemented := map[string]bool{
		"name": true, "head_sha": true, "details_url": true, "external_id": true,
		"status": true, "conclusion": true, "started_at": true, "completed_at": true, "output": true,
	}
	raw, apiErr := decodeStrictBody(rc, implemented)
	if apiErr != nil {
		return apiErr
	}
	var name, headSHA string
	if apiErr := decodeBodyField(raw, "name", &name); apiErr != nil {
		return apiErr
	}
	if _, ok := raw["name"]; !ok || name == "" {
		return validationError("Validation Failed", apiErrorItem{Resource: "CheckRun", Field: "name", Code: "missing"})
	}
	if apiErr := decodeBodyField(raw, "head_sha", &headSHA); apiErr != nil {
		return apiErr
	}
	if _, ok := raw["head_sha"]; !ok || headSHA == "" {
		return validationError("Validation Failed", apiErrorItem{Resource: "CheckRun", Field: "head_sha", Code: "missing"})
	}
	detailsURL, _ := decodeNullableString(raw, "details_url")
	externalID, _ := decodeNullableString(raw, "external_id")
	status := "queued"
	statusSet := false
	if _, ok := raw["status"]; ok {
		statusSet = true
		if apiErr := decodeBodyField(raw, "status", &status); apiErr != nil {
			return apiErr
		}
		if !validCheckStatuses[status] {
			return validationError("Validation Failed", apiErrorItem{Resource: "CheckRun", Field: "status", Code: "invalid"})
		}
	}
	var conclusion *string
	conclusionSet := false
	if _, ok := raw["conclusion"]; ok {
		conclusionSet = true
		if err := json.Unmarshal(raw["conclusion"], &conclusion); err != nil {
			return validationError("Validation Failed", apiErrorItem{Resource: "CheckRun", Field: "conclusion", Code: "invalid"})
		}
		if conclusion == nil || !validCheckConclusions[*conclusion] {
			return validationError("Validation Failed", apiErrorItem{Resource: "CheckRun", Field: "conclusion", Code: "invalid"})
		}
		status = "completed"
		statusSet = true
	}
	if status == "completed" && (!conclusionSet || conclusion == nil) {
		return validationError("Validation Failed", apiErrorItem{Resource: "CheckRun", Field: "conclusion", Code: "required"})
	}
	if !statusSet && !conclusionSet {
		status = "queued"
	}
	startedAt, startedSet, apiErr := parseTimeField(raw, "started_at")
	if apiErr != nil {
		return apiErr
	}
	completedAt, completedSet, apiErr := parseTimeField(raw, "completed_at")
	if apiErr != nil {
		return apiErr
	}
	if completedSet && (!conclusionSet || conclusion == nil) {
		return validationError("Validation Failed", apiErrorItem{Resource: "CheckRun", Field: "conclusion", Code: "required"})
	}
	output, apiErr := parseCheckOutput(rc.route.OperationID, raw, "output")
	if apiErr != nil {
		return apiErr
	}
	dir := f.store.repoDir(repo.Owner, repo.Name)
	commitSHA, err := f.git.resolveCommit(dir, headSHA)
	if err != nil {
		return refusalNoCommit(headSHA)
	}
	now := f.nowFunc()
	if status != "queued" && !startedSet {
		startedAt = &now
	}
	if status == "completed" && !completedSet {
		completedAt = &now
	}
	rk := repoKey(repo.Owner, repo.Name)
	f.mu.Lock()
	suiteID := f.store.state.nextID("check_suite")
	run := &CheckRun{
		ID:           f.store.state.nextID("check_run"),
		CheckSuiteID: suiteID,
		Repo:         rk,
		AppID:        rc.auth.AppID,
		Name:         name,
		HeadSHA:      commitSHA,
		Status:       status,
		Conclusion:   conclusion,
		StartedAt:    startedAt,
		CompletedAt:  completedAt,
		DetailsURL:   detailsURL,
		ExternalID:   externalID,
		Output:       output,
		CreatedAt:    now,
		UpdatedAt:    now,
	}
	f.store.state.CheckRuns[checkRunKey(rk, run.ID)] = run
	if err := f.persistLocked(); err != nil {
		f.mu.Unlock()
		return newAPIError(http.StatusInternalServerError, "Internal error")
	}
	cp := *run
	f.mu.Unlock()
	createdPayload := checkRunEventPayload(&cp, repo)
	createdPayload["action"] = "created"
	f.emit(Event{Type: "check_run", Action: "created", Repo: rk, Payload: createdPayload})
	if cp.Status == "completed" {
		donePayload := checkRunEventPayload(&cp, repo)
		donePayload["action"] = "completed"
		f.emit(Event{Type: "check_run", Action: "completed", Repo: rk, Payload: donePayload})
	}
	writeJSON(rc.w, http.StatusCreated, f.checkRunJSON(&cp, repo, rc.base))
	return nil
}

func (f *Fake) handleUpdateCheckRun(rc *reqCtx) *apiError {
	repo := f.repoCopy(rc.params["owner"], rc.params["repo"])
	if repo == nil {
		return refusalNotFound
	}
	runID, err := strconv.ParseInt(rc.params["check_run_id"], 10, 64)
	if err != nil {
		return refusalNotFound
	}
	rk := repoKey(repo.Owner, repo.Name)
	f.mu.Lock()
	existing := f.store.state.CheckRuns[checkRunKey(rk, runID)]
	var runCopy *CheckRun
	if existing != nil {
		c := *existing
		runCopy = &c
	}
	f.mu.Unlock()
	if runCopy == nil {
		return refusalNotFound
	}
	if runCopy.AppID != rc.auth.AppID {
		return refusalOtherAppCheckRun
	}
	implemented := map[string]bool{
		"name": true, "details_url": true, "external_id": true,
		"status": true, "conclusion": true, "started_at": true, "completed_at": true, "output": true,
	}
	raw, apiErr := decodeStrictBody(rc, implemented)
	if apiErr != nil {
		return apiErr
	}
	newStatus := runCopy.Status
	newConclusion := runCopy.Conclusion
	if _, ok := raw["status"]; ok {
		var s string
		if apiErr := decodeBodyField(raw, "status", &s); apiErr != nil {
			return apiErr
		}
		if !validCheckStatuses[s] {
			return validationError("Validation Failed", apiErrorItem{Resource: "CheckRun", Field: "status", Code: "invalid"})
		}
		newStatus = s
	}
	if _, ok := raw["conclusion"]; ok {
		var c *string
		if err := json.Unmarshal(raw["conclusion"], &c); err != nil || c == nil || !validCheckConclusions[*c] {
			return validationError("Validation Failed", apiErrorItem{Resource: "CheckRun", Field: "conclusion", Code: "invalid"})
		}
		newConclusion = c
		newStatus = "completed"
	}
	if newStatus == "completed" && (newConclusion == nil || *newConclusion == "") {
		return validationError("Validation Failed", apiErrorItem{Resource: "CheckRun", Field: "conclusion", Code: "required"})
	}
	startedAt, startedSet, apiErr := parseTimeField(raw, "started_at")
	if apiErr != nil {
		return apiErr
	}
	completedAt, completedSet, apiErr := parseTimeField(raw, "completed_at")
	if apiErr != nil {
		return apiErr
	}
	if completedSet && (newStatus != "completed") {
		return validationError("Validation Failed", apiErrorItem{Resource: "CheckRun", Field: "completed_at", Code: "invalid"})
	}
	output, apiErr := parseCheckOutput(rc.route.OperationID, raw, "output")
	if apiErr != nil {
		return apiErr
	}
	now := f.nowFunc()
	f.mu.Lock()
	stored := f.store.state.CheckRuns[checkRunKey(rk, runID)]
	if stored == nil {
		f.mu.Unlock()
		return refusalNotFound
	}
	oldStatus := stored.Status
	if _, ok := raw["name"]; ok {
		var name string
		if err := json.Unmarshal(raw["name"], &name); err != nil {
			f.mu.Unlock()
			return validationError("Validation Failed", apiErrorItem{Resource: "CheckRun", Field: "name", Code: "invalid"})
		}
		if name != "" {
			stored.Name = name
		}
	}
	if p, ok := decodeNullableString(raw, "details_url"); ok {
		stored.DetailsURL = p
	}
	if p, ok := decodeNullableString(raw, "external_id"); ok {
		stored.ExternalID = p
	}
	if startedSet {
		stored.StartedAt = startedAt
	}
	stored.Status = newStatus
	stored.Conclusion = newConclusion
	if completedSet {
		stored.CompletedAt = completedAt
	}
	if newStatus == "completed" && stored.CompletedAt == nil {
		stored.CompletedAt = &now
	}
	if output != nil {
		stored.Output = output
	}
	stored.UpdatedAt = now
	if err := f.persistLocked(); err != nil {
		f.mu.Unlock()
		return newAPIError(http.StatusInternalServerError, "Internal error")
	}
	cp := *stored
	if stored.Output != nil {
		oc := *stored.Output
		cp.Output = &oc
	}
	f.mu.Unlock()
	if cp.Status == "completed" && oldStatus != "completed" {
		payload := checkRunEventPayload(&cp, repo)
		payload["action"] = "completed"
		f.emit(Event{Type: "check_run", Action: "completed", Repo: rk, Payload: payload})
	}
	writeJSON(rc.w, http.StatusOK, f.checkRunJSON(&cp, repo, rc.base))
	return nil
}

func (f *Fake) handleGetCheckRun(rc *reqCtx) *apiError {
	repo := f.repoCopy(rc.params["owner"], rc.params["repo"])
	if repo == nil {
		return refusalNotFound
	}
	runID, err := strconv.ParseInt(rc.params["check_run_id"], 10, 64)
	if err != nil {
		return refusalNotFound
	}
	rk := repoKey(repo.Owner, repo.Name)
	f.mu.Lock()
	stored := f.store.state.CheckRuns[checkRunKey(rk, runID)]
	var cp *CheckRun
	if stored != nil {
		c := *stored
		if stored.Output != nil {
			oc := *stored.Output
			c.Output = &oc
		}
		cp = &c
	}
	f.mu.Unlock()
	if cp == nil {
		return refusalNotFound
	}
	writeJSON(rc.w, http.StatusOK, f.checkRunJSON(cp, repo, rc.base))
	return nil
}

func (f *Fake) handleListCheckRuns(rc *reqCtx) *apiError {
	repo := f.repoCopy(rc.params["owner"], rc.params["repo"])
	if repo == nil {
		return refusalNotFound
	}
	pp, apiErr := parsePageParams(rc.r)
	if apiErr != nil {
		return apiErr
	}
	dir := f.store.repoDir(repo.Owner, repo.Name)
	ref := rc.params["ref"]
	commitSHA, err := f.git.resolveCommit(dir, ref)
	if err != nil {
		return newAPIError(http.StatusNotFound, "No commit found for SHA: "+ref)
	}
	q := rc.r.URL.Query()
	checkName := q.Get("check_name")
	statusFilter := q.Get("status")
	if statusFilter != "" && !validCheckStatuses[statusFilter] {
		return validationError("Validation Failed", apiErrorItem{Resource: "CheckRun", Field: "status", Code: "invalid"})
	}
	var appIDFilter int64 = -1
	if raw := q.Get("app_id"); raw != "" {
		v, err := strconv.ParseInt(raw, 10, 64)
		if err != nil {
			return validationError("Validation Failed", apiErrorItem{Resource: "CheckRun", Field: "app_id", Code: "invalid"})
		}
		appIDFilter = v
	}
	filter := q.Get("filter")
	if filter == "" {
		filter = "latest"
	}
	if filter != "latest" && filter != "all" {
		return validationError("Validation Failed", apiErrorItem{Resource: "CheckRun", Field: "filter", Code: "invalid"})
	}
	rk := repoKey(repo.Owner, repo.Name)
	f.mu.Lock()
	var runs []*CheckRun
	for _, run := range f.store.state.CheckRuns {
		if run.Repo != rk || run.HeadSHA != commitSHA {
			continue
		}
		if checkName != "" && run.Name != checkName {
			continue
		}
		if statusFilter != "" && run.Status != statusFilter {
			continue
		}
		if appIDFilter >= 0 && run.AppID != appIDFilter {
			continue
		}
		c := *run
		if run.Output != nil {
			oc := *run.Output
			c.Output = &oc
		}
		runs = append(runs, &c)
	}
	f.mu.Unlock()
	sort.Slice(runs, func(i, j int) bool { return runs[i].ID < runs[j].ID })
	if filter == "latest" {
		latest := map[string]*CheckRun{}
		for _, run := range runs {
			key := strconv.FormatInt(run.AppID, 10) + "\x00" + run.Name
			if prev, ok := latest[key]; !ok || run.ID > prev.ID {
				latest[key] = run
			}
		}
		keys := make([]string, 0, len(latest))
		for k := range latest {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		runs = runs[:0]
		for _, k := range keys {
			runs = append(runs, latest[k])
		}
		sort.Slice(runs, func(i, j int) bool { return runs[i].ID < runs[j].ID })
	}
	total := len(runs)
	start, end := pageBounds(total, pp)
	out := make([]any, 0, end-start)
	for _, run := range runs[start:end] {
		out = append(out, f.checkRunJSON(run, repo, rc.base))
	}
	setLinkHeader(rc.w, rc.r, total, pp)
	writeJSON(rc.w, http.StatusOK, map[string]any{"total_count": total, "check_runs": out})
	return nil
}
