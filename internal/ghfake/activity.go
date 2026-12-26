package ghfake

import (
	"encoding/base64"
	"fmt"
	"hash/fnv"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	// maxActivityPerRepo bounds the stored repository activity history. The
	// oldest entries are dropped when a repo exceeds it, like GitHub's own
	// finite activity retention.
	maxActivityPerRepo     = 5000
	defaultActivityPerPage = 30
	maxActivityPerPage     = 100
)

// Activity is one recorded repository ref change, returned by
// GET /repos/{owner}/{repo}/activity. The actor identity is stored at record
// time so later changes cannot rewrite history.
type Activity struct {
	ID           int64     `json:"id"`
	Before       string    `json:"before"`
	After        string    `json:"after"`
	Ref          string    `json:"ref"`
	Timestamp    time.Time `json:"timestamp"`
	ActivityType string    `json:"activity_type"`
	ActorLogin   string    `json:"actor_login,omitempty"`
	ActorType    string    `json:"actor_type,omitempty"`
	ActorID      int64     `json:"actor_id,omitempty"`
}

// actorIdentity is an actor resolved to GitHub user-shaped fields. An empty
// Login means the actor is unknown: activity actor is null and webhook
// sender/pusher are null.
type actorIdentity struct {
	Login string
	Type  string
	ID    int64
	Email string
}

type refActorOverride struct {
	Login string
	Type  string
}

var activityTypeNames = map[string]bool{
	"push": true, "force_push": true, "branch_creation": true,
	"branch_deletion": true, "pr_merge": true, "merge_queue_merge": true,
}

var activityTimePeriods = map[string]time.Duration{
	"day": 24 * time.Hour, "week": 7 * 24 * time.Hour, "month": 30 * 24 * time.Hour,
	"quarter": 90 * 24 * time.Hour, "year": 365 * 24 * time.Hour,
}

func identityHashID(login string) int64 {
	h := fnv.New64a()
	_, _ = h.Write([]byte(lower(login)))
	return int64(1_000_000_000 + h.Sum64()%1_000_000_000)
}

// identityLocked resolves login and typ to an actor identity. Callers hold
// f.mu.
func (f *Fake) identityLocked(login, typ string) actorIdentity {
	login = strings.TrimSpace(login)
	if login == "" {
		return actorIdentity{}
	}
	canonical := login
	id := int64(0)
	if u := f.userLocked(login); u != nil {
		canonical = u.Login
		id = u.ID
	}
	if typ == "" {
		switch {
		case id != 0:
			typ = "User"
		case strings.HasSuffix(lower(canonical), "[bot]"):
			typ = "Bot"
		default:
			typ = "User"
		}
	}
	if id == 0 {
		switch lower(canonical) {
		case "github-actions[bot]":
			id = 41898282
		case "dependabot[bot]":
			id = 49699333
		case "ghost":
			id = 10137
		default:
			id = identityHashID(canonical)
		}
	}
	return actorIdentity{Login: canonical, Type: typ, ID: id, Email: canonical + "@ghfake.local"}
}

func (id actorIdentity) webhookUser() map[string]any {
	if id.Login == "" {
		return nil
	}
	return map[string]any{
		"login":   id.Login,
		"id":      id.ID,
		"node_id": nodeID("U", id.ID),
		"type":    id.Type,
	}
}

func (id actorIdentity) pusherPayload() map[string]any {
	if id.Login == "" {
		return nil
	}
	return map[string]any{"name": id.Login, "email": id.Email}
}

// webhookUserPayload resolves login to a GitHub user-shaped webhook object.
func (f *Fake) webhookUserPayload(login string) map[string]any {
	if strings.TrimSpace(login) == "" {
		return nil
	}
	f.mu.Lock()
	id := f.identityLocked(login, "")
	f.mu.Unlock()
	return id.webhookUser()
}

func (f *Fake) identityForLogin(login string) actorIdentity {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.identityLocked(login, "")
}

// consumeRefIdentityLocked resolves the actor identity for one ref change and
// consumes a staged SetNextRefActor override. Callers hold f.mu.
func (f *Fake) consumeRefIdentityLocked(actor *pushActor) actorIdentity {
	if ov := f.nextRefActor; ov != nil {
		f.nextRefActor = nil
		return f.identityLocked(ov.Login, ov.Type)
	}
	if actor != nil && actor.Kind == authUser {
		return f.identityLocked(actor.Login, "")
	}
	login := "ghfake[bot]"
	if actor != nil && actor.Kind == authInstallation {
		if app := f.store.state.Apps[actor.AppID]; app != nil {
			login = app.Slug + "[bot]"
		}
	}
	return f.identityLocked(login, "Bot")
}

func (f *Fake) appendActivityLocked(rk, before, after, ref, typ string, ident actorIdentity, ts time.Time) {
	a := &Activity{
		ID:           f.store.state.nextID("activity"),
		Before:       before,
		After:        after,
		Ref:          ref,
		Timestamp:    ts.UTC().Truncate(time.Second),
		ActivityType: typ,
		ActorLogin:   ident.Login,
		ActorType:    ident.Type,
		ActorID:      ident.ID,
	}
	list := append(f.store.state.Activities[rk], a)
	if len(list) > maxActivityPerRepo {
		list = append([]*Activity(nil), list[len(list)-maxActivityPerRepo:]...)
	}
	f.store.state.Activities[rk] = list
}

// SetNextRefActor overrides the actor identity for the next successful ref
// change (git push or REST ref create/update/delete). typ may be "User" or
// "Bot"; empty infers it from a "[bot]" suffix. An empty login makes that ref
// change have an unknown actor: the activity actor and webhook sender/pusher
// are null.
func (f *Fake) SetNextRefActor(login, typ string) error {
	if typ != "" && typ != "User" && typ != "Bot" && typ != "Organization" {
		return fmt.Errorf("ghfake: unknown actor type %q", typ)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.nextRefActor = &refActorOverride{Login: strings.TrimSpace(login), Type: typ}
	return nil
}

// SetActivityLag hides the newest n recorded activity entries from the
// activity API, as when GitHub's record has not caught up with a push. Zero
// clears the lag. The push webhook is unaffected.
func (f *Fake) SetActivityLag(owner, name string, entries int) error {
	if entries < 0 {
		return fmt.Errorf("ghfake: activity lag must not be negative")
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	repo := f.repoByOwnerNameLocked(owner, name)
	if repo == nil {
		return fmt.Errorf("ghfake: unknown repo %s/%s", owner, name)
	}
	rk := repoKey(repo.Owner, repo.Name)
	if entries == 0 {
		delete(f.activityLags, rk)
	} else {
		f.activityLags[rk] = entries
	}
	return nil
}

// DeleteActivity removes one recorded activity entry, creating a history gap.
func (f *Fake) DeleteActivity(owner, name string, id int64) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	repo := f.repoByOwnerNameLocked(owner, name)
	if repo == nil {
		return fmt.Errorf("ghfake: unknown repo %s/%s", owner, name)
	}
	rk := repoKey(repo.Owner, repo.Name)
	list := f.store.state.Activities[rk]
	for i, a := range list {
		if a.ID != id {
			continue
		}
		f.store.state.Activities[rk] = append(list[:i:i], list[i+1:]...)
		return f.persistLocked()
	}
	return fmt.Errorf("ghfake: unknown activity %d in %s/%s", id, owner, name)
}

// SetPullHeadRepo marks a pull request's head as coming from another repo (a
// fork): PR responses then report head.repo from that repo and the head label
// uses its owner. The fork repo must already exist.
func (f *Fake) SetPullHeadRepo(owner, name string, number int, headOwner, headName string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	repo := f.repoByOwnerNameLocked(owner, name)
	if repo == nil {
		return fmt.Errorf("ghfake: unknown repo %s/%s", owner, name)
	}
	fork := f.repoByOwnerNameLocked(headOwner, headName)
	if fork == nil {
		return fmt.Errorf("ghfake: unknown repo %s/%s", headOwner, headName)
	}
	rk := repoKey(repo.Owner, repo.Name)
	p := f.store.state.PullRequests[prKey(rk, number)]
	if p == nil {
		return fmt.Errorf("ghfake: unknown pull %s/%s#%d", owner, name, number)
	}
	if repoKey(fork.Owner, fork.Name) == rk {
		p.HeadRepo = ""
	} else {
		p.HeadRepo = fork.Owner + "/" + fork.Name
	}
	p.UpdatedAt = f.nowFunc()
	return f.persistLocked()
}

func encodeActivityCursor(id int64) string {
	return base64.RawURLEncoding.EncodeToString([]byte("activity:" + strconv.FormatInt(id, 10)))
}

func decodeActivityCursor(raw string) (int64, error) {
	decoded, err := base64.RawURLEncoding.DecodeString(raw)
	if err != nil {
		return 0, err
	}
	rest, ok := strings.CutPrefix(string(decoded), "activity:")
	if !ok {
		return 0, fmt.Errorf("bad cursor")
	}
	id, err := strconv.ParseInt(rest, 10, 64)
	if err != nil || id <= 0 {
		return 0, fmt.Errorf("bad cursor")
	}
	return id, nil
}

func (f *Fake) activityJSON(a *Activity, base string) map[string]any {
	var actor any
	if a.ActorLogin != "" {
		typ := a.ActorType
		if typ == "" {
			typ = "User"
		}
		actor = simpleUserWithBase(base, a.ActorLogin, a.ActorID, typ)
	}
	return map[string]any{
		"id":            a.ID,
		"node_id":       nodeID("AC", a.ID),
		"before":        a.Before,
		"after":         a.After,
		"ref":           a.Ref,
		"timestamp":     formatTime(a.Timestamp),
		"activity_type": a.ActivityType,
		"actor":         actor,
	}
}

// handleListActivities serves GET /repos/{owner}/{repo}/activity: newest
// first by default, filtered by ref/actor/activity_type/time_period and paged
// with opaque before/after cursors carried in the Link header.
func (f *Fake) handleListActivities(rc *reqCtx) *apiError {
	repo := f.repoCopy(rc.params["owner"], rc.params["repo"])
	if repo == nil {
		return refusalNotFound
	}
	q := rc.r.URL.Query()
	perPage := defaultActivityPerPage
	if raw := q.Get("per_page"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 {
			return validationError("Validation Failed",
				apiErrorItem{Resource: "Pagination", Field: "per_page", Code: "invalid"})
		}
		if n > maxActivityPerPage {
			n = maxActivityPerPage
		}
		perPage = n
	}
	if q.Get("page") != "" {
		return validationError("Validation Failed",
			apiErrorItem{Resource: "Pagination", Field: "page", Code: "invalid"})
	}
	direction := q.Get("direction")
	if direction == "" {
		direction = "desc"
	}
	if direction != "asc" && direction != "desc" {
		return validationError("Validation Failed",
			apiErrorItem{Resource: "Direction", Field: "direction", Code: "invalid"})
	}
	var refFilter string
	if raw := q.Get("ref"); raw != "" {
		refFilter = normalizeAPIRef(raw)
		if f.git.checkRefFormat(refFilter) != nil {
			return validationError("Validation Failed",
				apiErrorItem{Resource: "Reference", Field: "ref", Code: "invalid"})
		}
	}
	actorFilter := q.Get("actor")
	typeFilter := q.Get("activity_type")
	if typeFilter != "" && !activityTypeNames[typeFilter] {
		return validationError("Validation Failed",
			apiErrorItem{Resource: "ActivityType", Field: "activity_type", Code: "invalid"})
	}
	var period time.Duration
	if raw := q.Get("time_period"); raw != "" {
		d, ok := activityTimePeriods[raw]
		if !ok {
			return validationError("Validation Failed",
				apiErrorItem{Resource: "TimePeriod", Field: "time_period", Code: "invalid"})
		}
		period = d
	}
	beforeRaw, afterRaw := q.Get("before"), q.Get("after")
	if beforeRaw != "" && afterRaw != "" {
		return validationError("Validation Failed",
			apiErrorItem{Resource: "Pagination", Field: "before", Code: "invalid"})
	}
	var beforeID, afterID int64
	if beforeRaw != "" {
		id, err := decodeActivityCursor(beforeRaw)
		if err != nil {
			return validationError("Validation Failed",
				apiErrorItem{Resource: "Pagination", Field: "before", Code: "invalid"})
		}
		beforeID = id
	}
	if afterRaw != "" {
		id, err := decodeActivityCursor(afterRaw)
		if err != nil {
			return validationError("Validation Failed",
				apiErrorItem{Resource: "Pagination", Field: "after", Code: "invalid"})
		}
		afterID = id
	}

	rk := repoKey(repo.Owner, repo.Name)
	now := f.nowFunc()
	f.mu.Lock()
	stored := append([]*Activity(nil), f.store.state.Activities[rk]...)
	lag := f.activityLags[rk]
	f.mu.Unlock()
	if lag > len(stored) {
		lag = len(stored)
	}
	if lag > 0 {
		stored = stored[:len(stored)-lag]
	}
	items := make([]*Activity, 0, len(stored))
	for _, a := range stored {
		if refFilter != "" && a.Ref != refFilter {
			continue
		}
		if actorFilter != "" && (a.ActorLogin == "" || !strings.EqualFold(a.ActorLogin, actorFilter)) {
			continue
		}
		if typeFilter != "" && a.ActivityType != typeFilter {
			continue
		}
		if period > 0 && a.Timestamp.Before(now.Add(-period)) {
			continue
		}
		items = append(items, a)
	}
	sort.Slice(items, func(i, j int) bool { return items[i].ID < items[j].ID })
	if direction == "desc" {
		for i, j := 0, len(items)-1; i < j; i, j = i+1, j-1 {
			items[i], items[j] = items[j], items[i]
		}
	}
	start, end := 0, len(items)
	if perPage < end {
		end = perPage
	}
	if afterID != 0 {
		start = len(items)
		for i, a := range items {
			if (direction == "desc" && a.ID < afterID) || (direction == "asc" && a.ID > afterID) {
				start = i
				break
			}
		}
		end = len(items)
		if start+perPage < end {
			end = start + perPage
		}
	} else if beforeID != 0 {
		prefix := 0
		for _, a := range items {
			if (direction == "desc" && a.ID > beforeID) || (direction == "asc" && a.ID < beforeID) {
				prefix++
				continue
			}
			break
		}
		end = prefix
		if prefix > perPage {
			start = prefix - perPage
		}
	}
	out := make([]any, 0, end-start)
	for _, a := range items[start:end] {
		out = append(out, f.activityJSON(a, rc.base))
	}
	if len(items) > 0 && end > start {
		var links []string
		link := func(key string, id int64, rel string) string {
			u := &url.URL{Scheme: "http", Host: rc.r.Host, Path: rc.r.URL.Path}
			if rc.r.TLS != nil {
				u.Scheme = "https"
			}
			lq := rc.r.URL.Query()
			lq.Del("before")
			lq.Del("after")
			lq.Set("per_page", strconv.Itoa(perPage))
			lq.Set(key, encodeActivityCursor(id))
			u.RawQuery = lq.Encode()
			return fmt.Sprintf("<%s>; rel=\"%s\"", u.String(), rel)
		}
		if end < len(items) {
			links = append(links, link("after", items[end-1].ID, "next"))
		}
		if start > 0 {
			links = append(links, link("before", items[start].ID, "prev"))
		}
		if len(links) > 0 {
			rc.w.Header().Set("Link", strings.Join(links, ", "))
		}
	}
	writeJSON(rc.w, http.StatusOK, out)
	return nil
}
