package ghfake

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// DeliveryFilter selects webhook deliveries for staging loss in tests.
type DeliveryFilter struct {
	Event  string `json:"event,omitempty"`
	HookID int64  `json:"hook_id,omitempty"`
	AppID  int64  `json:"app_id,omitempty"`
}

type Delivery struct {
	ID             string            `json:"id"`
	Event          string            `json:"event"`
	Action         string            `json:"action,omitempty"`
	HookID         int64             `json:"hook_id,omitempty"`
	AppID          int64             `json:"app_id,omitempty"`
	InstallationID int64             `json:"installation_id,omitempty"`
	Repo           string            `json:"repo,omitempty"`
	URL            string            `json:"url"`
	Status         string            `json:"status"`
	StatusCode     int               `json:"status_code,omitempty"`
	Error          string            `json:"error,omitempty"`
	Headers        map[string]string `json:"headers,omitempty"`
	Body           []byte            `json:"body,omitempty"`
}

type webhookJob struct {
	delivery          *Delivery
	secret            string
	secretUnavailable bool
}

type dropRule struct {
	filter    DeliveryFilter
	remaining int
}

const maxDeliveryRecords = 500

type webhookWorker struct {
	f *Fake

	mu         sync.Mutex
	queue      []*webhookJob
	pending    int
	idleCh     chan struct{}
	wakeCh     chan struct{}
	stopCh     chan struct{}
	doneCh     chan struct{}
	ctx        context.Context
	cancel     context.CancelFunc
	drops      []dropRule
	deliveries []*Delivery
}

func newWebhookWorker(f *Fake) *webhookWorker {
	ctx, cancel := context.WithCancel(context.Background())
	w := &webhookWorker{
		f:      f,
		wakeCh: make(chan struct{}, 1),
		stopCh: make(chan struct{}),
		doneCh: make(chan struct{}),
		ctx:    ctx,
		cancel: cancel,
	}
	go w.run()
	return w
}

func (w *webhookWorker) run() {
	defer close(w.doneCh)
	for {
		select {
		case <-w.stopCh:
			return
		case <-w.wakeCh:
		}
		for {
			select {
			case <-w.stopCh:
				return
			default:
			}
			w.mu.Lock()
			if len(w.queue) == 0 {
				w.mu.Unlock()
				break
			}
			job := w.queue[0]
			w.queue = w.queue[1:]
			dropped := false
			for i := range w.drops {
				if w.drops[i].remaining > 0 && deliveryMatches(w.drops[i].filter, job.delivery) {
					w.drops[i].remaining--
					dropped = true
					break
				}
			}
			if dropped {
				job.delivery.Status = "lost"
				w.mu.Unlock()
				w.jobDone()
				continue
			}
			w.mu.Unlock()
			w.f.processWebhookJob(w, job)
			w.jobDone()
		}
	}
}

func (w *webhookWorker) jobDone() {
	w.mu.Lock()
	w.pending--
	if w.pending <= 0 {
		w.pending = 0
		if w.idleCh != nil {
			close(w.idleCh)
			w.idleCh = nil
		}
	}
	w.mu.Unlock()
}

func (w *webhookWorker) enqueue(job *webhookJob) {
	w.mu.Lock()
	if w.pending == 0 {
		w.idleCh = make(chan struct{})
	}
	w.pending++
	w.queue = append(w.queue, job)
	w.deliveries = append(w.deliveries, job.delivery)
	if len(w.deliveries) > maxDeliveryRecords {
		w.deliveries = append([]*Delivery(nil), w.deliveries[len(w.deliveries)-maxDeliveryRecords:]...)
	}
	w.mu.Unlock()
	select {
	case w.wakeCh <- struct{}{}:
	default:
	}
}

func (w *webhookWorker) stop() {
	w.mu.Lock()
	select {
	case <-w.stopCh:
		w.mu.Unlock()
		return
	default:
	}
	close(w.stopCh)
	w.cancel()
	w.mu.Unlock()
	<-w.doneCh
}

func deliveryMatches(f DeliveryFilter, d *Delivery) bool {
	if d == nil {
		return false
	}
	if f.Event != "" && f.Event != d.Event {
		return false
	}
	if f.HookID != 0 && f.HookID != d.HookID {
		return false
	}
	if f.AppID != 0 && f.AppID != d.AppID {
		return false
	}
	return true
}

func parseDeliveryFilter(filter any) DeliveryFilter {
	switch v := filter.(type) {
	case DeliveryFilter:
		return v
	case *DeliveryFilter:
		if v != nil {
			return *v
		}
	case map[string]any:
		var out DeliveryFilter
		if s, ok := v["event"].(string); ok {
			out.Event = s
		}
		out.HookID = anyInt64(v["hook_id"])
		if out.HookID == 0 {
			out.HookID = anyInt64(v["hook"])
		}
		out.AppID = anyInt64(v["app_id"])
		if out.AppID == 0 {
			out.AppID = anyInt64(v["app"])
		}
		return out
	}
	return DeliveryFilter{}
}

func anyInt64(v any) int64 {
	switch n := v.(type) {
	case int64:
		return n
	case int:
		return int64(n)
	case float64:
		return int64(n)
	case json.Number:
		i, _ := n.Int64()
		return i
	case string:
		i, _ := strconv.ParseInt(n, 10, 64)
		return i
	}
	return 0
}

// DropDeliveries stages n future matching deliveries to be recorded as lost
// and never sent. It may be called before the event that triggers them.
func (f *Fake) DropDeliveries(filter any, n int) int {
	if n <= 0 {
		return 0
	}
	if f.wh == nil {
		return 0
	}
	df := parseDeliveryFilter(filter)
	f.wh.mu.Lock()
	f.wh.drops = append(f.wh.drops, dropRule{filter: df, remaining: n})
	f.wh.mu.Unlock()
	return n
}

// Deliveries returns a copy of the recorded webhook deliveries.
func (f *Fake) Deliveries() []Delivery {
	if f.wh == nil {
		return nil
	}
	f.wh.mu.Lock()
	defer f.wh.mu.Unlock()
	out := make([]Delivery, 0, len(f.wh.deliveries))
	for _, d := range f.wh.deliveries {
		c := *d
		if d.Headers != nil {
			c.Headers = make(map[string]string, len(d.Headers))
			for k, v := range d.Headers {
				c.Headers[k] = v
			}
		}
		if d.Body != nil {
			c.Body = append([]byte(nil), d.Body...)
		}
		out = append(out, c)
	}
	return out
}

// FlushWebhooks waits until every enqueued delivery has been processed.
func (f *Fake) FlushWebhooks(ctx context.Context) error {
	if f.wh == nil {
		return nil
	}
	for {
		f.wh.mu.Lock()
		pending := f.wh.pending
		idle := f.wh.idleCh
		f.wh.mu.Unlock()
		if pending == 0 {
			return nil
		}
		if idle == nil {
			select {
			case <-ctx.Done():
				return ctx.Err()
			default:
				continue
			}
		}
		select {
		case <-idle:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

func (f *Fake) stopWebhookWorker() {
	if f.wh != nil {
		f.wh.stop()
	}
}

func newUUID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("%d", time.Now().UnixNano())
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

func hmacSignature(secret string, body []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write(body)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

func eventMatches(events []string, typ string) bool {
	if len(events) == 0 {
		events = []string{"push"}
	}
	for _, e := range events {
		if e == "*" || e == typ {
			return true
		}
	}
	return false
}

func eventRepoKey(ev Event) string {
	if ev.Repo != "" {
		return ev.Repo
	}
	repository, _ := ev.Payload["repository"].(map[string]any)
	full, _ := repository["full_name"].(string)
	if owner, name, ok := strings.Cut(full, "/"); ok {
		return repoKey(owner, name)
	}
	return ""
}

func clonePayloadWithInstallation(payload map[string]any, instID int64) map[string]any {
	out := make(map[string]any, len(payload)+1)
	for k, v := range payload {
		out[k] = v
	}
	out["installation"] = map[string]any{"id": instID}
	return out
}

func (f *Fake) enqueueWebhookEvent(ev Event) {
	if f.wh == nil {
		return
	}
	rk := eventRepoKey(ev)
	if rk == "" {
		return
	}
	type hookSnapshot struct {
		hook   Hook
		secret string
		hasSec bool
	}
	type appSnapshot struct {
		cfg      AppHookConfig
		app      App
		secret   string
		hasSec   bool
		installs []Installation
	}
	var hooks []hookSnapshot
	var apps []appSnapshot
	f.mu.Lock()
	repo := f.store.state.Repos[rk]
	var repoCopy *Repo
	if repo != nil {
		repoCopy = copyRepo(repo)
	}
	if repo == nil {
		f.mu.Unlock()
		return
	}
	for _, h := range f.store.state.Hooks {
		if h.Repo != rk || !h.Active || !eventMatches(h.Events, ev.Type) {
			continue
		}
		sec, ok := f.hookSecrets[h.ID]
		hooks = append(hooks, hookSnapshot{hook: *h, secret: sec, hasSec: ok})
	}
	for appID, cfg := range f.store.state.AppHookConfig {
		if cfg.URL == "" {
			continue
		}
		app := f.store.state.Apps[appID]
		if app == nil || !eventMatches(app.Events, ev.Type) {
			continue
		}
		if ev.Type == "check_run" {
			ownerID := checkRunEventAppID(ev.Payload)
			if ownerID != 0 && ownerID != appID {
				continue
			}
		}
		var installs []Installation
		for _, inst := range f.store.state.Installations {
			if inst.AppID != appID || inst.Suspended || !installationCoversRepoLocked(inst, repo) {
				continue
			}
			installs = append(installs, *copyInstallation(inst))
		}
		if len(installs) == 0 {
			continue
		}
		sec, ok := f.appSecrets[appID]
		apps = append(apps, appSnapshot{
			cfg: *cfg, app: *copyApp(app), secret: sec, hasSec: ok, installs: installs,
		})
	}
	f.mu.Unlock()
	sort.Slice(hooks, func(i, j int) bool { return hooks[i].hook.ID < hooks[j].hook.ID })
	sort.Slice(apps, func(i, j int) bool { return apps[i].cfg.AppID < apps[j].cfg.AppID })

	repoID := repoCopy.ID
	repoFull := repoCopy.Owner + "/" + repoCopy.Name
	for _, hs := range hooks {
		body, err := json.Marshal(ev.Payload)
		if err != nil {
			continue
		}
		headers := map[string]string{
			"X-GitHub-Event":                         ev.Type,
			"X-GitHub-Delivery":                      newUUID(),
			"X-GitHub-Hook-ID":                       strconv.FormatInt(hs.hook.ID, 10),
			"X-GitHub-Hook-Installation-Target-Type": "repository",
			"X-GitHub-Hook-Installation-Target-ID":   strconv.FormatInt(repoID, 10),
			"User-Agent":                             "GitHub-Hookshot/ghfake",
			"Content-Type":                           "application/json",
		}
		unavailable := hs.hook.SecretConfigured && !hs.hasSec
		if !unavailable && hs.hook.SecretConfigured {
			headers["X-Hub-Signature-256"] = hmacSignature(hs.secret, body)
		}
		d := &Delivery{
			ID:      headers["X-GitHub-Delivery"],
			Event:   ev.Type,
			Action:  ev.Action,
			HookID:  hs.hook.ID,
			Repo:    repoFull,
			URL:     hs.hook.URL,
			Status:  "pending",
			Headers: headers,
			Body:    body,
		}
		job := &webhookJob{delivery: d, secret: hs.secret, secretUnavailable: unavailable}
		f.wh.enqueue(job)
	}
	for _, as := range apps {
		for _, inst := range as.installs {
			payload := clonePayloadWithInstallation(ev.Payload, inst.ID)
			body, err := json.Marshal(payload)
			if err != nil {
				continue
			}
			headers := map[string]string{
				"X-GitHub-Event":                         ev.Type,
				"X-GitHub-Delivery":                      newUUID(),
				"X-GitHub-Hook-ID":                       strconv.FormatInt(as.cfg.AppID, 10),
				"X-GitHub-Hook-Installation-Target-Type": "integration",
				"X-GitHub-Hook-Installation-Target-ID":   strconv.FormatInt(as.app.ID, 10),
				"User-Agent":                             "GitHub-Hookshot/ghfake",
				"Content-Type":                           "application/json",
			}
			unavailable := as.cfg.SecretConfigured && !as.hasSec
			if !unavailable && as.cfg.SecretConfigured {
				headers["X-Hub-Signature-256"] = hmacSignature(as.secret, body)
			}
			d := &Delivery{
				ID:             headers["X-GitHub-Delivery"],
				Event:          ev.Type,
				Action:         ev.Action,
				AppID:          as.cfg.AppID,
				InstallationID: inst.ID,
				Repo:           repoFull,
				URL:            as.cfg.URL,
				Status:         "pending",
				Headers:        headers,
				Body:           body,
			}
			f.wh.enqueue(&webhookJob{delivery: d, secret: as.secret, secretUnavailable: unavailable})
		}
	}
}

func checkRunEventAppID(payload map[string]any) int64 {
	checkRun, _ := payload["check_run"].(map[string]any)
	app, _ := checkRun["app"].(map[string]any)
	return anyInt64(app["id"])
}

func (f *Fake) processWebhookJob(w *webhookWorker, job *webhookJob) {
	if job.secretUnavailable {
		w.mu.Lock()
		job.delivery.Status = "secret unavailable"
		job.delivery.Error = "secret unavailable"
		w.mu.Unlock()
		return
	}
	headers := job.delivery.Headers
	req, err := http.NewRequestWithContext(w.ctx, http.MethodPost, job.delivery.URL, bytes.NewReader(job.delivery.Body))
	if err != nil {
		w.mu.Lock()
		job.delivery.Status = "failed"
		job.delivery.Error = err.Error()
		w.mu.Unlock()
		return
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	client := &http.Client{
		Timeout: 10 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		if w.ctx.Err() != nil {
			return
		}
		w.mu.Lock()
		job.delivery.Status = "failed"
		job.delivery.Error = err.Error()
		w.mu.Unlock()
		return
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
	w.mu.Lock()
	job.delivery.StatusCode = resp.StatusCode
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		job.delivery.Status = "delivered"
	} else {
		job.delivery.Status = "failed"
		job.delivery.Error = resp.Status
	}
	w.mu.Unlock()
}

func (f *Fake) enqueuePing(repo *Repo, hook *Hook) {
	if f.wh == nil {
		return
	}
	hookCopy := *hook
	repoCopy := copyRepo(repo)
	f.mu.Lock()
	sec, hasSec := f.hookSecrets[hook.ID]
	f.mu.Unlock()
	payload := map[string]any{
		"zen":        "Keep it logically awesome.",
		"hook_id":    hook.ID,
		"hook":       f.hookJSON(&hookCopy, repoCopy, "http://localhost", nil),
		"repository": repoEventPayload(repoCopy),
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return
	}
	headers := map[string]string{
		"X-GitHub-Event":                         "ping",
		"X-GitHub-Delivery":                      newUUID(),
		"X-GitHub-Hook-ID":                       strconv.FormatInt(hook.ID, 10),
		"X-GitHub-Hook-Installation-Target-Type": "repository",
		"X-GitHub-Hook-Installation-Target-ID":   strconv.FormatInt(repo.ID, 10),
		"User-Agent":                             "GitHub-Hookshot/ghfake",
		"Content-Type":                           "application/json",
	}
	unavailable := hook.SecretConfigured && !hasSec
	if !unavailable && hook.SecretConfigured {
		headers["X-Hub-Signature-256"] = hmacSignature(sec, body)
	}
	d := &Delivery{
		ID:      headers["X-GitHub-Delivery"],
		Event:   "ping",
		HookID:  hook.ID,
		Repo:    repo.Owner + "/" + repo.Name,
		URL:     hook.URL,
		Status:  "pending",
		Headers: headers,
		Body:    body,
	}
	f.wh.enqueue(&webhookJob{delivery: d, secret: sec, secretUnavailable: unavailable})
}

// ---- API handlers: repository webhooks ----

func validLoopbackURL(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" || u.User != nil {
		return false
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return false
	}
	host := u.Hostname()
	if host == "" {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func parseInsecureSSL(raw json.RawMessage) (string, bool) {
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		if s == "0" || s == "1" {
			return s, true
		}
		return "", false
	}
	var n json.Number
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&n); err == nil {
		if n.String() == "0" || n.String() == "1" {
			return n.String(), true
		}
	}
	return "", false
}

func (f *Fake) hookWriteAllowed(rc *reqCtx, repo *Repo) *apiError {
	if rc.auth.Kind != authUser {
		return nil
	}
	role := f.effectiveRepoRole(repo, rc.auth.UserLogin)
	if !roleAtLeast(role, "admin") {
		return refusalAdminRequired()
	}
	return nil
}

func copyHook(h *Hook) *Hook {
	if h == nil {
		return nil
	}
	c := *h
	c.Events = append([]string(nil), h.Events...)
	return &c
}

func (f *Fake) hookConfigJSON(h *Hook) map[string]any {
	cfg := map[string]any{
		"url":          h.URL,
		"content_type": h.ContentType,
		"insecure_ssl": h.InsecureSSL,
	}
	if h.SecretConfigured {
		cfg["secret"] = "********"
	}
	return cfg
}

func (f *Fake) hookJSON(h *Hook, repo *Repo, base string, current map[string]any) map[string]any {
	if base == "" {
		base = "http://localhost"
	}
	apiRepo := base + "/api/v3/repos/" + escPath(repo.Owner, repo.Name)
	hookURL := apiRepo + "/hooks/" + strconv.FormatInt(h.ID, 10)
	events := append([]string(nil), h.Events...)
	if events == nil {
		events = []string{}
	}
	return map[string]any{
		"type":           h.Type,
		"id":             h.ID,
		"name":           h.Name,
		"active":         h.Active,
		"events":         events,
		"config":         f.hookConfigJSON(h),
		"updated_at":     formatTime(h.UpdatedAt),
		"created_at":     formatTime(h.CreatedAt),
		"url":            hookURL,
		"test_url":       hookURL + "/test",
		"ping_url":       hookURL + "/pings",
		"deliveries_url": hookURL + "/deliveries",
		"last_response":  map[string]any{"code": nil, "status": nil, "message": nil},
	}
}

func (f *Fake) handleListWebhooks(rc *reqCtx) *apiError {
	repo := f.repoCopy(rc.params["owner"], rc.params["repo"])
	if repo == nil {
		return refusalNotFound
	}
	rk := repoKey(repo.Owner, repo.Name)
	f.mu.Lock()
	var hooks []*Hook
	for _, h := range f.store.state.Hooks {
		if h.Repo == rk {
			hooks = append(hooks, copyHook(h))
		}
	}
	f.mu.Unlock()
	sort.Slice(hooks, func(i, j int) bool { return hooks[i].ID < hooks[j].ID })
	out := make([]any, 0, len(hooks))
	for _, h := range hooks {
		out = append(out, f.hookJSON(h, repo, rc.base, nil))
	}
	writeJSON(rc.w, http.StatusOK, out)
	return nil
}

func (f *Fake) handleGetWebhook(rc *reqCtx) *apiError {
	repo := f.repoCopy(rc.params["owner"], rc.params["repo"])
	if repo == nil {
		return refusalNotFound
	}
	id, err := strconv.ParseInt(rc.params["hook_id"], 10, 64)
	if err != nil {
		return refusalNotFound
	}
	rk := repoKey(repo.Owner, repo.Name)
	f.mu.Lock()
	h := f.store.state.Hooks[id]
	var cp *Hook
	if h != nil && h.Repo == rk {
		cp = copyHook(h)
	}
	f.mu.Unlock()
	if cp == nil {
		return refusalNotFound
	}
	writeJSON(rc.w, http.StatusOK, f.hookJSON(cp, repo, rc.base, nil))
	return nil
}

type hookConfigInput struct {
	URL         *string
	ContentType *string
	Secret      *string
	SecretSet   bool
	InsecureSSL *string
}

func parseHookConfigInput(raw json.RawMessage) (*hookConfigInput, *apiError) {
	obj, apiErr := decodeStrictNestedMap(raw, "config", map[string]bool{
		"url": true, "content_type": true, "secret": true, "insecure_ssl": true,
	})
	if apiErr != nil {
		return nil, apiErr
	}
	var in hookConfigInput
	if data, ok := obj["url"]; ok {
		var s string
		if err := json.Unmarshal(data, &s); err != nil || s == "" {
			return nil, invalidField("config.url")
		}
		if !validLoopbackURL(s) {
			return nil, invalidField("config.url")
		}
		in.URL = &s
	}
	if data, ok := obj["content_type"]; ok {
		var s string
		if err := json.Unmarshal(data, &s); err != nil {
			return nil, invalidField("config.content_type")
		}
		if strings.ToLower(strings.TrimSpace(s)) != "json" {
			return nil, invalidField("config.content_type")
		}
		j := "json"
		in.ContentType = &j
	}
	if data, ok := obj["secret"]; ok {
		in.SecretSet = true
		if string(data) == "null" {
			empty := ""
			in.Secret = &empty
		} else {
			var s string
			if err := json.Unmarshal(data, &s); err != nil {
				return nil, invalidField("config.secret")
			}
			in.Secret = &s
		}
	}
	if data, ok := obj["insecure_ssl"]; ok {
		v, ok := parseInsecureSSL(data)
		if !ok {
			return nil, invalidField("config.insecure_ssl")
		}
		in.InsecureSSL = &v
	}
	return &in, nil
}

func parseHookEvents(raw json.RawMessage, field string) ([]string, *apiError) {
	list, apiErr := decodeStringArray(raw, field)
	if apiErr != nil {
		return nil, apiErr
	}
	for _, e := range list {
		if e == "" {
			return nil, invalidField(field)
		}
	}
	return list, nil
}

func (f *Fake) handleCreateWebhook(rc *reqCtx) *apiError {
	repo := f.repoCopy(rc.params["owner"], rc.params["repo"])
	if repo == nil {
		return refusalNotFound
	}
	if apiErr := f.hookWriteAllowed(rc, repo); apiErr != nil {
		return apiErr
	}
	implemented := map[string]bool{"name": true, "config": true, "events": true, "active": true}
	raw, apiErr := decodeStrictBody(rc, implemented)
	if apiErr != nil {
		return apiErr
	}
	name := "web"
	if data, ok := raw["name"]; ok {
		if err := json.Unmarshal(data, &name); err != nil || name != "web" {
			return invalidField("name")
		}
	}
	cfgRaw, ok := raw["config"]
	if !ok || string(cfgRaw) == "null" {
		return invalidField("config")
	}
	cfg, apiErr := parseHookConfigInput(cfgRaw)
	if apiErr != nil {
		return apiErr
	}
	if cfg.URL == nil || *cfg.URL == "" {
		return invalidField("config.url")
	}
	events := []string{"push"}
	if data, ok := raw["events"]; ok && string(data) != "null" {
		events, apiErr = parseHookEvents(data, "events")
		if apiErr != nil {
			return apiErr
		}
	}
	active := true
	if data, ok := raw["active"]; ok {
		if err := json.Unmarshal(data, &active); err != nil {
			return invalidField("active")
		}
	}
	contentType := "json"
	if cfg.ContentType != nil {
		contentType = *cfg.ContentType
	}
	insecure := "0"
	if cfg.InsecureSSL != nil {
		insecure = *cfg.InsecureSSL
	}
	rk := repoKey(repo.Owner, repo.Name)
	now := f.nowFunc()
	f.mu.Lock()
	id := f.store.state.nextID("hook")
	h := &Hook{
		ID:               id,
		Repo:             rk,
		Type:             "Repository",
		Name:             "web",
		Active:           active,
		Events:           events,
		URL:              *cfg.URL,
		ContentType:      contentType,
		InsecureSSL:      insecure,
		SecretConfigured: cfg.SecretSet && cfg.Secret != nil && *cfg.Secret != "",
		CreatedAt:        now,
		UpdatedAt:        now,
	}
	if h.SecretConfigured {
		f.hookSecrets[id] = *cfg.Secret
	}
	f.store.state.Hooks[id] = h
	if err := f.persistLocked(); err != nil {
		f.mu.Unlock()
		return newAPIError(http.StatusInternalServerError, "Internal error")
	}
	cp := copyHook(h)
	f.mu.Unlock()
	f.enqueuePing(repo, cp)
	writeJSON(rc.w, http.StatusCreated, f.hookJSON(cp, repo, rc.base, nil))
	return nil
}

func (f *Fake) handleUpdateWebhook(rc *reqCtx) *apiError {
	repo := f.repoCopy(rc.params["owner"], rc.params["repo"])
	if repo == nil {
		return refusalNotFound
	}
	if apiErr := f.hookWriteAllowed(rc, repo); apiErr != nil {
		return apiErr
	}
	id, err := strconv.ParseInt(rc.params["hook_id"], 10, 64)
	if err != nil {
		return refusalNotFound
	}
	rk := repoKey(repo.Owner, repo.Name)
	f.mu.Lock()
	existing := f.store.state.Hooks[id]
	var cp *Hook
	if existing != nil && existing.Repo == rk {
		cp = copyHook(existing)
	}
	f.mu.Unlock()
	if cp == nil {
		return refusalNotFound
	}
	implemented := map[string]bool{"config": true, "events": true, "add_events": true, "remove_events": true, "active": true}
	raw, apiErr := decodeStrictBody(rc, implemented)
	if apiErr != nil {
		return apiErr
	}
	var cfg *hookConfigInput
	if data, ok := raw["config"]; ok && string(data) != "null" {
		cfg, apiErr = parseHookConfigInput(data)
		if apiErr != nil {
			return apiErr
		}
	}
	var newEvents []string
	eventsSet := false
	if data, ok := raw["events"]; ok && string(data) != "null" {
		newEvents, apiErr = parseHookEvents(data, "events")
		if apiErr != nil {
			return apiErr
		}
		eventsSet = true
	}
	var addEvents, removeEvents []string
	if data, ok := raw["add_events"]; ok && string(data) != "null" {
		addEvents, apiErr = parseHookEvents(data, "add_events")
		if apiErr != nil {
			return apiErr
		}
	}
	if data, ok := raw["remove_events"]; ok && string(data) != "null" {
		removeEvents, apiErr = parseHookEvents(data, "remove_events")
		if apiErr != nil {
			return apiErr
		}
	}
	activeSet := false
	var active bool
	if data, ok := raw["active"]; ok {
		if err := json.Unmarshal(data, &active); err != nil {
			return invalidField("active")
		}
		activeSet = true
	}
	now := f.nowFunc()
	f.mu.Lock()
	h := f.store.state.Hooks[id]
	if h == nil || h.Repo != rk {
		f.mu.Unlock()
		return refusalNotFound
	}
	if cfg != nil {
		if cfg.URL != nil {
			h.URL = *cfg.URL
		}
		if cfg.ContentType != nil {
			h.ContentType = *cfg.ContentType
		}
		if cfg.InsecureSSL != nil {
			h.InsecureSSL = *cfg.InsecureSSL
		}
		if cfg.SecretSet && cfg.Secret != nil {
			switch *cfg.Secret {
			case "********":
				// GitHub's masked placeholder means unchanged.
			case "":
				delete(f.hookSecrets, id)
				h.SecretConfigured = false
			default:
				f.hookSecrets[id] = *cfg.Secret
				h.SecretConfigured = true
			}
		}
	}
	if eventsSet {
		h.Events = newEvents
	}
	if len(addEvents) > 0 {
		seen := map[string]bool{}
		for _, e := range h.Events {
			seen[e] = true
		}
		for _, e := range addEvents {
			if !seen[e] {
				h.Events = append(h.Events, e)
				seen[e] = true
			}
		}
	}
	if len(removeEvents) > 0 {
		remove := map[string]bool{}
		for _, e := range removeEvents {
			remove[e] = true
		}
		var kept []string
		for _, e := range h.Events {
			if !remove[e] {
				kept = append(kept, e)
			}
		}
		h.Events = kept
	}
	if activeSet {
		h.Active = active
	}
	h.UpdatedAt = now
	if err := f.persistLocked(); err != nil {
		f.mu.Unlock()
		return newAPIError(http.StatusInternalServerError, "Internal error")
	}
	out := copyHook(h)
	f.mu.Unlock()
	writeJSON(rc.w, http.StatusOK, f.hookJSON(out, repo, rc.base, nil))
	return nil
}

func (f *Fake) handleDeleteWebhook(rc *reqCtx) *apiError {
	repo := f.repoCopy(rc.params["owner"], rc.params["repo"])
	if repo == nil {
		return refusalNotFound
	}
	if apiErr := f.hookWriteAllowed(rc, repo); apiErr != nil {
		return apiErr
	}
	id, err := strconv.ParseInt(rc.params["hook_id"], 10, 64)
	if err != nil {
		return refusalNotFound
	}
	rk := repoKey(repo.Owner, repo.Name)
	f.mu.Lock()
	h := f.store.state.Hooks[id]
	if h == nil || h.Repo != rk {
		f.mu.Unlock()
		return refusalNotFound
	}
	delete(f.store.state.Hooks, id)
	delete(f.hookSecrets, id)
	if err := f.persistLocked(); err != nil {
		f.mu.Unlock()
		return newAPIError(http.StatusInternalServerError, "Internal error")
	}
	f.mu.Unlock()
	rc.w.WriteHeader(http.StatusNoContent)
	return nil
}

// ---- API handlers: App webhook configuration ----

func (f *Fake) appHookConfigJSON(cfg *AppHookConfig) map[string]any {
	out := map[string]any{
		"content_type": cfg.ContentType,
		"insecure_ssl": cfg.InsecureSSL,
	}
	if cfg.URL != "" {
		out["url"] = cfg.URL
	}
	if cfg.SecretConfigured {
		out["secret"] = "********"
	}
	return out
}

func (f *Fake) handleGetAppHookConfig(rc *reqCtx) *apiError {
	f.mu.Lock()
	cfg := f.store.state.AppHookConfig[rc.auth.AppID]
	var out map[string]any
	if cfg == nil {
		out = f.appHookConfigJSON(&AppHookConfig{ContentType: "json", InsecureSSL: "0"})
	} else {
		out = f.appHookConfigJSON(cfg)
	}
	f.mu.Unlock()
	writeJSON(rc.w, http.StatusOK, out)
	return nil
}

func (f *Fake) handleUpdateAppHookConfig(rc *reqCtx) *apiError {
	implemented := map[string]bool{"url": true, "content_type": true, "secret": true, "insecure_ssl": true}
	raw, apiErr := decodeStrictBody(rc, implemented)
	if apiErr != nil {
		return apiErr
	}
	cfgRaw, err := json.Marshal(raw)
	if err != nil {
		return newAPIError(http.StatusBadRequest, "Problems parsing JSON")
	}
	cfg, apiErr := parseHookConfigInput(cfgRaw)
	if apiErr != nil {
		return apiErr
	}
	appID := rc.auth.AppID
	now := f.nowFunc()
	f.mu.Lock()
	existing := f.store.state.AppHookConfig[appID]
	cfgStored := &AppHookConfig{AppID: appID, ContentType: "json", InsecureSSL: "0"}
	if existing != nil {
		c := *existing
		cfgStored = &c
	}
	if cfg.URL != nil {
		cfgStored.URL = *cfg.URL
	}
	if cfg.ContentType != nil {
		cfgStored.ContentType = *cfg.ContentType
	}
	if cfg.InsecureSSL != nil {
		cfgStored.InsecureSSL = *cfg.InsecureSSL
	}
	if cfg.SecretSet && cfg.Secret != nil {
		switch *cfg.Secret {
		case "********":
			// Masked placeholder means unchanged.
		case "":
			delete(f.appSecrets, appID)
			cfgStored.SecretConfigured = false
		default:
			f.appSecrets[appID] = *cfg.Secret
			cfgStored.SecretConfigured = true
		}
	}
	cfgStored.UpdatedAt = now
	f.store.state.AppHookConfig[appID] = cfgStored
	if err := f.persistLocked(); err != nil {
		f.mu.Unlock()
		return newAPIError(http.StatusInternalServerError, "Internal error")
	}
	cp := *cfgStored
	f.mu.Unlock()
	writeJSON(rc.w, http.StatusOK, f.appHookConfigJSON(&cp))
	return nil
}
