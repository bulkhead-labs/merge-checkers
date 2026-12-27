package ghfake

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"html/template"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	manifestCodeTTL      = 10 * time.Minute
	manifestMaxBody      = 128 << 10
	manifestMaxURL       = 2048
	manifestMaxCallbacks = 10
	manifestMaxEvents    = 50
	manifestMaxPerms     = 32
)

// manifestPending is a one-time manifest code waiting for conversion. It lives
// in memory only; the App is created when the code is exchanged.
type manifestPending struct {
	Org         string
	State       string
	RedirectURL string
	Manifest    manifestInput
	ExpiresAt   time.Time
}

type manifestInput struct {
	Name                  string
	URL                   string
	HookURL               string
	HookActive            bool
	RedirectURL           string
	CallbackURLs          []string
	Public                bool
	RequestOAuthOnInstall bool
	Permissions           map[string]string
	Events                []string
}

var knownManifestPermissions = map[string]bool{
	"checks":                      true,
	"pull_requests":               true,
	"contents":                    true,
	"members":                     true,
	"administration":              true,
	"organization_administration": true,
	"organization_rulesets":       true,
	"merge_queues":                true,
	"metadata":                    true,
	"repository_hooks":            true,
	"organization_hooks":          true,
}

var knownManifestEvents = map[string]bool{
	"push":                   true,
	"pull_request":           true,
	"pull_request_review":    true,
	"check_run":              true,
	"repository_ruleset":     true,
	"merge_group":            true,
	"pull_request_target":    true,
	"workflow_run":           true,
	"workflow_job":           true,
	"branch_protection_rule": true,
	"create":                 true,
	"delete":                 true,
}

func isManifestNewPath(path string) bool {
	if !strings.HasPrefix(path, "/organizations/") || !strings.HasSuffix(path, "/settings/apps/new") {
		return false
	}
	org := strings.TrimSuffix(strings.TrimPrefix(path, "/organizations/"), "/settings/apps/new")
	return org != "" && !strings.Contains(org, "/")
}

func isAppInstallNewPath(path string) bool {
	if !strings.HasPrefix(path, "/apps/") || !strings.HasSuffix(path, "/installations/new") {
		return false
	}
	slug := strings.TrimSuffix(strings.TrimPrefix(path, "/apps/"), "/installations/new")
	return slug != "" && !strings.Contains(slug, "/")
}

func isInstallationPagePath(path string) bool {
	if !strings.HasPrefix(path, "/settings/installations/") {
		return false
	}
	id := strings.TrimPrefix(path, "/settings/installations/")
	return id != "" && !strings.Contains(id, "/")
}

var manifestPageTemplate = template.Must(template.New("manifest-new").Parse(`<!DOCTYPE html>
<html>
<head><meta charset="utf-8"><title>Create a GitHub App from a manifest</title></head>
<body>
<h1>Create a GitHub App from a manifest</h1>
<p>Organization: {{.Org}}</p>
<form method="post" action="{{.Action}}">
<input type="hidden" name="state" value="{{.State}}">
<label>Manifest JSON <textarea name="manifest" rows="8" cols="80">{{.Manifest}}</textarea></label>
<button type="submit">Create GitHub App</button>
</form>
</body>
</html>
`))

var installPageTemplate = template.Must(template.New("install-new").Parse(`<!DOCTYPE html>
<html>
<head><meta charset="utf-8"><title>Install ghfake App</title></head>
<body>
<h1>Install {{.Slug}}</h1>
<form method="post" action="{{.Action}}">
<label>Account <input type="text" name="account" value="{{.DefaultAccount}}"></label>
<label>Repositories (comma separated; empty installs all) <input type="text" name="repos" value=""></label>
<button type="submit">Install</button>
</form>
</body>
</html>
`))

var installDoneTemplate = template.Must(template.New("install-done").Parse(`<!DOCTYPE html>
<html>
<head><meta charset="utf-8"><title>Installed</title></head>
<body>
<h1>App installed</h1>
<p>Installation {{.ID}} on {{.Account}}.</p>
</body>
</html>
`))

func writeManifestHTMLPage(w http.ResponseWriter, status int, body string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.WriteHeader(status)
	_, _ = w.Write([]byte(body))
}

func writeManifestErrorPage(w http.ResponseWriter, status int, message string) {
	writeManifestHTMLPage(w, status, "<!DOCTYPE html><html><head><meta charset=\"utf-8\"><title>ghfake error</title></head><body><h1>Error</h1><p>"+template.HTMLEscapeString(message)+"</p></body></html>")
}

// handleManifestNew serves the manifest registration page and accepts the
// browser form POST that creates a pending manifest and redirects back to the
// manifest's loopback redirect_url with a one-time code and state.
func (f *Fake) handleManifestNew(w http.ResponseWriter, r *http.Request) {
	org := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/organizations/"), "/settings/apps/new")
	f.mu.Lock()
	o := f.orgLocked(org)
	f.mu.Unlock()
	if o == nil {
		writeManifestErrorPage(w, http.StatusNotFound, "Organization not found.")
		return
	}
	stateValues := r.URL.Query()["state"]
	if len(stateValues) != 1 || stateValues[0] == "" || len(stateValues[0]) > oauthMaxStateLen || containsControlChar(stateValues[0]) {
		writeManifestErrorPage(w, http.StatusBadRequest, "Invalid state parameter.")
		return
	}
	state := stateValues[0]
	switch r.Method {
	case http.MethodGet:
		action := r.URL.Path + "?state=" + url.QueryEscape(state)
		// The form posts to ghfake and ghfake answers with a 302 to the
		// manifest's validated loopback redirect_url (unknown until the form is
		// submitted). Browsers enforce form-action on form-submission redirects
		// too, so allow loopback origins on any port. CSP host-sources have no
		// IPv6 literal form in Chromium, so ::1 callbacks are not listed.
		w.Header().Set("Content-Security-Policy", "default-src 'none'; form-action 'self' http://127.0.0.1:* http://localhost:* https://127.0.0.1:* https://localhost:*")
		writeManifestHTMLPage(w, http.StatusOK, renderTemplate(manifestPageTemplate, struct {
			Org      string
			Action   string
			State    string
			Manifest string
		}{Org: o.Login, Action: action, State: state}))
		return
	case http.MethodPost:
		f.handleManifestPost(w, r, o.Login, state)
		return
	default:
		writeManifestErrorPage(w, http.StatusMethodNotAllowed, "Method not allowed.")
	}
}

func (f *Fake) handleManifestPost(w http.ResponseWriter, r *http.Request, org, state string) {
	if !strings.HasPrefix(strings.ToLower(r.Header.Get("Content-Type")), "application/x-www-form-urlencoded") {
		writeManifestErrorPage(w, http.StatusUnsupportedMediaType, "Expected a form submission.")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, manifestMaxBody)
	if err := r.ParseForm(); err != nil {
		writeManifestErrorPage(w, http.StatusBadRequest, "Invalid form body.")
		return
	}
	// The query state was validated above and is authoritative. The manifest
	// page also renders a hidden state field; when the form supplies it, it
	// must be exactly one matching value. Forms without the hidden field (for
	// example the CLI loopback form posting only the manifest) remain valid.
	if formStates, ok := r.PostForm["state"]; ok {
		if len(formStates) != 1 || !constantTimeEqual(formStates[0], state) {
			writeManifestErrorPage(w, http.StatusBadRequest, "Invalid state parameter.")
			return
		}
	}
	rawManifest := r.PostForm.Get("manifest")
	if rawManifest == "" || len(rawManifest) > 64<<10 {
		writeManifestErrorPage(w, http.StatusBadRequest, "Missing or oversized manifest.")
		return
	}
	in, err := parseManifestInput(rawManifest)
	if err != nil {
		writeManifestErrorPage(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	now := f.nowFunc()
	var code string
	for attempts := 0; attempts < 5; attempts++ {
		candidate, err := randomBase62(40)
		if err != nil {
			writeManifestErrorPage(w, http.StatusInternalServerError, "Could not create manifest code.")
			return
		}
		f.manifestMu.Lock()
		f.sweepManifestLocked(now)
		if _, exists := f.manifestPending[candidate]; !exists {
			f.manifestPending[candidate] = &manifestPending{
				Org:         org,
				State:       state,
				RedirectURL: in.RedirectURL,
				Manifest:    in,
				ExpiresAt:   now.Add(manifestCodeTTL),
			}
			code = candidate
			f.manifestMu.Unlock()
			break
		}
		f.manifestMu.Unlock()
	}
	if code == "" {
		writeManifestErrorPage(w, http.StatusInternalServerError, "Could not create manifest code.")
		return
	}
	redirect, err := url.Parse(in.RedirectURL)
	if err != nil {
		writeManifestErrorPage(w, http.StatusUnprocessableEntity, "Invalid redirect_url.")
		return
	}
	q := redirect.Query()
	q.Set("code", code)
	q.Set("state", state)
	redirect.RawQuery = q.Encode()
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Location", redirect.String())
	w.WriteHeader(http.StatusFound)
}

func (f *Fake) sweepManifestLocked(now time.Time) {
	for code, pending := range f.manifestPending {
		if !pending.ExpiresAt.After(now) {
			delete(f.manifestPending, code)
		}
	}
}

func parseManifestInput(raw string) (manifestInput, error) {
	var body struct {
		Name           string `json:"name"`
		URL            string `json:"url"`
		HookAttributes *struct {
			URL    string `json:"url"`
			Active *bool  `json:"active"`
		} `json:"hook_attributes"`
		RedirectURL           string            `json:"redirect_url"`
		CallbackURLs          []string          `json:"callback_urls"`
		Public                *bool             `json:"public"`
		RequestOAuthOnInstall *bool             `json:"request_oauth_on_install"`
		DefaultPermissions    map[string]string `json:"default_permissions"`
		DefaultEvents         []string          `json:"default_events"`
	}
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&body); err != nil {
		return manifestInput{}, errors.New("Manifest is not valid JSON for a GitHub App manifest.")
	}
	var trailing struct{}
	if err := dec.Decode(&trailing); err != io.EOF {
		return manifestInput{}, errors.New("Manifest has trailing data.")
	}
	if strings.TrimSpace(body.Name) == "" || len(body.Name) > 100 || containsControlChar(body.Name) {
		return manifestInput{}, errors.New("Manifest name is invalid.")
	}
	if !validManifestURL(body.URL) {
		return manifestInput{}, errors.New("Manifest url is invalid.")
	}
	hookURL := ""
	active := true
	if body.HookAttributes != nil {
		if !validLoopbackHTTPURL(body.HookAttributes.URL) {
			return manifestInput{}, errors.New("Manifest hook_attributes.url is invalid.")
		}
		hookURL = body.HookAttributes.URL
		if body.HookAttributes.Active != nil {
			active = *body.HookAttributes.Active
		}
		if !active {
			return manifestInput{}, errors.New("Manifest hook_attributes.active must be true.")
		}
	}
	if !validLoopbackHTTPURL(body.RedirectURL) {
		return manifestInput{}, errors.New("Manifest redirect_url must be a loopback http(s) URL.")
	}
	if len(body.CallbackURLs) > manifestMaxCallbacks {
		return manifestInput{}, errors.New("Manifest callback_urls is invalid.")
	}
	for _, cb := range body.CallbackURLs {
		if err := validateOAuthCallbackURL(cb); err != nil {
			return manifestInput{}, errors.New("Manifest callback_urls is invalid.")
		}
	}
	if body.Public != nil && *body.Public {
		return manifestInput{}, errors.New("Public Apps are not supported by ghfake.")
	}
	if body.RequestOAuthOnInstall != nil && *body.RequestOAuthOnInstall {
		return manifestInput{}, errors.New("request_oauth_on_install is not supported by ghfake.")
	}
	if len(body.DefaultPermissions) == 0 || len(body.DefaultPermissions) > manifestMaxPerms {
		return manifestInput{}, errors.New("Manifest default_permissions is invalid.")
	}
	perms := map[string]string{}
	for k, v := range body.DefaultPermissions {
		v = lower(v)
		if !knownManifestPermissions[k] || permissionRank(v) == 0 || permissionRank(v) > 3 {
			return manifestInput{}, errors.New("Manifest default_permissions is invalid.")
		}
		perms[k] = v
	}
	if len(body.DefaultEvents) > manifestMaxEvents {
		return manifestInput{}, errors.New("Manifest default_events is invalid.")
	}
	seenEvents := map[string]bool{}
	for _, e := range body.DefaultEvents {
		if !knownManifestEvents[e] || seenEvents[e] {
			return manifestInput{}, errors.New("Manifest default_events is invalid.")
		}
		seenEvents[e] = true
	}
	return manifestInput{
		Name:                  body.Name,
		URL:                   body.URL,
		HookURL:               hookURL,
		HookActive:            active,
		RedirectURL:           body.RedirectURL,
		CallbackURLs:          append([]string{}, body.CallbackURLs...),
		Public:                body.Public != nil && *body.Public,
		RequestOAuthOnInstall: body.RequestOAuthOnInstall != nil && *body.RequestOAuthOnInstall,
		Permissions:           perms,
		Events:                append([]string{}, body.DefaultEvents...),
	}, nil
}

// validManifestURL checks the manifest's required homepage/app URL. The gate
// sends its public origin; ghfake accepts any absolute http(s) URL without
// userinfo, fragment or control characters.
func validManifestURL(raw string) bool {
	if raw == "" || len(raw) > manifestMaxURL || containsControlChar(raw) || strings.TrimSpace(raw) != raw {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.Hostname() == "" {
		return false
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return false
	}
	if u.User != nil || u.Fragment != "" || u.Opaque != "" {
		return false
	}
	return true
}

func validLoopbackHTTPURL(raw string) bool {
	if raw == "" || len(raw) > manifestMaxURL || containsControlChar(raw) || strings.TrimSpace(raw) != raw {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.Hostname() == "" {
		return false
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return false
	}
	if u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.Opaque != "" {
		return false
	}
	host := strings.ToLower(u.Hostname())
	if host == "localhost" {
		return true
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.IsLoopback()
	}
	return false
}

// handleCreateFromManifest exchanges a one-time manifest code for the App.
// The route is unauthenticated; the code is consumed on the first conversion
// attempt and the response carries the private key and secrets exactly once.
func (f *Fake) handleCreateFromManifest(rc *reqCtx) *apiError {
	code := rc.params["code"]
	if code == "" || len(code) > 256 || containsControlChar(code) || strings.ContainsAny(code, "/?#%") {
		return refusalNotFound
	}
	now := f.nowFunc()
	f.manifestMu.Lock()
	f.sweepManifestLocked(now)
	pending := f.manifestPending[code]
	delete(f.manifestPending, code)
	f.manifestMu.Unlock()
	if pending == nil {
		return refusalNotFound
	}

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return newAPIError(http.StatusInternalServerError, "Internal error")
	}
	privatePEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	pubDER, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		clear(privatePEM)
		return newAPIError(http.StatusInternalServerError, "Internal error")
	}
	publicPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER})
	clientSecret, err := randomBase62(40)
	if err != nil {
		clear(privatePEM)
		return newAPIError(http.StatusInternalServerError, "Internal error")
	}
	var webhookSecret string
	if pending.Manifest.HookURL != "" {
		webhookRaw := make([]byte, 20)
		if _, err := rand.Read(webhookRaw); err != nil {
			clear(privatePEM)
			return newAPIError(http.StatusInternalServerError, "Internal error")
		}
		webhookSecret = hex.EncodeToString(webhookRaw)
		clear(webhookRaw)
	}
	clientRaw := make([]byte, 8)
	if _, err := rand.Read(clientRaw); err != nil {
		clear(privatePEM)
		return newAPIError(http.StatusInternalServerError, "Internal error")
	}
	clientID := "Iv1." + hex.EncodeToString(clientRaw)

	f.mu.Lock()
	if f.orgLocked(pending.Org) == nil {
		f.mu.Unlock()
		clear(privatePEM)
		return refusalNotFound
	}
	id := f.store.state.nextID("app")
	slug := fmt.Sprintf("ghfake-app-%d", id)
	app := &App{
		ID:               id,
		Slug:             slug,
		Name:             pending.Manifest.Name,
		ExternalURL:      pending.Manifest.URL,
		ClientID:         clientID,
		ClientSecretHash: hashToken(clientSecret),
		CallbackURLs:     append([]string{}, pending.Manifest.CallbackURLs...),
		PublicKeyPEM:     string(publicPEM),
		Permissions:      copyPermissions(pending.Manifest.Permissions),
		Events:           append([]string{}, pending.Manifest.Events...),
		CreatedAt:        now,
		UpdatedAt:        now,
	}
	f.store.state.Apps[id] = app
	if pending.Manifest.HookURL != "" {
		f.store.state.AppHookConfig[id] = &AppHookConfig{
			AppID:            id,
			URL:              pending.Manifest.HookURL,
			ContentType:      "json",
			InsecureSSL:      "0",
			SecretConfigured: true,
			UpdatedAt:        now,
		}
		f.appSecrets[id] = webhookSecret
	}
	if err := f.persistLocked(); err != nil {
		delete(f.store.state.Apps, id)
		delete(f.store.state.AppHookConfig, id)
		delete(f.appSecrets, id)
		f.mu.Unlock()
		clear(privatePEM)
		return newAPIError(http.StatusInternalServerError, "Internal error")
	}
	appCopy := copyApp(app)
	f.mu.Unlock()

	out := f.integrationJSON(appCopy, rc.base)
	out["client_secret"] = clientSecret
	if webhookSecret != "" {
		out["webhook_secret"] = webhookSecret
	} else {
		out["webhook_secret"] = nil
	}
	out["pem"] = string(privatePEM)
	clear(privatePEM)
	writeJSON(rc.w, http.StatusCreated, out)
	return nil
}

func (f *Fake) handleAppInstallNew(w http.ResponseWriter, r *http.Request) {
	slug := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/apps/"), "/installations/new")
	f.mu.Lock()
	var app *App
	for _, a := range f.store.state.Apps {
		if a.Slug == slug {
			app = copyApp(a)
			break
		}
	}
	var orgs []string
	for _, o := range f.store.state.Orgs {
		orgs = append(orgs, o.Login)
	}
	f.mu.Unlock()
	if app == nil {
		writeManifestErrorPage(w, http.StatusNotFound, "App not found.")
		return
	}
	sort.Strings(orgs)
	if r.Method == http.MethodGet {
		action := r.URL.Path
		defaultAccount := ""
		if len(orgs) > 0 {
			defaultAccount = orgs[0]
		}
		writeManifestHTMLPage(w, http.StatusOK, renderTemplate(installPageTemplate, struct {
			Slug           string
			Action         string
			DefaultAccount string
		}{Slug: app.Slug, Action: action, DefaultAccount: defaultAccount}))
		return
	}
	if r.Method != http.MethodPost {
		writeManifestErrorPage(w, http.StatusMethodNotAllowed, "Method not allowed.")
		return
	}
	if !strings.HasPrefix(strings.ToLower(r.Header.Get("Content-Type")), "application/x-www-form-urlencoded") {
		writeManifestErrorPage(w, http.StatusUnsupportedMediaType, "Expected a form submission.")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, manifestMaxBody)
	if err := r.ParseForm(); err != nil {
		writeManifestErrorPage(w, http.StatusBadRequest, "Invalid form body.")
		return
	}
	account := strings.TrimSpace(r.PostForm.Get("account"))
	if account == "" || containsControlChar(account) {
		writeManifestErrorPage(w, http.StatusBadRequest, "Account is required.")
		return
	}
	var repos []string
	reposSet := false
	for _, raw := range r.PostForm["repos"] {
		if raw != "" {
			reposSet = true
		}
		for _, part := range strings.Split(raw, ",") {
			part = strings.TrimSpace(part)
			if part != "" {
				repos = append(repos, part)
			}
		}
	}
	if repos == nil && reposSet {
		repos = []string{}
	}
	if !reposSet {
		repos = nil
	}
	inst, err := f.Install(app.ID, account, repos, nil)
	if err != nil {
		writeManifestErrorPage(w, http.StatusUnprocessableEntity, "Installation failed.")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Location", "/settings/installations/"+strconv.FormatInt(inst.ID, 10))
	w.WriteHeader(http.StatusFound)
}

func (f *Fake) handleInstallationPage(w http.ResponseWriter, r *http.Request) {
	idStr := strings.TrimPrefix(r.URL.Path, "/settings/installations/")
	id, err := strconv.ParseInt(idStr, 10, 64)
	if err != nil || id <= 0 {
		writeManifestErrorPage(w, http.StatusNotFound, "Installation not found.")
		return
	}
	f.mu.Lock()
	inst := f.store.state.Installations[id]
	var cp *Installation
	if inst != nil {
		cp = copyInstallation(inst)
	}
	f.mu.Unlock()
	if cp == nil {
		writeManifestErrorPage(w, http.StatusNotFound, "Installation not found.")
		return
	}
	writeManifestHTMLPage(w, http.StatusOK, renderTemplate(installDoneTemplate, struct {
		ID      int64
		Account string
	}{ID: cp.ID, Account: cp.Account}))
}

func renderTemplate(t *template.Template, data any) string {
	var b strings.Builder
	if err := t.Execute(&b, data); err != nil {
		return ""
	}
	return b.String()
}

// AppBySlug returns a copy of the App registered with slug. Tests use it to
// drive the installation page for an App created through the manifest flow.
func (f *Fake) AppBySlug(slug string) (*App, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, app := range f.store.state.Apps {
		if app.Slug == slug {
			return copyApp(app), nil
		}
	}
	return nil, fmt.Errorf("ghfake: unknown app slug %s", slug)
}
