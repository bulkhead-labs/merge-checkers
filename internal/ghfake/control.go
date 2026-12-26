package ghfake

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
)

func copyApp(a *App) *App {
	if a == nil {
		return nil
	}
	c := *a
	c.Permissions = copyPermissions(a.Permissions)
	if a.Events != nil {
		c.Events = append([]string{}, a.Events...)
	} else {
		c.Events = nil
	}
	if a.CallbackURLs != nil {
		c.CallbackURLs = append([]string{}, a.CallbackURLs...)
	} else {
		c.CallbackURLs = nil
	}
	c.ClientSecretHash = ""
	return &c
}

func copyInstallation(in *Installation) *Installation {
	if in == nil {
		return nil
	}
	c := *in
	c.Permissions = copyPermissions(in.Permissions)
	c.Repos = append([]string(nil), in.Repos...)
	return &c
}

func copyRepo(r *Repo) *Repo {
	if r == nil {
		return nil
	}
	c := *r
	if r.PushedAt != nil {
		t := *r.PushedAt
		c.PushedAt = &t
	}
	return &c
}

// CreateOrg creates an organization. It is one of the Go control methods the
// HTTP control surface maps onto.
func (f *Fake) CreateOrg(login string) (*Org, error) {
	if err := validateOwnerOrRepoName("org", login); err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.orgLocked(login) != nil {
		return nil, fmt.Errorf("ghfake: org %s already exists", login)
	}
	now := f.nowFunc()
	o := &Org{ID: f.store.state.nextID("org"), Login: login, Name: login, Plan: "team", CreatedAt: now, UpdatedAt: now}
	f.store.state.Orgs[lower(login)] = o
	if f.store.state.OrgRoles[lower(login)] == nil {
		f.store.state.OrgRoles[lower(login)] = map[string]string{}
	}
	if err := f.persistLocked(); err != nil {
		return nil, err
	}
	c := *o
	return &c, nil
}

// SetOrgPlan sets an organization's plan ("free", "team" or "enterprise").
// Existing tests default to the permissive Team plan.
func (f *Fake) SetOrgPlan(login, plan string) error {
	plan = lower(plan)
	switch plan {
	case "free", "team", "enterprise":
	default:
		return fmt.Errorf("ghfake: unknown plan %q", plan)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	o := f.orgLocked(login)
	if o == nil {
		return fmt.Errorf("ghfake: unknown org %s", login)
	}
	o.Plan = plan
	o.UpdatedAt = f.nowFunc()
	return f.persistLocked()
}

// SetBranchProtection seeds legacy branch protection for doctor tests. GET is
// implemented; PUT/DELETE remain 501 stubs.
func (f *Fake) SetBranchProtection(owner, name, branch string, bp BranchProtection) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	repo := f.repoByOwnerNameLocked(owner, name)
	if repo == nil {
		return fmt.Errorf("ghfake: unknown repo %s/%s", owner, name)
	}
	if err := validateBranchName(branch); err != nil {
		return fmt.Errorf("ghfake: invalid branch %q", branch)
	}
	bp.Repo = repoKey(repo.Owner, repo.Name)
	bp.Branch = branch
	cp := copyBranchProtection(&bp)
	f.store.state.BranchProtections[branchProtectionKey(repo.Owner, repo.Name, branch)] = &cp
	return f.persistLocked()
}

func branchProtectionKey(owner, name, branch string) string {
	return owner + "/" + name + "@" + branch
}

func copyBranchProtection(bp *BranchProtection) BranchProtection {
	if bp == nil {
		return BranchProtection{}
	}
	c := *bp
	c.RequiredStatusChecks = make([]RequiredStatusCheck, len(bp.RequiredStatusChecks))
	for i, ch := range bp.RequiredStatusChecks {
		c.RequiredStatusChecks[i] = ch
		if ch.IntegrationID != nil {
			v := *ch.IntegrationID
			c.RequiredStatusChecks[i].IntegrationID = &v
		}
	}
	c.Contexts = append([]string(nil), bp.Contexts...)
	c.BypassUsers = append([]string(nil), bp.BypassUsers...)
	if bp.EnforceAdmins != nil {
		v := *bp.EnforceAdmins
		c.EnforceAdmins = &v
	}
	return c
}

func (f *Fake) CreateUser(login string) (*User, error) {
	if err := validateOwnerOrRepoName("user", login); err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.userLocked(login) != nil {
		return nil, fmt.Errorf("ghfake: user %s already exists", login)
	}
	now := f.nowFunc()
	u := &User{ID: f.store.state.nextID("user"), Login: login, Name: login, CreatedAt: now, UpdatedAt: now}
	f.store.state.Users[lower(login)] = u
	if err := f.persistLocked(); err != nil {
		return nil, err
	}
	c := *u
	return &c, nil
}

func (f *Fake) IssueUserToken(login string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.issueUserTokenLocked(login)
}

func (f *Fake) SetRole(login, org, repo, role string) error {
	role = lower(role)
	switch role {
	case "owner", "admin", "write", "read":
	default:
		return fmt.Errorf("ghfake: unknown role %q", role)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.userLocked(login) == nil {
		return fmt.Errorf("ghfake: unknown user %s", login)
	}
	if repo == "" {
		if f.orgLocked(org) == nil {
			return fmt.Errorf("ghfake: unknown org %s", org)
		}
		m := f.store.state.OrgRoles[lower(org)]
		if m == nil {
			m = map[string]string{}
			f.store.state.OrgRoles[lower(org)] = m
		}
		m[lower(login)] = role
		return f.persistLocked()
	}
	r := f.repoByOwnerNameLocked(org, repo)
	if r == nil {
		// Allow callers to pass the full "owner/repo" in repo with org empty or matching.
		if org == "" && strings.Contains(repo, "/") {
			parts := strings.SplitN(repo, "/", 2)
			r = f.repoByOwnerNameLocked(parts[0], parts[1])
			if r != nil {
				org = r.Owner
				repo = r.Name
			}
		}
	}
	if r == nil {
		return fmt.Errorf("ghfake: unknown repo %s/%s", org, repo)
	}
	if org != "" && !strings.EqualFold(org, r.Owner) {
		return fmt.Errorf("ghfake: repo %s/%s is not in org %s", org, repo, org)
	}
	key := repoKey(r.Owner, r.Name)
	m := f.store.state.RepoRoles[key]
	if m == nil {
		m = map[string]string{}
		f.store.state.RepoRoles[key] = m
	}
	m[lower(login)] = role
	return f.persistLocked()
}

// DismissReview marks a submitted APPROVED or CHANGES_REQUESTED pull review
// as DISMISSED, as GitHub does when a review is dismissed. GitHub no longer
// reports the review's prior state after dismissal.
func (f *Fake) DismissReview(owner, name string, number int, reviewID int64) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	repo := f.repoByOwnerNameLocked(owner, name)
	if repo == nil {
		return fmt.Errorf("ghfake: unknown repo %s/%s", owner, name)
	}
	rk := repoKey(repo.Owner, repo.Name)
	if f.store.state.PullRequests[prKey(rk, number)] == nil {
		return fmt.Errorf("ghfake: unknown pull %s/%s#%d", owner, name, number)
	}
	for _, r := range f.store.state.Reviews[prKey(rk, number)] {
		if r.ID != reviewID {
			continue
		}
		if r.State != "APPROVED" && r.State != "CHANGES_REQUESTED" {
			return fmt.Errorf("ghfake: review %d in state %s cannot be dismissed", reviewID, r.State)
		}
		r.State = "DISMISSED"
		return f.persistLocked()
	}
	return fmt.Errorf("ghfake: unknown review %d", reviewID)
}

func (f *Fake) RegisterApp(publicKeyPEM []byte, permissions map[string]string) (*App, error) {
	return f.RegisterAppWithEvents(publicKeyPEM, permissions, nil)
}

// RegisterAppWithEvents registers an App with an optional explicit event
// subscription list. nil uses the default M1 events.
func (f *Fake) RegisterAppWithEvents(publicKeyPEM []byte, permissions map[string]string, events []string) (*App, error) {
	if _, err := parseRSAPublicKey(string(publicKeyPEM)); err != nil {
		return nil, fmt.Errorf("ghfake: invalid RSA public key: %w", err)
	}
	perms := map[string]string{}
	for k, v := range permissions {
		v = lower(v)
		if permissionRank(v) < 1 || permissionRank(v) > 2 {
			return nil, fmt.Errorf("ghfake: invalid permission %s=%s", k, v)
		}
		perms[k] = v
	}
	perms = copyPermissions(perms)
	f.mu.Lock()
	defer f.mu.Unlock()
	now := f.nowFunc()
	id := f.store.state.nextID("app")
	clientRaw := make([]byte, 8)
	_, _ = rand.Read(clientRaw)
	slug := fmt.Sprintf("ghfake-app-%d", id)
	app := &App{
		ID:           id,
		Slug:         slug,
		Name:         slug,
		ClientID:     "Iv1." + hex.EncodeToString(clientRaw),
		PublicKeyPEM: string(publicKeyPEM),
		Permissions:  perms,
		Events: func() []string {
			if events != nil {
				return append([]string(nil), events...)
			}
			return []string{"push", "pull_request", "pull_request_review", "check_run", "repository_ruleset"}
		}(),
		CreatedAt: now,
		UpdatedAt: now,
	}
	f.store.state.Apps[id] = app
	if err := f.persistLocked(); err != nil {
		return nil, err
	}
	return copyApp(app), nil
}

func (f *Fake) Install(appID int64, account string, repos []string, permissions map[string]string) (*Installation, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	app := f.store.state.Apps[appID]
	if app == nil {
		return nil, fmt.Errorf("ghfake: unknown app %d", appID)
	}
	accountType := ""
	var accountID int64
	if o := f.orgLocked(account); o != nil {
		accountType = "Organization"
		accountID = o.ID
	} else if u := f.userLocked(account); u != nil {
		accountType = "User"
		accountID = u.ID
	} else {
		return nil, fmt.Errorf("ghfake: unknown account %s", account)
	}
	_ = accountID
	var perms map[string]string
	if len(permissions) == 0 {
		perms = copyPermissions(app.Permissions)
	} else {
		perms = map[string]string{}
		for k, v := range permissions {
			v = lower(v)
			if permissionRank(v) == 0 {
				return nil, fmt.Errorf("ghfake: invalid permission %s=%s", k, v)
			}
			have, ok := app.Permissions[k]
			if !ok || permissionRank(have) < permissionRank(v) {
				return nil, fmt.Errorf("ghfake: app lacks permission %s=%s", k, v)
			}
			perms[k] = v
		}
		perms = copyPermissions(perms)
	}
	selection := "all"
	var repoList []string
	if repos != nil {
		selection = "selected"
		seen := map[string]bool{}
		for _, full := range repos {
			owner, name := account, full
			if strings.Contains(full, "/") {
				parts := strings.SplitN(full, "/", 2)
				owner, name = parts[0], parts[1]
			}
			r := f.repoByOwnerNameLocked(owner, name)
			if r == nil || lower(r.Owner) != lower(account) {
				return nil, fmt.Errorf("ghfake: repo %s is not in account %s", full, account)
			}
			key := r.Owner + "/" + r.Name
			if !seen[strings.ToLower(key)] {
				seen[strings.ToLower(key)] = true
				repoList = append(repoList, key)
			}
		}
		sort.Strings(repoList)
	}
	now := f.nowFunc()
	inst := &Installation{
		ID:                  f.store.state.nextID("installation"),
		AppID:               appID,
		Account:             account,
		AccountType:         accountType,
		RepositorySelection: selection,
		Repos:               repoList,
		Permissions:         perms,
		CreatedAt:           now,
		UpdatedAt:           now,
	}
	f.store.state.Installations[inst.ID] = inst
	if err := f.persistLocked(); err != nil {
		return nil, err
	}
	return copyInstallation(inst), nil
}

func (f *Fake) SuspendInstallation(id int64) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	inst := f.store.state.Installations[id]
	if inst == nil {
		return fmt.Errorf("ghfake: unknown installation %d", id)
	}
	now := f.nowFunc()
	inst.Suspended = true
	inst.SuspendedAt = &now
	inst.UpdatedAt = now
	return f.persistLocked()
}

func (f *Fake) CreateRepo(owner, name string, private bool) (*Repo, error) {
	return f.createRepo(owner, name, private, "")
}

func (f *Fake) createRepo(owner, name string, private bool, description string) (*Repo, error) {
	if err := validateOwnerOrRepoName("owner", owner); err != nil {
		return nil, err
	}
	if err := validateOwnerOrRepoName("repo", name); err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	r, apiErr := f.createRepoLocked(owner, name, private, description)
	if apiErr != nil {
		return nil, errors.New(apiErr.Message)
	}
	return copyRepo(r), nil
}

func (f *Fake) createRepoLocked(owner, name string, private bool, description string) (*Repo, *apiError) {
	if f.orgLocked(owner) == nil && f.userLocked(owner) == nil {
		return nil, validationError("Owner does not exist", apiErrorItem{Resource: "Repository", Field: "owner", Code: "custom"})
	}
	if f.repoByOwnerNameLocked(owner, name) != nil {
		return nil, validationError("name already exists on this account",
			apiErrorItem{Resource: "Repository", Field: "name", Code: "custom"})
	}
	dir := f.store.repoDir(owner, name)
	if err := f.git.initBareRepo(dir); err != nil {
		return nil, newAPIError(http.StatusInternalServerError, "Internal error")
	}
	now := f.nowFunc()
	canonicalOwner := owner
	if o := f.orgLocked(owner); o != nil {
		canonicalOwner = o.Login
	} else if u := f.userLocked(owner); u != nil {
		canonicalOwner = u.Login
	}
	repo := &Repo{
		ID:            f.store.state.nextID("repo"),
		Owner:         canonicalOwner,
		Name:          name,
		Private:       private,
		Description:   description,
		DefaultBranch: defaultBranch,
		CreatedAt:     now,
		UpdatedAt:     now,
	}
	f.store.state.Repos[repoKey(canonicalOwner, name)] = repo
	if err := f.persistLocked(); err != nil {
		return nil, newAPIError(http.StatusInternalServerError, "Internal error")
	}
	return repo, nil
}

// SetAppHookConfig sets an App's webhook configuration and secret in memory.
// It is the fake-only control path mc dev uses on every start; the secret is
// never persisted to state.json.
func (f *Fake) SetAppHookConfig(appID int64, hookURL, secret string) (*AppHookConfig, error) {
	if !validLoopbackURL(hookURL) {
		return nil, errors.New("ghfake: app hook url must be a loopback http(s) URL")
	}
	if secret == "" {
		return nil, errors.New("ghfake: app hook secret is required")
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.store.state.Apps[appID] == nil {
		return nil, fmt.Errorf("ghfake: unknown app %d", appID)
	}
	now := f.nowFunc()
	cfg := &AppHookConfig{AppID: appID, ContentType: "json", InsecureSSL: "0"}
	if existing := f.store.state.AppHookConfig[appID]; existing != nil {
		c := *existing
		cfg = &c
	}
	cfg.URL = hookURL
	cfg.ContentType = "json"
	cfg.InsecureSSL = "0"
	cfg.SecretConfigured = true
	cfg.UpdatedAt = now
	f.appSecrets[appID] = secret
	f.store.state.AppHookConfig[appID] = cfg
	if err := f.persistLocked(); err != nil {
		delete(f.appSecrets, appID)
		return nil, err
	}
	cp := *cfg
	return &cp, nil
}

// ConfigureOAuth sets an App's OAuth callback URLs and rotates its client
// secret. It returns the App's existing client ID and the new secret once;
// state.json keeps only the SHA-256 hash of the secret and the callback URLs.
// Each call invalidates the previous secret.
func (f *Fake) ConfigureOAuth(appID int64, callbackURLs []string) (string, string, error) {
	if len(callbackURLs) > oauthMaxCallbacks {
		return "", "", fmt.Errorf("ghfake: at most %d callback URLs are allowed", oauthMaxCallbacks)
	}
	callbacks := make([]string, 0, len(callbackURLs))
	for _, cb := range callbackURLs {
		if err := validateOAuthCallbackURL(cb); err != nil {
			return "", "", err
		}
		callbacks = append(callbacks, cb)
	}
	secret, err := randomBase62(40)
	if err != nil {
		return "", "", err
	}
	hash := hashToken(secret)
	f.mu.Lock()
	defer f.mu.Unlock()
	app := f.store.state.Apps[appID]
	if app == nil {
		return "", "", fmt.Errorf("ghfake: unknown app %d", appID)
	}
	oldHash, oldCallbacks, oldUpdated := app.ClientSecretHash, app.CallbackURLs, app.UpdatedAt
	app.ClientSecretHash = hash
	app.CallbackURLs = callbacks
	app.UpdatedAt = f.nowFunc()
	if err := f.persistLocked(); err != nil {
		app.ClientSecretHash, app.CallbackURLs, app.UpdatedAt = oldHash, oldCallbacks, oldUpdated
		return "", "", err
	}
	return app.ClientID, secret, nil
}

// SetAppDeviceFlow switches an App's OAuth device flow setting on or off. It
// is persisted in state.json (not secret) so restarts keep the setting.
func (f *Fake) SetAppDeviceFlow(appID int64, enabled bool) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	app := f.store.state.Apps[appID]
	if app == nil {
		return fmt.Errorf("ghfake: unknown app %d", appID)
	}
	old, oldUpdated := app.DeviceFlowEnabled, app.UpdatedAt
	app.DeviceFlowEnabled = enabled
	app.UpdatedAt = f.nowFunc()
	if err := f.persistLocked(); err != nil {
		app.DeviceFlowEnabled, app.UpdatedAt = old, oldUpdated
		return err
	}
	return nil
}

// ---- HTTP control surface ----

func (f *Fake) handleControlHTTP(w http.ResponseWriter, r *http.Request) {
	// The control token is required and compared in constant time. It is never
	// logged or stored.
	provided := strings.TrimSpace(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))
	provided = strings.TrimSpace(provided)
	if f.controlToken == "" || provided == "" || !constantTimeEqual(provided, f.controlToken) {
		w.Header().Set("WWW-Authenticate", "Bearer")
		writeControlError(w, http.StatusUnauthorized, "control token required")
		return
	}
	path := strings.TrimPrefix(r.URL.Path, "/_ghfake/v1")
	switch {
	case r.Method == http.MethodPost && path == "/orgs":
		var body struct {
			Login string `json:"login"`
		}
		if !decodeControlBody(w, r, &body) {
			return
		}
		o, err := f.CreateOrg(body.Login)
		if err != nil {
			writeControlError(w, http.StatusConflict, err.Error())
			return
		}
		writeJSON(w, http.StatusCreated, o)
	case r.Method == http.MethodPost && path == "/users":
		var body struct {
			Login string `json:"login"`
		}
		if !decodeControlBody(w, r, &body) {
			return
		}
		u, err := f.CreateUser(body.Login)
		if err != nil {
			writeControlError(w, http.StatusConflict, err.Error())
			return
		}
		writeJSON(w, http.StatusCreated, u)
	case r.Method == http.MethodPost && strings.HasPrefix(path, "/users/") && strings.HasSuffix(path, "/token"):
		login := strings.TrimSuffix(strings.TrimPrefix(path, "/users/"), "/token")
		login = strings.Trim(login, "/")
		token, err := f.IssueUserToken(login)
		if err != nil {
			writeControlError(w, http.StatusNotFound, err.Error())
			return
		}
		writeJSON(w, http.StatusCreated, map[string]any{"token": token})
	case r.Method == http.MethodPut && path == "/roles":
		var body struct {
			User string `json:"user"`
			Org  string `json:"org"`
			Repo string `json:"repo"`
			Role string `json:"role"`
		}
		if !decodeControlBody(w, r, &body) {
			return
		}
		if err := f.SetRole(body.User, body.Org, body.Repo, body.Role); err != nil {
			writeControlError(w, http.StatusUnprocessableEntity, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	case r.Method == http.MethodPost && path == "/apps":
		var body struct {
			PublicKey   string            `json:"public_key"`
			Permissions map[string]string `json:"permissions"`
			Events      *[]string         `json:"events"`
		}
		if !decodeControlBody(w, r, &body) {
			return
		}
		var events []string
		if body.Events != nil {
			events = *body.Events
			if events == nil {
				events = []string{}
			}
		}
		app, err := f.RegisterAppWithEvents([]byte(body.PublicKey), body.Permissions, events)
		if err != nil {
			writeControlError(w, http.StatusUnprocessableEntity, err.Error())
			return
		}
		writeJSON(w, http.StatusCreated, app)
	case r.Method == http.MethodPost && path == "/installations":
		var body struct {
			AppID       int64             `json:"app_id"`
			Account     string            `json:"account"`
			Repos       *[]string         `json:"repos"`
			Permissions map[string]string `json:"permissions"`
		}
		if !decodeControlBody(w, r, &body) {
			return
		}
		var repos []string
		if body.Repos != nil {
			repos = *body.Repos
			if repos == nil {
				repos = []string{}
			}
		}
		inst, err := f.Install(body.AppID, body.Account, repos, body.Permissions)
		if err != nil {
			writeControlError(w, http.StatusUnprocessableEntity, err.Error())
			return
		}
		writeJSON(w, http.StatusCreated, inst)
	case r.Method == http.MethodPost && strings.HasPrefix(path, "/installations/") && strings.HasSuffix(path, "/suspend"):
		idStr := strings.TrimSuffix(strings.TrimPrefix(path, "/installations/"), "/suspend")
		idStr = strings.Trim(idStr, "/")
		var id int64
		if _, err := fmt.Sscanf(idStr, "%d", &id); err != nil {
			writeControlError(w, http.StatusBadRequest, "invalid installation id")
			return
		}
		if err := f.SuspendInstallation(id); err != nil {
			writeControlError(w, http.StatusNotFound, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"suspended": true})
	case r.Method == http.MethodPut && strings.HasPrefix(path, "/orgs/") && strings.HasSuffix(path, "/plan"):
		login := strings.TrimSuffix(strings.TrimPrefix(path, "/orgs/"), "/plan")
		login = strings.Trim(login, "/")
		var body struct {
			Plan string `json:"plan"`
		}
		if !decodeControlBody(w, r, &body) {
			return
		}
		if err := f.SetOrgPlan(login, body.Plan); err != nil {
			status := http.StatusUnprocessableEntity
			if strings.Contains(err.Error(), "unknown org") {
				status = http.StatusNotFound
			}
			writeControlError(w, status, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "plan": lower(body.Plan)})
	case r.Method == http.MethodPost && path == "/webhooks/drop":
		var body map[string]any
		if !decodeControlBody(w, r, &body) {
			return
		}
		filter := parseDeliveryFilter(body)
		count := int(anyInt64(body["count"]))
		if count == 0 {
			count = int(anyInt64(body["n"]))
		}
		if count <= 0 {
			count = 1
		}
		staged := f.DropDeliveries(filter, count)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "staged": staged})
	case r.Method == http.MethodPost && path == "/repos":
		var body struct {
			Owner       string `json:"owner"`
			Name        string `json:"name"`
			Private     bool   `json:"private"`
			Description string `json:"description"`
		}
		if !decodeControlBody(w, r, &body) {
			return
		}
		repo, err := f.createRepo(body.Owner, body.Name, body.Private, body.Description)
		if err != nil {
			writeControlError(w, http.StatusUnprocessableEntity, err.Error())
			return
		}
		writeJSON(w, http.StatusCreated, repo)
	case r.Method == http.MethodPost && strings.HasPrefix(path, "/repos/") && strings.HasSuffix(path, "/rename"):
		raw := strings.TrimSuffix(strings.TrimPrefix(path, "/repos/"), "/rename")
		parts := strings.Split(raw, "/")
		if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
			writeControlError(w, http.StatusBadRequest, "repo must be owner/name")
			return
		}
		var body struct {
			Name string `json:"name"`
		}
		if !decodeControlBody(w, r, &body) {
			return
		}
		repo, err := f.RenameRepo(parts[0], parts[1], body.Name)
		if err != nil {
			status := http.StatusUnprocessableEntity
			if strings.Contains(err.Error(), "unknown repo") {
				status = http.StatusNotFound
			}
			writeControlError(w, status, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, repo)
	case r.Method == http.MethodPut && strings.HasPrefix(path, "/apps/") && strings.HasSuffix(path, "/oauth"):
		idStr := strings.TrimSuffix(strings.TrimPrefix(path, "/apps/"), "/oauth")
		idStr = strings.Trim(idStr, "/")
		var id int64
		if _, err := fmt.Sscanf(idStr, "%d", &id); err != nil || id <= 0 {
			writeControlError(w, http.StatusBadRequest, "invalid app id")
			return
		}
		var body struct {
			CallbackURLs []string `json:"callback_urls"`
		}
		if !decodeControlBody(w, r, &body) {
			return
		}
		clientID, clientSecret, err := f.ConfigureOAuth(id, body.CallbackURLs)
		if err != nil {
			status := http.StatusUnprocessableEntity
			if strings.Contains(err.Error(), "unknown app") {
				status = http.StatusNotFound
			}
			writeControlError(w, status, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"client_id":     clientID,
			"client_secret": clientSecret,
		})
	case r.Method == http.MethodPut && strings.HasPrefix(path, "/apps/") && strings.HasSuffix(path, "/device-flow"):
		idStr := strings.TrimSuffix(strings.TrimPrefix(path, "/apps/"), "/device-flow")
		idStr = strings.Trim(idStr, "/")
		var id int64
		if _, err := fmt.Sscanf(idStr, "%d", &id); err != nil || id <= 0 {
			writeControlError(w, http.StatusBadRequest, "invalid app id")
			return
		}
		var body struct {
			Enabled bool `json:"enabled"`
		}
		if !decodeControlBody(w, r, &body) {
			return
		}
		if err := f.SetAppDeviceFlow(id, body.Enabled); err != nil {
			status := http.StatusUnprocessableEntity
			if strings.Contains(err.Error(), "unknown app") {
				status = http.StatusNotFound
			}
			writeControlError(w, status, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"app_id": id, "device_flow_enabled": body.Enabled})
	case r.Method == http.MethodPatch && strings.HasPrefix(path, "/apps/") && strings.HasSuffix(path, "/hook-config"):
		idStr := strings.TrimSuffix(strings.TrimPrefix(path, "/apps/"), "/hook-config")
		idStr = strings.Trim(idStr, "/")
		var id int64
		if _, err := fmt.Sscanf(idStr, "%d", &id); err != nil || id <= 0 {
			writeControlError(w, http.StatusBadRequest, "invalid app id")
			return
		}
		var body struct {
			URL    string `json:"url"`
			Secret string `json:"secret"`
		}
		if !decodeControlBody(w, r, &body) {
			return
		}
		cfg, err := f.SetAppHookConfig(id, body.URL, body.Secret)
		if err != nil {
			status := http.StatusUnprocessableEntity
			if strings.Contains(err.Error(), "unknown app") {
				status = http.StatusNotFound
			}
			writeControlError(w, status, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, f.appHookConfigJSON(cfg))
	default:
		writeControlError(w, http.StatusNotFound, "unknown control route")
	}
}

func decodeControlBody(w http.ResponseWriter, r *http.Request, v any) bool {
	data, err := io.ReadAll(io.LimitReader(r.Body, 4<<20))
	if err != nil {
		writeControlError(w, http.StatusBadRequest, "bad body")
		return false
	}
	if len(strings.TrimSpace(string(data))) == 0 {
		writeControlError(w, http.StatusBadRequest, "bad body")
		return false
	}
	if err := json.Unmarshal(data, v); err != nil {
		writeControlError(w, http.StatusBadRequest, "bad body")
		return false
	}
	return true
}

func writeControlError(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"message": msg, "status": status})
}
