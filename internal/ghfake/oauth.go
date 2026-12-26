package ghfake

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
)

const (
	oauthMaxCallbacks      = 10
	oauthMaxStateLen       = 1024
	oauthPendingTTL        = 10 * time.Minute
	oauthCodeTTL           = 10 * time.Minute
	oauthSessionCookieName = "ghfake_signed_in"
)

// oauthPendingRequest is a validated authorize request waiting for the persona
// picker. It lives in memory only.
type oauthPendingRequest struct {
	ID            string
	AppID         int64
	RedirectURI   string
	State         string
	CodeChallenge string
	ExpiresAt     time.Time
}

// oauthAuthCode is a single-use authorization code bound to one App, redirect
// URI, PKCE challenge and user. It lives in memory only.
type oauthAuthCode struct {
	Code          string
	AppID         int64
	RedirectURI   string
	CodeChallenge string
	UserLogin     string
	ExpiresAt     time.Time
}

func validateOAuthCallbackURL(raw string) error {
	if raw == "" || containsControlChar(raw) {
		return errors.New("ghfake: callback URL must be a non-empty URL without control characters")
	}
	if strings.Contains(raw, "#") {
		return errors.New("ghfake: callback URL must not contain a fragment")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("ghfake: invalid callback URL")
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return errors.New("ghfake: callback URL must be an absolute http or https URL")
	}
	if u.Host == "" || u.Opaque != "" {
		return errors.New("ghfake: callback URL must be an absolute http or https URL")
	}
	return nil
}

func containsControlChar(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

func isBase64URLChallenge(s string) bool {
	if len(s) != 43 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_' {
			continue
		}
		return false
	}
	return true
}

func isCodeVerifier(s string) bool {
	if len(s) < 43 || len(s) > 128 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
			c == '-' || c == '.' || c == '_' || c == '~' {
			continue
		}
		return false
	}
	return true
}

func callbackRegistered(callbacks []string, redirectURI string) bool {
	if redirectURI == "" {
		return false
	}
	for _, cb := range callbacks {
		if cb == redirectURI {
			return true
		}
	}
	return false
}

func (f *Fake) appByClientIDLocked(clientID string) *App {
	if clientID == "" {
		return nil
	}
	for _, app := range f.store.state.Apps {
		if app.ClientID == clientID {
			return app
		}
	}
	return nil
}

func (f *Fake) sweepOAuthLocked(now time.Time) {
	for k, p := range f.oauthPending {
		if !p.ExpiresAt.After(now) {
			delete(f.oauthPending, k)
		}
	}
	for k, c := range f.oauthCodes {
		if !c.ExpiresAt.After(now) {
			delete(f.oauthCodes, k)
		}
	}
}

// ---- HTML pages ----

var oauthPickerTemplate = template.Must(template.New("oauth-picker").Parse(`<!DOCTYPE html>
<html>
<head><meta charset="utf-8"><title>Sign in to ghfake</title></head>
<body>
<h1>Sign in to ghfake</h1>
<p>Choose a fake user to sign in as.</p>
<form method="post" action="/login/oauth/authorize">
<input type="hidden" name="pending_id" value="{{.PendingID}}">
{{range .Users}}<button type="submit" name="login" value="{{.}}"{{if eq . $.Selected}} autofocus data-selected="true"{{end}}>{{.}}</button>
{{end}}<button type="submit" name="cancel" value="1">Cancel</button>
</form>
</body>
</html>
`))

var oauthErrorTemplate = template.Must(template.New("oauth-error").Parse(`<!DOCTYPE html>
<html>
<head><meta charset="utf-8"><title>ghfake OAuth error</title></head>
<body>
<h1>OAuth error</h1>
<p>{{.}}</p>
</body>
</html>
`))

func setOAuthPageHeaders(w http.ResponseWriter) {
	setOAuthPageHeadersForOrigin(w, "")
}

// setOAuthPageHeadersForOrigin allows the picker form to submit and follow
// its redirect to the validated callback origin. Browsers apply
// form-action to redirect targets as well as the initial POST.
func setOAuthPageHeadersForOrigin(w http.ResponseWriter, redirectOrigin string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Frame-Options", "DENY")
	formAction := "form-action 'self'"
	if redirectOrigin != "" {
		formAction += " " + redirectOrigin
	}
	w.Header().Set("Content-Security-Policy", "default-src 'none'; "+formAction)
}

func callbackOrigin(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return ""
	}
	return u.Scheme + "://" + u.Host
}

func writeOAuthErrorPage(w http.ResponseWriter, status int, message string) {
	setOAuthPageHeaders(w)
	w.WriteHeader(status)
	_ = oauthErrorTemplate.Execute(w, message)
}

// ---- /login/oauth/authorize ----

func (f *Fake) handleOAuthAuthorize(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		f.handleOAuthAuthorizeGet(w, r)
	case http.MethodPost:
		f.handleOAuthAuthorizePost(w, r)
	default:
		writeAPIError(w, notFound())
	}
}

func (f *Fake) handleOAuthAuthorizeGet(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	clientID := q.Get("client_id")
	redirectURI := q.Get("redirect_uri")
	stateParam := q.Get("state")
	challenge := q.Get("code_challenge")
	method := q.Get("code_challenge_method")
	hint := q.Get("login")

	f.mu.Lock()
	app := f.appByClientIDLocked(clientID)
	var appID int64
	var configured bool
	var callbacks []string
	if app != nil {
		appID = app.ID
		configured = app.ClientSecretHash != ""
		callbacks = append([]string(nil), app.CallbackURLs...)
	}
	users := make([]string, 0, len(f.store.state.Users))
	for _, u := range f.store.state.Users {
		users = append(users, u.Login)
	}
	remembered := ""
	if c, err := r.Cookie(oauthSessionCookieName); err == nil {
		if decoded, err := url.QueryUnescape(c.Value); err == nil {
			remembered = decoded
		}
	}
	rememberedLogin := ""
	if remembered != "" {
		if u := f.userLocked(remembered); u != nil {
			rememberedLogin = u.Login
		}
	}
	f.mu.Unlock()
	sort.Strings(users)

	if !configured {
		writeOAuthErrorPage(w, http.StatusNotFound, "OAuth application not found.")
		return
	}
	if !callbackRegistered(callbacks, redirectURI) {
		writeOAuthErrorPage(w, http.StatusBadRequest, "Invalid redirect_uri.")
		return
	}
	if stateParam == "" || len(stateParam) > oauthMaxStateLen || containsControlChar(stateParam) {
		writeOAuthErrorPage(w, http.StatusBadRequest, "Invalid state parameter.")
		return
	}
	if method != "S256" {
		writeOAuthErrorPage(w, http.StatusBadRequest, "PKCE code_challenge_method must be S256.")
		return
	}
	if !isBase64URLChallenge(challenge) {
		writeOAuthErrorPage(w, http.StatusBadRequest, "Invalid code_challenge.")
		return
	}

	now := f.nowFunc()
	if rememberedLogin != "" && q.Get("prompt") != "select_account" {
		code, err := f.createOAuthCode(appID, redirectURI, challenge, rememberedLogin, now)
		if err != nil {
			writeOAuthErrorPage(w, http.StatusInternalServerError, "Could not create authorization code.")
			return
		}
		redirectOAuth(w, redirectURI, url.Values{
			"code":  {code},
			"state": {stateParam},
		})
		return
	}
	var pendingID string
	for attempts := 0; attempts < 5; attempts++ {
		raw, err := randomBase62(40)
		if err != nil {
			writeOAuthErrorPage(w, http.StatusInternalServerError, "Could not create sign-in request.")
			return
		}
		f.oauthMu.Lock()
		f.sweepOAuthLocked(now)
		if _, exists := f.oauthPending[raw]; !exists {
			f.oauthPending[raw] = &oauthPendingRequest{
				ID:            raw,
				AppID:         appID,
				RedirectURI:   redirectURI,
				State:         stateParam,
				CodeChallenge: challenge,
				ExpiresAt:     now.Add(oauthPendingTTL),
			}
			pendingID = raw
			f.oauthMu.Unlock()
			break
		}
		f.oauthMu.Unlock()
	}
	if pendingID == "" {
		writeOAuthErrorPage(w, http.StatusInternalServerError, "Could not create sign-in request.")
		return
	}

	selected := ""
	for _, login := range users {
		if hint != "" && strings.EqualFold(login, hint) {
			selected = login
			break
		}
	}
	if selected == "" && rememberedLogin != "" {
		for _, login := range users {
			if login == rememberedLogin {
				selected = login
				break
			}
		}
	}
	setOAuthPageHeadersForOrigin(w, callbackOrigin(redirectURI))
	w.WriteHeader(http.StatusOK)
	_ = oauthPickerTemplate.Execute(w, struct {
		PendingID string
		Users     []string
		Selected  string
	}{PendingID: pendingID, Users: users, Selected: selected})
}

func (f *Fake) handleOAuthAuthorizePost(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		writeOAuthErrorPage(w, http.StatusBadRequest, "Invalid sign-in request.")
		return
	}
	pendingID := r.PostForm.Get("pending_id")
	login := r.PostForm.Get("login")
	cancel := r.PostForm.Get("cancel")

	now := f.nowFunc()
	var pending *oauthPendingRequest
	f.oauthMu.Lock()
	f.sweepOAuthLocked(now)
	if p := f.oauthPending[pendingID]; p != nil {
		cp := *p
		pending = &cp
		delete(f.oauthPending, pendingID)
	}
	f.oauthMu.Unlock()
	if pending == nil || !pending.ExpiresAt.After(now) {
		writeOAuthErrorPage(w, http.StatusBadRequest, "Invalid or expired sign-in request.")
		return
	}

	if cancel != "" {
		redirectOAuth(w, pending.RedirectURI, url.Values{
			"error":             {oauthErrorAccessDenied},
			"error_description": {oauthErrorDescription(oauthErrorAccessDenied)},
			"state":             {pending.State},
		})
		return
	}
	if login == "" {
		writeOAuthErrorPage(w, http.StatusBadRequest, "Unknown user.")
		return
	}
	f.mu.Lock()
	user := f.userLocked(login)
	canonicalLogin := ""
	if user != nil {
		canonicalLogin = user.Login
	}
	f.mu.Unlock()
	if canonicalLogin == "" {
		writeOAuthErrorPage(w, http.StatusBadRequest, "Unknown user.")
		return
	}

	code, err := f.createOAuthCode(pending.AppID, pending.RedirectURI, pending.CodeChallenge, canonicalLogin, now)
	if err != nil {
		writeOAuthErrorPage(w, http.StatusInternalServerError, "Could not create authorization code.")
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name:     oauthSessionCookieName,
		Value:    url.QueryEscape(canonicalLogin),
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	})
	redirectOAuth(w, pending.RedirectURI, url.Values{
		"code":  {code},
		"state": {pending.State},
	})
}

func (f *Fake) createOAuthCode(appID int64, redirectURI, challenge, login string, now time.Time) (string, error) {
	for attempts := 0; attempts < 5; attempts++ {
		raw, err := randomBase62(40)
		if err != nil {
			return "", err
		}
		f.oauthMu.Lock()
		f.sweepOAuthLocked(now)
		if _, exists := f.oauthCodes[raw]; !exists {
			f.oauthCodes[raw] = &oauthAuthCode{
				Code:          raw,
				AppID:         appID,
				RedirectURI:   redirectURI,
				CodeChallenge: challenge,
				UserLogin:     login,
				ExpiresAt:     now.Add(oauthCodeTTL),
			}
			f.oauthMu.Unlock()
			return raw, nil
		}
		f.oauthMu.Unlock()
	}
	return "", errors.New("ghfake: could not allocate an OAuth code")
}

func redirectOAuth(w http.ResponseWriter, redirectURI string, params url.Values) {
	u, err := url.Parse(redirectURI)
	if err != nil {
		writeOAuthErrorPage(w, http.StatusBadRequest, "Invalid redirect_uri.")
		return
	}
	q := u.Query()
	for k, vals := range params {
		q.Del(k)
		for _, v := range vals {
			q.Add(k, v)
		}
	}
	u.RawQuery = q.Encode()
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Location", u.String())
	w.WriteHeader(http.StatusFound)
}

// ---- /login/oauth/access_token ----

func oauthJSONMode(r *http.Request) bool {
	return strings.Contains(strings.ToLower(r.Header.Get("Accept")), "application/json")
}

func (f *Fake) writeOAuthTokenSuccess(w http.ResponseWriter, r *http.Request, token string) {
	if oauthJSONMode(r) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]string{
			"access_token": token,
			"token_type":   "bearer",
			"scope":        "",
		})
		return
	}
	w.Header().Set("Content-Type", "application/x-www-form-urlencoded; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(url.Values{
		"access_token": {token},
		"token_type":   {"bearer"},
		"scope":        {""},
	}.Encode()))
}

func (f *Fake) writeOAuthTokenError(w http.ResponseWriter, r *http.Request, code string) {
	desc := oauthErrorDescription(code)
	uri := oauthErrorURI(code)
	if oauthJSONMode(r) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		body := map[string]string{
			"error":             code,
			"error_description": desc,
		}
		if uri != "" {
			body["error_uri"] = uri
		}
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(body)
		return
	}
	w.Header().Set("Content-Type", "application/x-www-form-urlencoded; charset=utf-8")
	vals := url.Values{
		"error":             {code},
		"error_description": {desc},
	}
	if uri != "" {
		vals.Set("error_uri", uri)
	}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(vals.Encode()))
}

func (f *Fake) handleOAuthAccessToken(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeAPIError(w, notFound())
		return
	}
	if err := r.ParseForm(); err != nil {
		f.writeOAuthTokenError(w, r, oauthErrorBadVerificationCode)
		return
	}
	clientID := r.PostForm.Get("client_id")
	clientSecret := r.PostForm.Get("client_secret")
	if raw := strings.TrimSpace(r.Header.Get("Authorization")); raw != "" {
		if len(raw) >= 6 && strings.EqualFold(raw[:6], "Basic ") {
			decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(raw[6:]))
			if err != nil {
				f.writeOAuthTokenError(w, r, oauthErrorIncorrectClientCredentials)
				return
			}
			id, secret, ok := strings.Cut(string(decoded), ":")
			if !ok {
				f.writeOAuthTokenError(w, r, oauthErrorIncorrectClientCredentials)
				return
			}
			if dec, err := url.QueryUnescape(id); err == nil {
				id = dec
			}
			if dec, err := url.QueryUnescape(secret); err == nil {
				secret = dec
			}
			clientID, clientSecret = id, secret
		}
	}
	code := r.PostForm.Get("code")
	redirectURI := r.PostForm.Get("redirect_uri")
	verifier := r.PostForm.Get("code_verifier")

	now := f.nowFunc()
	var codeRec *oauthAuthCode
	f.oauthMu.Lock()
	f.sweepOAuthLocked(now)
	if c := f.oauthCodes[code]; c != nil {
		cp := *c
		codeRec = &cp
		delete(f.oauthCodes, code)
	}
	f.oauthMu.Unlock()

	f.mu.Lock()
	app := f.appByClientIDLocked(clientID)
	var appID int64
	var storedHash string
	if app != nil {
		appID = app.ID
		storedHash = app.ClientSecretHash
	}
	f.mu.Unlock()
	if appID == 0 || storedHash == "" || clientSecret == "" ||
		!constantTimeEqual(hashToken(clientSecret), storedHash) {
		f.writeOAuthTokenError(w, r, oauthErrorIncorrectClientCredentials)
		return
	}
	if codeRec == nil || codeRec.AppID != appID || !codeRec.ExpiresAt.After(now) {
		f.writeOAuthTokenError(w, r, oauthErrorBadVerificationCode)
		return
	}
	if redirectURI == "" || redirectURI != codeRec.RedirectURI {
		f.writeOAuthTokenError(w, r, oauthErrorRedirectURIMismatch)
		return
	}
	if !isCodeVerifier(verifier) {
		f.writeOAuthTokenError(w, r, oauthErrorBadVerificationCode)
		return
	}
	sum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])
	if !constantTimeEqual(challenge, codeRec.CodeChallenge) {
		f.writeOAuthTokenError(w, r, oauthErrorBadVerificationCode)
		return
	}

	f.mu.Lock()
	token, err := f.issueOAuthUserTokenLocked(appID, codeRec.UserLogin)
	f.mu.Unlock()
	if err != nil {
		writeAPIError(w, newAPIError(http.StatusInternalServerError, "Internal error"))
		return
	}
	f.writeOAuthTokenSuccess(w, r, token)
}

// ---- POST /login/device/code ----

func writeOAuthDeviceCodeSuccess(w http.ResponseWriter, r *http.Request, body map[string]any) {
	if oauthJSONMode(r) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(body)
		return
	}
	vals := url.Values{}
	for k, v := range body {
		vals.Set(k, fmt.Sprint(v))
	}
	w.Header().Set("Content-Type", "application/x-www-form-urlencoded; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(vals.Encode()))
}

func (f *Fake) handleOAuthDeviceCode(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeAPIError(w, notFound())
		return
	}
	if err := r.ParseForm(); err != nil {
		f.writeOAuthTokenError(w, r, oauthErrorIncorrectClientCredentials)
		return
	}
	clientID := r.PostForm.Get("client_id")
	if clientID == "" {
		clientID = r.URL.Query().Get("client_id")
	}
	f.mu.Lock()
	app := f.appByClientIDLocked(clientID)
	enabled := false
	if app != nil {
		enabled = app.DeviceFlowEnabled
	}
	f.mu.Unlock()
	if app == nil {
		f.writeOAuthTokenError(w, r, oauthErrorIncorrectClientCredentials)
		return
	}
	if !enabled {
		f.writeOAuthTokenError(w, r, oauthErrorDeviceFlowDisabled)
		return
	}
	deviceCode, err := randomBase62(40)
	if err != nil {
		writeAPIError(w, newAPIError(http.StatusInternalServerError, "Internal error"))
		return
	}
	userRaw, err := randomBase62(8)
	if err != nil {
		writeAPIError(w, newAPIError(http.StatusInternalServerError, "Internal error"))
		return
	}
	userCode := strings.ToUpper(userRaw[:4]) + "-" + strings.ToUpper(userRaw[4:8])
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	writeOAuthDeviceCodeSuccess(w, r, map[string]any{
		"device_code":      deviceCode,
		"user_code":        userCode,
		"verification_uri": scheme + "://" + r.Host + "/login/device",
		"expires_in":       900,
		"interval":         5,
	})
}

// ---- DELETE /applications/{client_id}/token ----

func (f *Fake) handleDeleteAppToken(rc *reqCtx) *apiError {
	implemented := map[string]bool{"access_token": true}
	raw, apiErr := decodeStrictBody(rc, implemented)
	if apiErr != nil {
		return apiErr
	}
	var accessToken string
	if apiErr := decodeBodyField(raw, "access_token", &accessToken); apiErr != nil {
		return apiErr
	}
	if _, ok := raw["access_token"]; !ok || accessToken == "" {
		return validationError("Validation Failed", apiErrorItem{Resource: "OAuth", Field: "access_token", Code: "missing"})
	}
	hash := hashToken(accessToken)
	f.mu.Lock()
	rec := f.store.state.Tokens[hash]
	if rec == nil || rec.Kind != "user_oauth" || rec.AppID != rc.auth.AppID {
		f.mu.Unlock()
		return refusalNotFound
	}
	delete(f.store.state.Tokens, hash)
	if err := f.persistLocked(); err != nil {
		f.store.state.Tokens[hash] = rec
		f.mu.Unlock()
		return newAPIError(http.StatusInternalServerError, "Internal error")
	}
	f.mu.Unlock()
	rc.w.WriteHeader(http.StatusNoContent)
	return nil
}
