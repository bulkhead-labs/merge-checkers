package ghfake

import (
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
)

type authKind int

const (
	authAppJWT authKind = iota + 1
	authInstallation
	authUser
	authAppBasic
	authNone
)

type authInfo struct {
	Kind           authKind
	AppID          int64
	InstallationID int64
	UserLogin      string
	Permissions    map[string]string
	AllRepos       bool
	RepoIDs        map[int64]bool
	TokenHash      string
	RateKey        string
	AppPermissions map[string]string
	ClientID       string
	UserOAuth      bool
}

type jwtHeader struct {
	Alg string `json:"alg"`
	Typ string `json:"typ"`
}

type jwtClaims struct {
	Iss json.RawMessage `json:"iss"`
	Iat json.RawMessage `json:"iat"`
	Exp json.RawMessage `json:"exp"`
}

func parseNumericDate(raw json.RawMessage) (int64, error) {
	s := strings.TrimSpace(string(raw))
	if s == "" || s == "null" {
		return 0, errors.New("missing numeric date")
	}
	if strings.HasPrefix(s, "\"") {
		var str string
		if err := json.Unmarshal(raw, &str); err != nil {
			return 0, err
		}
		return strconv.ParseInt(str, 10, 64)
	}
	f, err := strconv.ParseFloat(s, 64)
	if err != nil {
		return 0, err
	}
	return int64(f), nil
}

func parseAppIDIssuer(raw json.RawMessage) (issuer string, numericID int64, hasNumeric bool, err error) {
	s := strings.TrimSpace(string(raw))
	if s == "" || s == "null" {
		return "", 0, false, errors.New("missing iss")
	}
	if strings.HasPrefix(s, "\"") {
		var str string
		if err := json.Unmarshal(raw, &str); err != nil {
			return "", 0, false, err
		}
		if n, err := strconv.ParseInt(str, 10, 64); err == nil {
			return str, n, true, nil
		}
		return str, 0, false, nil
	}
	var n int64
	if err := json.Unmarshal(raw, &n); err == nil {
		return strconv.FormatInt(n, 10), n, true, nil
	}
	return "", 0, false, errors.New("bad iss")
}

func parseRSAPublicKey(pemBytes string) (*rsa.PublicKey, error) {
	block, _ := pem.Decode([]byte(pemBytes))
	if block == nil {
		return nil, errors.New("no PEM block")
	}
	key, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		if k, err2 := x509.ParsePKCS1PublicKey(block.Bytes); err2 == nil {
			return k, nil
		}
		return nil, err
	}
	rsaKey, ok := key.(*rsa.PublicKey)
	if !ok {
		return nil, errors.New("public key is not RSA")
	}
	return rsaKey, nil
}

// verifyJWT verifies an RS256 GitHub App JWT with the standard library.
func (f *Fake) verifyJWT(token string, now time.Time) (int64, *apiError) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
		return 0, refusalBadJWT
	}
	headerJSON, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return 0, refusalBadJWT
	}
	var header jwtHeader
	if err := json.Unmarshal(headerJSON, &header); err != nil {
		return 0, refusalBadJWT
	}
	if header.Alg != "RS256" {
		return 0, refusalBadJWT
	}
	payloadJSON, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return 0, refusalBadJWT
	}
	var claims jwtClaims
	if err := json.Unmarshal(payloadJSON, &claims); err != nil {
		return 0, refusalBadJWT
	}
	iss, numericID, hasNumeric, err := parseAppIDIssuer(claims.Iss)
	if err != nil {
		return 0, refusalBadJWT
	}
	iat, err := parseNumericDate(claims.Iat)
	if err != nil {
		return 0, refusalBadJWT
	}
	exp, err := parseNumericDate(claims.Exp)
	if err != nil {
		return 0, refusalBadJWT
	}
	nowUnix := now.Unix()
	// GitHub's App JWT time rules: exp must be in the future and at most 10
	// minutes ahead; iat may be up to 60s ahead; an older iat is fine while
	// exp holds.
	if exp <= nowUnix || exp > nowUnix+600 {
		return 0, refusalBadJWT
	}
	if iat > nowUnix+60 || exp <= iat {
		return 0, refusalBadJWT
	}

	f.mu.Lock()
	var appCopy App
	found := false
	for _, app := range f.store.state.Apps {
		if app.ClientID == iss || (hasNumeric && app.ID == numericID) || strconv.FormatInt(app.ID, 10) == iss {
			appCopy = *app
			found = true
			break
		}
	}
	f.mu.Unlock()
	if !found {
		return 0, refusalBadJWT
	}
	pub, err := parseRSAPublicKey(appCopy.PublicKeyPEM)
	if err != nil {
		return 0, refusalBadJWT
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return 0, refusalBadJWT
	}
	sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err := rsa.VerifyPKCS1v15(pub, crypto.SHA256, sum[:], sig); err != nil {
		return 0, refusalBadJWT
	}
	return appCopy.ID, nil
}

func bearerToken(r *http.Request) (string, *apiError) {
	raw := strings.TrimSpace(r.Header.Get("Authorization"))
	if raw == "" {
		return "", refusalMissingAuth
	}
	parts := strings.SplitN(raw, " ", 2)
	if len(parts) != 2 || parts[1] == "" {
		return "", refusalBadCredentials
	}
	if !strings.EqualFold(parts[0], "Bearer") && !strings.EqualFold(parts[0], "token") {
		return "", refusalBadCredentials
	}
	return strings.TrimSpace(parts[1]), nil
}

func tokenPrefix(token string) string {
	switch {
	case strings.HasPrefix(token, tokenPrefixInstallation):
		return tokenPrefixInstallation
	case strings.HasPrefix(token, tokenPrefixUserApp):
		return tokenPrefixUserApp
	case strings.HasPrefix(token, tokenPrefixUser):
		return tokenPrefixUser
	default:
		return ""
	}
}

// authenticateAppBasic validates OAuth App client credentials sent with HTTP
// Basic auth. It is used only by routes with authSpecAppBasic. GitHub returns
// 404 to callers that do not present valid app credentials there.
func (f *Fake) authenticateAppBasic(r *http.Request) (*authInfo, *apiError) {
	raw := strings.TrimSpace(r.Header.Get("Authorization"))
	if len(raw) < 6 || !strings.EqualFold(raw[:6], "Basic ") {
		return nil, refusalNotFound
	}
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(raw[6:]))
	if err != nil {
		return nil, refusalNotFound
	}
	clientID, clientSecret, ok := strings.Cut(string(decoded), ":")
	if !ok || clientID == "" || clientSecret == "" {
		return nil, refusalNotFound
	}
	f.mu.Lock()
	var appID int64
	var storedHash string
	var clientIDMatch string
	for _, app := range f.store.state.Apps {
		if app.ClientID == clientID {
			appID = app.ID
			storedHash = app.ClientSecretHash
			clientIDMatch = app.ClientID
			break
		}
	}
	f.mu.Unlock()
	if appID == 0 || storedHash == "" || !constantTimeEqual(hashToken(clientSecret), storedHash) {
		return nil, refusalNotFound
	}
	return &authInfo{
		Kind:     authAppBasic,
		AppID:    appID,
		ClientID: clientIDMatch,
		RateKey:  fmt.Sprintf("app:%d", appID),
	}, nil
}

func (f *Fake) authenticateRequest(r *http.Request, route *Route) (*authInfo, *apiError) {
	if route != nil && route.Auth == authSpecNone {
		return &authInfo{Kind: authNone}, nil
	}
	if route != nil && route.Auth == authSpecAppBasic {
		return f.authenticateAppBasic(r)
	}
	token, apiErr := bearerToken(r)
	if apiErr != nil {
		return nil, apiErr
	}
	now := f.nowFunc()

	prefix := tokenPrefix(token)
	if prefix == "" {
		// Not a ghfake-issued opaque token: try an App JWT.
		if strings.Count(token, ".") == 2 {
			appID, err := f.verifyJWT(token, now)
			if err != nil {
				return nil, err
			}
			f.mu.Lock()
			app := f.store.state.Apps[appID]
			var perms map[string]string
			if app != nil {
				perms = copyPermissions(app.Permissions)
			}
			f.mu.Unlock()
			if app == nil {
				return nil, refusalBadJWT
			}
			return &authInfo{
				Kind:           authAppJWT,
				AppID:          appID,
				Permissions:    perms,
				AppPermissions: perms,
				RateKey:        fmt.Sprintf("app:%d", appID),
			}, nil
		}
		return nil, refusalBadCredentials
	}

	hash := hashToken(token)
	f.mu.Lock()
	rec := f.store.state.Tokens[hash]
	if rec == nil {
		f.mu.Unlock()
		return nil, refusalBadCredentials
	}
	recCopy := *rec
	var instCopy *Installation
	if rec.Kind == "installation" {
		if inst := f.store.state.Installations[rec.InstallationID]; inst != nil {
			c := *inst
			c.Permissions = copyPermissions(inst.Permissions)
			instCopy = &c
		}
	}
	f.mu.Unlock()

	if !recCopy.ExpiresAt.After(now) {
		return nil, refusalBadCredentials
	}
	switch prefix {
	case tokenPrefixInstallation:
		if recCopy.Kind != "installation" || instCopy == nil {
			return nil, refusalBadCredentials
		}
		if instCopy.Suspended {
			return nil, refusalInstallSuspended
		}
		repoSet := map[int64]bool{}
		for _, id := range recCopy.RepoIDs {
			repoSet[id] = true
		}
		return &authInfo{
			Kind:           authInstallation,
			AppID:          recCopy.AppID,
			InstallationID: recCopy.InstallationID,
			Permissions:    copyPermissions(recCopy.Permissions),
			AllRepos:       recCopy.AllRepos,
			RepoIDs:        repoSet,
			TokenHash:      hash,
			RateKey:        recCopy.RateKey,
		}, nil
	case tokenPrefixUser:
		if recCopy.Kind != "user" {
			return nil, refusalBadCredentials
		}
		f.mu.Lock()
		user := f.userLocked(recCopy.UserLogin)
		f.mu.Unlock()
		if user == nil {
			return nil, refusalBadCredentials
		}
		return &authInfo{
			Kind:      authUser,
			UserLogin: user.Login,
			TokenHash: hash,
			RateKey:   recCopy.RateKey,
		}, nil
	case tokenPrefixUserApp:
		if recCopy.Kind != "user_oauth" {
			return nil, refusalBadCredentials
		}
		f.mu.Lock()
		user := f.userLocked(recCopy.UserLogin)
		var appID int64
		var appPerms map[string]string
		if app := f.store.state.Apps[recCopy.AppID]; app != nil {
			appID = recCopy.AppID
			appPerms = copyPermissions(app.Permissions)
		}
		f.mu.Unlock()
		if user == nil || appID == 0 {
			return nil, refusalBadCredentials
		}
		return &authInfo{
			Kind:           authUser,
			AppID:          appID,
			UserLogin:      user.Login,
			TokenHash:      hash,
			RateKey:        recCopy.RateKey,
			UserOAuth:      true,
			AppPermissions: appPerms,
		}, nil
	}
	return nil, refusalBadCredentials
}

func constantTimeEqual(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}
