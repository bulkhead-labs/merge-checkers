package ghfake

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"sort"
	"strings"
	"time"
)

const (
	tokenAlphabet           = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
	installationTokenTTL    = time.Hour
	userTokenTTL            = 30 * 24 * time.Hour
	defaultRateLimit        = 5000
	rateLimitWindow         = time.Hour
	tokenPrefixInstallation = "ghs_"
	tokenPrefixUser         = "ghp_"
	tokenPrefixUserApp      = "ghu_"
	oauthUserTokenTTL       = 8 * time.Hour
)

func randomBase62(n int) (string, error) {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	out := make([]byte, n)
	for i, b := range buf {
		out[i] = tokenAlphabet[int(b)%len(tokenAlphabet)]
	}
	return string(out), nil
}

func hashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

func permissionRank(level string) int {
	switch strings.ToLower(level) {
	case "read":
		return 1
	case "write":
		return 2
	case "admin":
		return 3
	default:
		return 0
	}
}

func copyPermissions(p map[string]string) map[string]string {
	out := make(map[string]string, len(p)+1)
	for k, v := range p {
		out[k] = v
	}
	if _, ok := out["metadata"]; !ok {
		out["metadata"] = "read"
	}
	return out
}

func permissionAtLeast(have map[string]string, permission, level string) bool {
	if permission == "" {
		return true
	}
	h, ok := have[permission]
	if !ok {
		if permission == "metadata" {
			h, ok = "read", true
		}
	}
	if !ok {
		return false
	}
	return permissionRank(h) >= permissionRank(level)
}

func roleAtLeast(role, level string) bool {
	var r int
	switch strings.ToLower(role) {
	case "read":
		r = 1
	case "write":
		r = 2
	case "admin":
		r = 3
	case "owner":
		r = 4
	}
	return r >= permissionRank(level)
}

func effectiveRepoRoleLocked(state *State, repo *Repo, login string) string {
	login = lower(login)
	best := ""
	consider := func(role string) {
		if roleAtLeast(role, "read") && roleAtLeast(role, best) {
			best = role
		}
	}
	if m := state.RepoRoles[repoKey(repo.Owner, repo.Name)]; m != nil {
		consider(m[login])
	}
	if m := state.OrgRoles[lower(repo.Owner)]; m != nil {
		switch lower(m[login]) {
		case "owner":
			consider("owner")
		case "admin":
			consider("admin")
		case "write":
			consider("write")
		case "read":
			consider("read")
		}
	}
	return best
}

func orgRoleLocked(state *State, org, login string) string {
	if m := state.OrgRoles[lower(org)]; m != nil {
		return lower(m[lower(login)])
	}
	return ""
}

func installationCoversRepoLocked(inst *Installation, repo *Repo) bool {
	if inst == nil || repo == nil {
		return false
	}
	if lower(inst.Account) != lower(repo.Owner) {
		return false
	}
	if inst.RepositorySelection == "all" {
		return true
	}
	for _, full := range inst.Repos {
		if strings.EqualFold(full, repo.Owner+"/"+repo.Name) {
			return true
		}
	}
	return false
}

func installationReposLocked(state *State, inst *Installation) []*Repo {
	var repos []*Repo
	for _, repo := range state.Repos {
		if installationCoversRepoLocked(inst, repo) {
			repos = append(repos, repo)
		}
	}
	sort.Slice(repos, func(i, j int) bool { return repos[i].ID < repos[j].ID })
	return repos
}

func tokenCoversRepoLocked(state *State, rec *TokenRecord, repo *Repo) bool {
	if rec == nil || repo == nil {
		return false
	}
	inst := state.Installations[rec.InstallationID]
	if !installationCoversRepoLocked(inst, repo) {
		return false
	}
	if rec.AllRepos {
		return true
	}
	for _, id := range rec.RepoIDs {
		if id == repo.ID {
			return true
		}
	}
	return false
}

func (f *Fake) issueUserTokenLocked(login string) (string, error) {
	user := f.userLocked(login)
	if user == nil {
		return "", errors.New("ghfake: unknown user " + login)
	}
	token, err := randomBase62(36)
	if err != nil {
		return "", err
	}
	token = tokenPrefixUser + token
	hash := hashToken(token)
	now := f.nowFunc()
	rec := &TokenRecord{
		Hash:      hash,
		Kind:      "user",
		UserLogin: user.Login,
		ExpiresAt: now.Add(userTokenTTL),
		RateKey:   hash,
	}
	f.store.state.Tokens[hash] = rec
	if err := f.persistLocked(); err != nil {
		return "", err
	}
	return token, nil
}

// issueOAuthUserTokenLocked issues a GitHub App user-to-server token for login.
// Only the token hash is stored; the "ghu_" token carries the App and user
// identity and is limited to GET /user and check-run routes under the App
// permission, repo access and installation rule (#238).
func (f *Fake) issueOAuthUserTokenLocked(appID int64, login string) (string, error) {
	user := f.userLocked(login)
	if user == nil {
		return "", errors.New("ghfake: unknown user " + login)
	}
	token, err := randomBase62(36)
	if err != nil {
		return "", err
	}
	token = tokenPrefixUserApp + token
	hash := hashToken(token)
	now := f.nowFunc()
	rec := &TokenRecord{
		Hash:      hash,
		Kind:      "user_oauth",
		AppID:     appID,
		UserLogin: user.Login,
		ExpiresAt: now.Add(oauthUserTokenTTL),
		RateKey:   hash,
	}
	f.store.state.Tokens[hash] = rec
	if err := f.persistLocked(); err != nil {
		delete(f.store.state.Tokens, hash)
		return "", err
	}
	return token, nil
}

type installationTokenRequest struct {
	Permissions   map[string]string `json:"permissions"`
	Repositories  []string          `json:"repositories"`
	RepositoryIDs []int64           `json:"repository_ids"`
}

func (f *Fake) createInstallationTokenLocked(app *App, inst *Installation, req installationTokenRequest) (string, *TokenRecord, []*Repo, *apiError) {
	if inst == nil || inst.AppID != app.ID {
		return "", nil, nil, refusalNotFound
	}
	if inst.Suspended {
		return "", nil, nil, refusalInstallSuspended
	}
	state := f.store.state
	// Permissions: an omitted or empty request inherits the installation's
	// grants; an explicit request must be a subset, with metadata:read implied.
	var perms map[string]string
	if len(req.Permissions) == 0 {
		perms = copyPermissions(inst.Permissions)
	} else {
		perms = map[string]string{}
		for perm, level := range req.Permissions {
			if permissionRank(level) == 0 {
				return "", nil, nil, refusalPermissionsDenied
			}
			have, ok := inst.Permissions[perm]
			if !ok || permissionRank(have) < permissionRank(level) {
				return "", nil, nil, refusalPermissionsDenied
			}
			perms[perm] = strings.ToLower(level)
		}
		perms = copyPermissions(perms)
	}

	// Repositories: omitted means the installation's selection; explicit must
	// all belong to the installation.
	var repos []*Repo
	allRepos := false
	if len(req.Repositories) == 0 && len(req.RepositoryIDs) == 0 {
		repos = installationReposLocked(state, inst)
		if inst.RepositorySelection == "all" {
			allRepos = true
		}
	} else {
		seen := map[int64]*Repo{}
		for _, name := range req.Repositories {
			owner, repoName := inst.Account, name
			if strings.Contains(name, "/") {
				parts := strings.SplitN(name, "/", 2)
				owner, repoName = parts[0], parts[1]
			}
			r := f.repoByOwnerNameLocked(owner, repoName)
			if r == nil || !installationCoversRepoLocked(inst, r) {
				return "", nil, nil, refusalPermissionsDenied
			}
			seen[r.ID] = r
		}
		for _, id := range req.RepositoryIDs {
			r := f.repoByIDLocked(id)
			if r == nil || !installationCoversRepoLocked(inst, r) {
				return "", nil, nil, refusalPermissionsDenied
			}
			seen[r.ID] = r
		}
		for _, r := range seen {
			repos = append(repos, r)
		}
		sort.Slice(repos, func(i, j int) bool { return repos[i].ID < repos[j].ID })
	}
	repoIDs := make([]int64, 0, len(repos))
	for _, r := range repos {
		repoIDs = append(repoIDs, r.ID)
	}

	raw, err := randomBase62(36)
	if err != nil {
		return "", nil, nil, newAPIError(http.StatusInternalServerError, "Internal error")
	}
	token := tokenPrefixInstallation + raw
	hash := hashToken(token)
	now := f.nowFunc()
	rec := &TokenRecord{
		Hash:           hash,
		Kind:           "installation",
		InstallationID: inst.ID,
		AppID:          app.ID,
		Permissions:    perms,
		AllRepos:       allRepos,
		RepoIDs:        repoIDs,
		ExpiresAt:      now.Add(installationTokenTTL),
		RateKey:        hash,
	}
	state.Tokens[hash] = rec
	if err := f.persistLocked(); err != nil {
		return "", nil, nil, newAPIError(http.StatusInternalServerError, "Internal error")
	}
	return token, rec, repos, nil
}
