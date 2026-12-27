package github

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"

	gogithub "github.com/google/go-github/v93/github"
)

// InstallationToken is one installation access token response. The raw
// permission map is kept because go-github's InstallationPermissions struct
// does not model every GitHub permission (for example organization_rulesets).
type InstallationToken struct {
	Token        string
	ExpiresAt    gogithub.Timestamp
	Permissions  map[string]string
	Repositories []*gogithub.Repository
}

// GetToken returns the token value.
func (t *InstallationToken) GetToken() string {
	if t == nil {
		return ""
	}
	return t.Token
}

// GetExpiresAt returns the token expiry.
func (t *InstallationToken) GetExpiresAt() gogithub.Timestamp {
	if t == nil {
		return gogithub.Timestamp{}
	}
	return t.ExpiresAt
}

// GetPermissions returns a copy of the raw permission map.
func (t *InstallationToken) GetPermissions() map[string]string {
	if t == nil || t.Permissions == nil {
		return nil
	}
	out := make(map[string]string, len(t.Permissions))
	for k, v := range t.Permissions {
		out[k] = v
	}
	return out
}

// GetRepositories returns the repositories covered by the token.
func (t *InstallationToken) GetRepositories() []*gogithub.Repository {
	if t == nil {
		return nil
	}
	return t.Repositories
}

// RepoInstallation finds the App installation covering owner/repo.
func (a *AppClient) RepoInstallation(ctx context.Context, owner, repo string) (*gogithub.Installation, error) {
	if a == nil || a.client == nil {
		return nil, errors.New("github: nil App client")
	}
	if owner == "" || repo == "" {
		return nil, errors.New("github: owner and repo are required")
	}
	gh, err := a.gh(ctx)
	if err != nil {
		return nil, err
	}
	inst, _, err := gh.Apps.GetRepositoryInstallation(ctx, owner, repo)
	if err != nil {
		return nil, fmt.Errorf("github: repo installation %s/%s: %w", owner, repo, err)
	}
	if inst == nil || inst.GetID() <= 0 {
		return nil, errors.New("github: repo installation response has no id")
	}
	return inst, nil
}

// GetAuthenticatedApp reads GET /app with the App JWT and returns the App's
// id, slug, permissions and event subscriptions. It validates the response
// strictly so onboarding can refuse an unexpected App configuration.
func (a *AppClient) GetAuthenticatedApp(ctx context.Context) (AppInfo, error) {
	if a == nil || a.client == nil {
		return AppInfo{}, errors.New("github: nil App client")
	}
	gh, err := a.gh(ctx)
	if err != nil {
		return AppInfo{}, err
	}
	req, err := gh.NewRequest(ctx, "GET", "app", nil)
	if err != nil {
		return AppInfo{}, fmt.Errorf("github: authenticated app request: %w", err)
	}
	var raw struct {
		ID          int64             `json:"id"`
		Slug        string            `json:"slug"`
		Name        string            `json:"name"`
		Permissions map[string]string `json:"permissions"`
		Events      []string          `json:"events"`
	}
	if _, err := gh.Do(req, &raw); err != nil {
		return AppInfo{}, fmt.Errorf("github: authenticated app: %w", err)
	}
	perms := map[string]string{}
	for k, v := range raw.Permissions {
		perms[strings.ToLower(k)] = strings.ToLower(v)
	}
	if raw.ID <= 0 || raw.Slug == "" || raw.Name == "" {
		return AppInfo{}, errors.New("github: authenticated app response is incomplete")
	}
	if len(perms) == 0 {
		return AppInfo{}, errors.New("github: authenticated app response has no permissions")
	}
	events := append([]string(nil), raw.Events...)
	if len(events) == 0 {
		return AppInfo{}, errors.New("github: authenticated app response has no events")
	}
	return AppInfo{ID: raw.ID, Slug: raw.Slug, Name: raw.Name, Permissions: perms, Events: events}, nil
}

// CreateInstallationToken mints an installation token restricted to perms and
// repos. An empty or nil permission map is refused: GitHub treats it as
// inheriting every permission the installation has.
func (a *AppClient) CreateInstallationToken(ctx context.Context, installationID int64, perms map[string]string, repos []string) (*InstallationToken, error) {
	if a == nil || a.client == nil {
		return nil, errors.New("github: nil App client")
	}
	if installationID <= 0 {
		return nil, errors.New("github: installation id must be positive")
	}
	if len(perms) == 0 {
		return nil, errors.New("github: refusing an empty permission map")
	}
	if err := validatePermissionMap(perms); err != nil {
		return nil, err
	}
	body := map[string]any{"permissions": copyStringMap(perms)}
	if len(repos) > 0 {
		body["repositories"] = append([]string(nil), repos...)
	}
	gh, err := a.gh(ctx)
	if err != nil {
		return nil, err
	}
	// Send and decode permissions as raw JSON maps so permissions that
	// go-github's typed struct does not model (organization_rulesets) are not
	// silently dropped.
	req, err := gh.NewRequest(ctx, "POST", fmt.Sprintf("app/installations/%d/access_tokens", installationID), body)
	if err != nil {
		return nil, fmt.Errorf("github: create installation token request: %w", err)
	}
	var raw struct {
		Token        string                 `json:"token"`
		ExpiresAt    gogithub.Timestamp     `json:"expires_at"`
		Permissions  map[string]string      `json:"permissions"`
		Repositories []*gogithub.Repository `json:"repositories"`
	}
	if _, err := gh.Do(req, &raw); err != nil {
		return nil, fmt.Errorf("github: create installation token: %w", err)
	}
	if raw.Token == "" {
		return nil, errors.New("github: installation token response has no token")
	}
	if len(raw.Permissions) == 0 {
		return nil, errors.New("github: installation token response has no permissions")
	}
	if err := validatePermissionMap(raw.Permissions); err != nil {
		return nil, fmt.Errorf("github: installation token response: %w", err)
	}
	outPerms := make(map[string]string, len(raw.Permissions))
	for k, v := range raw.Permissions {
		outPerms[strings.ToLower(k)] = strings.ToLower(v)
	}
	return &InstallationToken{
		Token:        raw.Token,
		ExpiresAt:    raw.ExpiresAt,
		Permissions:  outPerms,
		Repositories: raw.Repositories,
	}, nil
}

// InstallationPermissions reads the raw permission map of one installation
// (`GET /app/installations/{installation_id}`). go-github's typed Installation
// drops permissions it does not model, so onboarding uses this for exact checks.
func (a *AppClient) InstallationPermissions(ctx context.Context, installationID int64) (map[string]string, error) {
	if a == nil || a.client == nil {
		return nil, errors.New("github: nil App client")
	}
	if installationID <= 0 {
		return nil, errors.New("github: installation id must be positive")
	}
	gh, err := a.gh(ctx)
	if err != nil {
		return nil, err
	}
	req, err := gh.NewRequest(ctx, "GET", fmt.Sprintf("app/installations/%d", installationID), nil)
	if err != nil {
		return nil, fmt.Errorf("github: installation permissions request: %w", err)
	}
	var raw struct {
		Permissions map[string]string `json:"permissions"`
	}
	if _, err := gh.Do(req, &raw); err != nil {
		return nil, fmt.Errorf("github: installation %d permissions: %w", installationID, err)
	}
	out := make(map[string]string, len(raw.Permissions))
	for k, v := range raw.Permissions {
		out[strings.ToLower(k)] = strings.ToLower(v)
	}
	return out, nil
}

// PermissionMap returns the non-nil permissions in p keyed by GitHub's JSON
// permission name.
func PermissionMap(p *gogithub.InstallationPermissions) map[string]string {
	out := map[string]string{}
	if p == nil {
		return out
	}
	v := reflect.ValueOf(p).Elem()
	t := v.Type()
	for i := 0; i < v.NumField(); i++ {
		f := v.Field(i)
		if f.Kind() != reflect.Pointer || f.IsNil() {
			continue
		}
		name := jsonFieldName(t.Field(i).Tag.Get("json"))
		if name == "" {
			continue
		}
		s, ok := f.Interface().(*string)
		if !ok || s == nil {
			continue
		}
		out[name] = strings.ToLower(*s)
	}
	return out
}

func validatePermissionMap(perms map[string]string) error {
	if len(perms) == 0 {
		return errors.New("github: empty permission map")
	}
	known := knownPermissionNames()
	for key, level := range perms {
		if key == "" {
			return errors.New("github: empty permission name")
		}
		if level != "read" && level != "write" && level != "admin" {
			return fmt.Errorf("github: permission %q has invalid level %q", key, level)
		}
		if !known[strings.ToLower(key)] {
			return fmt.Errorf("github: unknown permission %q", key)
		}
	}
	return nil
}

// knownPermissionNames returns every permission JSON name go-github models,
// plus GitHub permissions its v93 struct omits.
func knownPermissionNames() map[string]bool {
	out := map[string]bool{"organization_rulesets": true}
	t := reflect.TypeOf(gogithub.InstallationPermissions{})
	for i := 0; i < t.NumField(); i++ {
		if name := jsonFieldName(t.Field(i).Tag.Get("json")); name != "" {
			out[name] = true
		}
	}
	return out
}

func jsonFieldName(tag string) string {
	name, _, _ := strings.Cut(tag, ",")
	if name == "-" {
		return ""
	}
	return name
}

// OrgInstallation finds the App installation for org. It uses the App JWT.
func (a *AppClient) OrgInstallation(ctx context.Context, org string) (*gogithub.Installation, error) {
	if a == nil || a.client == nil {
		return nil, errors.New("github: nil App client")
	}
	if org == "" {
		return nil, errors.New("github: org is required")
	}
	gh, err := a.gh(ctx)
	if err != nil {
		return nil, err
	}
	inst, _, err := gh.Apps.GetOrganizationInstallation(ctx, org)
	if err != nil {
		return nil, fmt.Errorf("github: org installation %s: %w", org, err)
	}
	if inst == nil || inst.GetID() <= 0 {
		return nil, errors.New("github: org installation response has no id")
	}
	return inst, nil
}

// GetInstallation reads one App installation by id. It uses the App JWT.
func (a *AppClient) GetInstallation(ctx context.Context, installationID int64) (*gogithub.Installation, error) {
	if a == nil || a.client == nil {
		return nil, errors.New("github: nil App client")
	}
	if installationID <= 0 {
		return nil, errors.New("github: installation id must be positive")
	}
	gh, err := a.gh(ctx)
	if err != nil {
		return nil, err
	}
	inst, _, err := gh.Apps.GetInstallation(ctx, installationID)
	if err != nil {
		return nil, fmt.Errorf("github: installation %d: %w", installationID, err)
	}
	if inst == nil || inst.GetID() <= 0 {
		return nil, errors.New("github: installation response has no id")
	}
	return inst, nil
}
