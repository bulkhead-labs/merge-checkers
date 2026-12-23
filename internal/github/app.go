package github

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"

	gogithub "github.com/google/go-github/v93/github"
)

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
	app, _, err := gh.Apps.Get(ctx, "")
	if err != nil {
		return AppInfo{}, fmt.Errorf("github: authenticated app: %w", err)
	}
	if app == nil || app.GetID() <= 0 || app.GetSlug() == "" || app.GetName() == "" {
		return AppInfo{}, errors.New("github: authenticated app response is incomplete")
	}
	perms := PermissionMap(app.Permissions)
	if len(perms) == 0 {
		return AppInfo{}, errors.New("github: authenticated app response has no permissions")
	}
	events := append([]string(nil), app.Events...)
	if len(events) == 0 {
		return AppInfo{}, errors.New("github: authenticated app response has no events")
	}
	return AppInfo{ID: app.GetID(), Slug: app.GetSlug(), Name: app.GetName(), Permissions: perms, Events: events}, nil
}

// CreateInstallationToken mints an installation token restricted to perms and
// repos. An empty or nil permission map is refused: GitHub treats it as
// inheriting every permission the installation has.
func (a *AppClient) CreateInstallationToken(ctx context.Context, installationID int64, perms map[string]string, repos []string) (*gogithub.InstallationToken, error) {
	if a == nil || a.client == nil {
		return nil, errors.New("github: nil App client")
	}
	if installationID <= 0 {
		return nil, errors.New("github: installation id must be positive")
	}
	if len(perms) == 0 {
		return nil, errors.New("github: refusing an empty permission map")
	}
	gp, err := permissionsFromMap(perms)
	if err != nil {
		return nil, err
	}
	opts := &gogithub.InstallationTokenOptions{Permissions: gp}
	if len(repos) > 0 {
		opts.Repositories = append([]string(nil), repos...)
	}
	gh, err := a.gh(ctx)
	if err != nil {
		return nil, err
	}
	// Decode the permissions as the raw JSON map so an unknown or extra
	// permission cannot be silently dropped by a typed struct; conversion
	// back to go-github's type fails closed on any unknown key.
	req, err := gh.NewRequest(ctx, "POST", fmt.Sprintf("app/installations/%d/access_tokens", installationID), opts)
	if err != nil {
		return nil, fmt.Errorf("github: create installation token request: %w", err)
	}
	var raw struct {
		Token        *string                `json:"token"`
		ExpiresAt    *gogithub.Timestamp    `json:"expires_at"`
		Permissions  map[string]string      `json:"permissions"`
		Repositories []*gogithub.Repository `json:"repositories"`
	}
	if _, err := gh.Do(req, &raw); err != nil {
		return nil, fmt.Errorf("github: create installation token: %w", err)
	}
	if raw.Token == nil || *raw.Token == "" {
		return nil, errors.New("github: installation token response has no token")
	}
	if len(raw.Permissions) == 0 {
		return nil, errors.New("github: installation token response has no permissions")
	}
	outPerms, err := permissionsFromMap(raw.Permissions)
	if err != nil {
		return nil, fmt.Errorf("github: installation token response: %w", err)
	}
	return &gogithub.InstallationToken{
		Token:        raw.Token,
		ExpiresAt:    raw.ExpiresAt,
		Permissions:  outPerms,
		Repositories: raw.Repositories,
	}, nil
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

func permissionsFromMap(perms map[string]string) (*gogithub.InstallationPermissions, error) {
	if len(perms) == 0 {
		return nil, errors.New("github: empty permission map")
	}
	out := &gogithub.InstallationPermissions{}
	rv := reflect.ValueOf(out).Elem()
	rt := rv.Type()
	fields := make(map[string]int, rt.NumField())
	for i := 0; i < rt.NumField(); i++ {
		name := jsonFieldName(rt.Field(i).Tag.Get("json"))
		if name != "" {
			fields[name] = i
		}
	}
	for key, level := range perms {
		if key == "" {
			return nil, errors.New("github: empty permission name")
		}
		if level != "read" && level != "write" && level != "admin" {
			return nil, fmt.Errorf("github: permission %q has invalid level %q", key, level)
		}
		idx, ok := fields[key]
		if !ok {
			return nil, fmt.Errorf("github: unknown permission %q", key)
		}
		f := rv.Field(idx)
		if f.Kind() != reflect.Pointer || f.Type().Elem().Kind() != reflect.String {
			return nil, fmt.Errorf("github: permission %q is not encodable", key)
		}
		val := level
		f.Set(reflect.ValueOf(&val))
	}
	return out, nil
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
