package ghfake

import (
	"fmt"
	"time"
)

// SeedActivityForTest appends count synthetic push activities directly to a
// repo's history and returns their ids in append order. It is only compiled
// into test binaries and avoids thousands of real git pushes in paging and
// retention tests.
func (f *Fake) SeedActivityForTest(owner, name string, count int, ts time.Time) ([]int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	repo := f.repoByOwnerNameLocked(owner, name)
	if repo == nil {
		return nil, fmt.Errorf("ghfake: unknown repo %s/%s", owner, name)
	}
	rk := repoKey(repo.Owner, repo.Name)
	ident := actorIdentity{Login: "seed", Type: "User", ID: 1}
	ids := make([]int64, 0, count)
	for i := 0; i < count; i++ {
		f.appendActivityLocked(rk, fmt.Sprintf("%040x", i), fmt.Sprintf("%040x", i+1), "refs/heads/seed", "push", ident, ts)
		list := f.store.state.Activities[rk]
		ids = append(ids, list[len(list)-1].ID)
	}
	return ids, nil
}

// SetAppPermissionsForTest replaces an App's declared permissions in the
// running fake. Install refuses permissions that exceed the App's, so tests
// use this to construct an installation whose grants are wider than its App's
// and cover the App-level permission check on user logins independently.
func (f *Fake) SetAppPermissionsForTest(appID int64, permissions map[string]string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	app := f.store.state.Apps[appID]
	if app == nil {
		return fmt.Errorf("ghfake: unknown app %d", appID)
	}
	app.Permissions = copyPermissions(permissions)
	return f.persistLocked()
}

// RouteInfoForTest is a read-only view of a route for the S-12-4/S-12-6 tests.
type RouteInfoForTest struct {
	Method      string
	Pattern     string
	OperationID string
	Auth        string
	RepoScoped  bool
	OrgScoped   bool
	Permission  string
	Level       string
	Stub        bool
}

// RoutesForTest exposes the route table to external tests.
func RoutesForTest() []RouteInfoForTest {
	routes := routeTable()
	out := make([]RouteInfoForTest, 0, len(routes))
	for _, r := range routes {
		out = append(out, RouteInfoForTest{
			Method:      r.Method,
			Pattern:     r.Pattern,
			OperationID: r.OperationID,
			Auth:        string(r.Auth),
			RepoScoped:  r.RepoScoped,
			OrgScoped:   r.OrgScoped,
			Permission:  r.Permission,
			Level:       r.Level,
			Stub:        r.Stub,
		})
	}
	return out
}

// SpecSliceForTest exposes the embedded OpenAPI slice to external tests.
func SpecSliceForTest() []byte {
	return specSliceJSON
}

// MatchRouteForTest reports the route matched by method and API path (without
// the /api/v3 prefix).
func MatchRouteForTest(method, path string) (operationID, pattern string, ok bool) {
	r, _ := matchRoute(method, path)
	if r == nil {
		return "", "", false
	}
	return r.OperationID, r.Pattern, true
}
