package ghfake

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
