package engine

import "testing"

func TestS_14_2_ClassPathsInPolicyHashAndValidation(t *testing.T) {
	checks := []Check{{ID: "review", Mode: ModeRequired, Weight: 1}}
	p := policyWith(checks, "alice")
	baseHash := HashPolicy(p)
	if baseHash == "" {
		t.Fatal("HashPolicy returned empty for a valid policy")
	}

	// An empty class path map is omitted and does not change the hash.
	empty := p
	empty.ClassPaths = map[ChangeClass][]string{}
	if got := HashPolicy(empty); got != baseHash {
		t.Errorf("empty ClassPaths changed policy hash: %s vs %s", got, baseHash)
	}

	withPaths := p
	withPaths.ClassPaths = map[ChangeClass][]string{
		ClassSensitive:  {"auth"},
		ClassPrivileged: {".github/workflows"},
	}
	if err := ValidatePolicy(withPaths); err != nil {
		t.Fatalf("ValidatePolicy with class paths: %v", err)
	}
	pathHash := HashPolicy(withPaths)
	if pathHash == "" || pathHash == baseHash {
		t.Errorf("ClassPaths did not change policy hash: base=%s with=%s", baseHash, pathHash)
	}
	changedPaths := withPaths
	changedPaths.ClassPaths = map[ChangeClass][]string{
		ClassSensitive:  {"payments"},
		ClassPrivileged: {".github/workflows"},
	}
	if HashPolicy(changedPaths) == pathHash {
		t.Error("different ClassPaths produced the same policy hash")
	}

	bad := []map[ChangeClass][]string{
		{ClassOrdinary: {"src"}},
		{ChangeClass("bogus"): {"src"}},
		{ClassSensitive: {""}},
		{ClassSensitive: {"/etc/passwd"}},
		{ClassSensitive: {"a//b"}},
		{ClassSensitive: {"a/../b"}},
		{ClassSensitive: {"./a"}},
		{ClassSensitive: {"a/"}},
		{ClassSensitive: {"Auth"}},
		{ClassSensitive: {"a\\b"}},
		{ClassSensitive: {"a%2fb"}},
		{ClassSensitive: {"a\x00b"}},
		{ClassSensitive: {"a\xffb"}},
		{ClassPrivileged: {".github/workflows", ".github/workflows"}},
	}
	for i, cp := range bad {
		q := p
		q.ClassPaths = cp
		if err := ValidatePolicy(q); err == nil {
			t.Errorf("case %d: ValidatePolicy accepted invalid ClassPaths %v", i, cp)
		}
	}
}
