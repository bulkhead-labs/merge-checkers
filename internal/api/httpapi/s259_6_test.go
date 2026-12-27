package httpapi_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/bulkhead-labs/merge-checkers/internal/checks"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
)

// webFirstAdmin stands for the first admin's person id in the web's policy
// files.
const webFirstAdmin = "$FIRST_ADMIN"

func readWebPolicyFile(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "..", "web", "src", "policy", filepath.FromSlash(name)))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// requireWebFirstPolicy checks that web/src/policy/firstPolicy.json is the
// policy GET /v1/policy returned right after the first key was enrolled, with
// only the person id replaced.
func requireWebFirstPolicy(t *testing.T, policyView []byte, personID string) {
	t.Helper()
	var view struct {
		Policy any `json:"policy"`
	}
	if err := json.Unmarshal([]byte(strings.ReplaceAll(string(policyView), personID, webFirstAdmin)), &view); err != nil {
		t.Fatal(err)
	}
	var web any
	if err := json.Unmarshal(readWebPolicyFile(t, "firstPolicy.json"), &web); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(view.Policy, web) {
		served, _ := json.MarshalIndent(view.Policy, "", "  ")
		t.Errorf("web/src/policy/firstPolicy.json is not the policy a new install starts with.\n"+
			"Update it, and check that every starter sentence in web/src/policy/setup.ts and web/src/screens/Setup.tsx is still true.\nserved:\n%s", served)
	}
}

// TestS_259_6_WebPolicyFixturesAreValid keeps the policies the web tests use
// real: each one must be a policy the server would accept.
func TestS_259_6_WebPolicyFixturesAreValid(t *testing.T) {
	personID := "per_" + strings.Repeat("a", 32)
	decode := func(raw []byte) engine.Policy {
		t.Helper()
		dec := json.NewDecoder(strings.NewReader(strings.ReplaceAll(string(raw), webFirstAdmin, personID)))
		dec.DisallowUnknownFields()
		var policy engine.Policy
		if err := dec.Decode(&policy); err != nil {
			t.Fatalf("decode %s: %v", raw, err)
		}
		return policy
	}
	first := decode(readWebPolicyFile(t, "firstPolicy.json"))
	if err := checks.ValidateNewPolicy(first); err != nil {
		t.Errorf("firstPolicy.json: %v", err)
	}
	var rows []struct {
		Name   string          `json:"name"`
		Policy json.RawMessage `json:"policy"`
	}
	if err := json.Unmarshal(readWebPolicyFile(t, "testdata/notFirstPolicies.json"), &rows); err != nil {
		t.Fatal(err)
	}
	if len(rows) == 0 {
		t.Fatal("notFirstPolicies.json has no rows")
	}
	for _, row := range rows {
		policy := decode(row.Policy)
		if err := checks.ValidateNewPolicy(policy); err != nil {
			t.Errorf("%s: %v", row.Name, err)
		}
		if engine.HashPolicy(policy) == engine.HashPolicy(first) {
			t.Errorf("%s: same policy as firstPolicy.json", row.Name)
		}
	}
}
