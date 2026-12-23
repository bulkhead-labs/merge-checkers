package github_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	gh "github.com/bulkhead-labs/merge-checkers/internal/github"
)

func TestS_129_RuleRawPreservesParameters(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`[{"id":3,"name":"merge-checkers","target":"branch","source_type":"Repository","source":"acme/app","enforcement":"active","bypass_actors":[],"conditions":{"ref_name":{"include":["refs/heads/main"]}},"rules":[{"type":"pull_request","parameters":{"allowed_merge_methods":["squash"],"required_approving_review_count":0}},{"type":"required_status_checks","parameters":{"required_status_checks":[{"context":"merge-checkers","integration_id":42}],"strict_required_status_checks_policy":false}}]}]`))
	}))
	defer srv.Close()
	client, err := gh.New(srv.URL+"/", nil)
	if err != nil {
		t.Fatal(err)
	}
	ic, err := client.InstallationClient("tok")
	if err != nil {
		t.Fatal(err)
	}
	defer ic.Clear()
	rulesets, _, err := ic.ListRepoRulesets(context.Background(), "acme", "app", false)
	if err != nil || len(rulesets) != 1 || len(rulesets[0].Rules) != 2 {
		t.Fatalf("ListRepoRulesets = %+v err=%v", rulesets, err)
	}
	pull := string(rulesets[0].Rules[0].Raw)
	if !strings.Contains(pull, `"allowed_merge_methods":["squash"]`) || !strings.Contains(pull, `"type":"pull_request"`) {
		t.Errorf("Rule.Raw lost pull_request parameters: %s", pull)
	}
	req := string(rulesets[0].Rules[1].Raw)
	if !strings.Contains(req, `"integration_id":42`) || !strings.Contains(req, `"context":"merge-checkers"`) {
		t.Errorf("Rule.Raw lost required_status_checks parameters: %s", req)
	}
}
