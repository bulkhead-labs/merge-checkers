package github_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	gh "github.com/bulkhead-labs/merge-checkers/internal/github"
)

func TestS_236_6_GetPullParsesBaseRepoID(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/repos/acme/app/pulls/7" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"number": 7,
			"state":  "open",
			"user":   map[string]any{"login": "alice", "id": 1},
			"head": map[string]any{
				"ref":  "feature",
				"sha":  "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
				"repo": map[string]any{"id": 99, "name": "fork", "owner": map[string]any{"login": "bob"}},
			},
			"base": map[string]any{
				"ref":  "main",
				"sha":  "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
				"repo": map[string]any{"id": 12345, "name": "app", "owner": map[string]any{"login": "acme"}},
			},
		})
	}))
	defer srv.Close()
	client, err := gh.New(srv.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	ic, err := client.InstallationClient("tok")
	if err != nil {
		t.Fatal(err)
	}
	res, err := ic.GetPull(context.Background(), "acme", "app", 7)
	if err != nil {
		t.Fatalf("GetPull: %v", err)
	}
	if res.Pull.BaseRepo.ID != 12345 || res.Pull.BaseRepo.Owner != "acme" || res.Pull.BaseRepo.Name != "app" {
		t.Errorf("BaseRepo = %+v, want id 12345 acme/app", res.Pull.BaseRepo)
	}
	if res.Pull.HeadRepo.ID != 99 || res.Pull.HeadRepo.Name != "fork" || res.Pull.HeadRepo.Owner != "bob" {
		t.Errorf("HeadRepo = %+v, want id 99 bob/fork", res.Pull.HeadRepo)
	}
}
