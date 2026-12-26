package ghfake_test

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/bulkhead-labs/merge-checkers/internal/ghfake"
	"github.com/bulkhead-labs/merge-checkers/internal/ghfake/ghfaketest"
)

func TestS_236_6_GhfakeRenameKeepsIDAndReusedNameGetsNewID(t *testing.T) {
	env := ghfaketest.StartWithConfig(t, ghfake.Config{ControlToken: "ctl_236"})
	env.CreateOrg(t, "acme")
	env.User(t, "alice")
	env.SetOrgRole(t, "alice", "acme", "owner")
	app := env.CreateRepo(t, "acme", "app", true)
	env.Push(t, "alice", "acme", "app", "main", map[string]any{"README.md": "base\n"}, "base")
	env.Push(t, "alice", "acme", "app", "feature", map[string]any{"feature.txt": "x\n"}, "feature")
	prNum := env.CreatePR(t, "alice", "acme", "app", "pr", "body", "feature", "main")

	body, _ := json.Marshal(map[string]string{"name": "web"})
	res := doControl(t, http.MethodPost, env.URL+"/_ghfake/v1/repos/acme/app/rename", "ctl_236", body)
	if res.Status != http.StatusOK {
		t.Fatalf("rename status = %d body=%s", res.Status, res.Body)
	}
	web, err := env.Fake.GetRepo("acme", "web")
	if err != nil {
		t.Fatalf("GetRepo web: %v", err)
	}
	if web.ID != app.ID || web.Name != "web" {
		t.Fatalf("renamed repo = %+v, want ID %d name web", web, app.ID)
	}
	if _, err := env.Fake.GetRepo("acme", "app"); err == nil {
		t.Error("old name still resolves in fake after rename")
	}
	client := env.Client(t, env.Token(t, "alice"))
	ctx := context.Background()
	pull, _, err := client.PullRequests.Get(ctx, "acme", "web", prNum)
	if err != nil {
		t.Fatalf("GetPull after rename: %v", err)
	}
	if pull.GetBase().GetRepo().GetID() != app.ID || pull.GetBase().GetRepo().GetName() != "web" {
		t.Errorf("pull base repo after rename = id %d name %q, want %d web",
			pull.GetBase().GetRepo().GetID(), pull.GetBase().GetRepo().GetName(), app.ID)
	}
	if _, resp, err := client.Repositories.Get(ctx, "acme", "app"); err == nil || resp == nil || resp.StatusCode != http.StatusNotFound {
		t.Errorf("GET old repo name = err %v resp %v, want 404", err, resp)
	}
	// A new repo with the old name gets a new ID.
	reused := env.CreateRepo(t, "acme", "app", true)
	if reused.ID == app.ID {
		t.Errorf("reused name got old ID %d", reused.ID)
	}
	// 404 for renaming an unknown repo, 422 for an existing target name.
	res = doControl(t, http.MethodPost, env.URL+"/_ghfake/v1/repos/acme/missing/rename", "ctl_236", body)
	if res.Status != http.StatusNotFound {
		t.Errorf("rename missing status = %d, want 404", res.Status)
	}
	body2, _ := json.Marshal(map[string]string{"name": "app"})
	res = doControl(t, http.MethodPost, env.URL+"/_ghfake/v1/repos/acme/web/rename", "ctl_236", body2)
	if res.Status != http.StatusUnprocessableEntity {
		t.Errorf("rename onto existing status = %d, want 422", res.Status)
	}
}
