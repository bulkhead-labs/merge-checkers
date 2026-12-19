package ghfake_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/ghfake"
	"github.com/bulkhead-labs/merge-checkers/internal/ghfake/ghfaketest"
	"github.com/google/go-github/v93/github"
)

func receivedByEvent(recs []ghfaketest.ReceivedDelivery, event string) []ghfaketest.ReceivedDelivery {
	var out []ghfaketest.ReceivedDelivery
	for _, d := range recs {
		if d.Event == event {
			out = append(out, d)
		}
	}
	return out
}

func TestS13_4_WebhookDeliveryAndSignatures(t *testing.T) {
	env := startEnv(t)
	setupS13Repo(t, env, "acme", "r1")
	alice := env.Client(t, env.Token(t, "alice"))
	ctx := context.Background()
	repo, _, err := alice.Repositories.Get(ctx, "acme", "r1")
	if err != nil {
		t.Fatalf("get repo: %v", err)
	}

	recv := ghfaketest.NewReceiver(t)
	active := true
	secret := "s3cret-value"
	hook, _, err := alice.Repositories.CreateHook(ctx, "acme", "r1", &github.Hook{
		Active: &active,
		Events: []string{"push", "pull_request", "check_run"},
		Config: &github.HookConfig{URL: github.String(recv.URL), ContentType: github.String("json"), Secret: github.String(secret)},
	})
	if err != nil {
		t.Fatalf("CreateHook: %v", err)
	}
	if got := hook.GetConfig().GetSecret(); got != "********" {
		t.Errorf("create hook config secret = %q, want ********", got)
	}
	flush(t, env)
	deliveries := recv.Deliveries()
	if len(deliveries) != 1 || deliveries[0].Event != "ping" {
		t.Fatalf("after create deliveries = %+v, want one ping", deliveries)
	}
	ping := deliveries[0]
	if !recv.Verify(secret, ping) {
		t.Errorf("ping signature did not verify")
	}
	if recv.Verify("wrong-secret", ping) {
		t.Errorf("ping verified with wrong secret")
	}
	if ping.DeliveryID == "" || ping.UserAgent != "GitHub-Hookshot/ghfake" || ping.HookID != fmt.Sprintf("%d", hook.GetID()) || ping.HookInstallationTargetType != "repository" || ping.HookInstallationTargetID != fmt.Sprintf("%d", repo.GetID()) {
		t.Errorf("ping headers = %+v", ping)
	}
	if ping.Header.Get("X-GitHub-Event") != "ping" || ping.Header.Get("X-Hub-Signature") != "" {
		t.Errorf("ping transport headers = %v", ping.Header)
	}

	// push
	env.Push(t, "alice", "acme", "r1", "main", map[string]any{"push.txt": "push\n"}, "push")
	flush(t, env)
	recv.Reset()
	// reset after ping and trigger again for concise event checks
	env.Push(t, "writer", "acme", "r1", "feature", map[string]any{"feature.txt": "feature\n"}, "feature")
	featureSHA := bareRef(t, env, "acme", "r1", "refs/heads/feature")
	writer := env.Client(t, env.Token(t, "writer"))
	if _, _, err := writer.PullRequests.Create(ctx, "acme", "r1", github.CreatePullRequest{Title: github.String("f"), Head: "feature", Base: "main"}); err != nil {
		t.Fatalf("create PR: %v", err)
	}
	app := env.NewApp(t, ghfaketest.DesignPermissions())
	inst := env.InstallApp(t, app, "acme", nil, nil)
	minter := newTokenMinter(t, env, app, inst.ID)
	checks := env.Client(t, minter.token(map[string]string{"checks": "write"}, []string{"r1"}))
	createCheckRun(t, checks, "acme", "r1", "merge-checkers", featureSHA, "completed", "success")
	flush(t, env)
	recs := recv.Deliveries()
	for _, ev := range []string{"push", "pull_request", "check_run"} {
		found := receivedByEvent(recs, ev)
		if len(found) == 0 {
			t.Errorf("no %s delivery: %+v", ev, recs)
			continue
		}
		for _, d := range found {
			if !recv.Verify(secret, d) {
				t.Errorf("%s delivery signature did not verify", ev)
			}
			if recv.Verify("other-secret", d) {
				t.Errorf("%s delivery verified with wrong secret", ev)
			}
			if d.Header.Get("X-Hub-Signature") != "" {
				t.Errorf("%s delivery carried SHA-1 signature header", ev)
			}
			var body map[string]any
			if err := json.Unmarshal(d.Body, &body); err != nil {
				t.Errorf("%s body not JSON: %v", ev, err)
			}
		}
	}

	// A hook without a secret gets no signature header.
	recv2 := ghfaketest.NewReceiver(t)
	hook2, _, err := alice.Repositories.CreateHook(ctx, "acme", "r1", &github.Hook{
		Active: &active,
		Events: []string{"push"},
		Config: &github.HookConfig{URL: github.String(recv2.URL), ContentType: github.String("json")},
	})
	if err != nil {
		t.Fatalf("CreateHook no secret: %v", err)
	}
	if hook2.GetConfig().GetSecret() != "" {
		t.Errorf("no-secret hook secret = %q, want empty", hook2.GetConfig().GetSecret())
	}
	flush(t, env)
	recv2.Reset()
	env.Push(t, "alice", "acme", "r1", "main", map[string]any{"nosig.txt": "x\n"}, "nosig")
	flush(t, env)
	recs2 := recv2.Deliveries()
	if len(recs2) != 1 || recs2[0].Event != "push" {
		t.Fatalf("no-secret hook deliveries = %+v, want one push", recs2)
	}
	if recs2[0].Signature != "" || recs2[0].Header.Get("X-Hub-Signature-256") != "" || recs2[0].Header.Get("X-Hub-Signature") != "" {
		t.Errorf("no-secret hook got signature headers: %v", recs2[0].Header)
	}
}

func TestS13_4_AppWebhookDeliveries(t *testing.T) {
	env := startEnv(t)
	setupS13Repo(t, env, "acme", "r1")
	ctx := context.Background()
	appA := env.NewApp(t, ghfaketest.DesignPermissions())
	appB := env.NewApp(t, ghfaketest.DesignPermissions())
	instA := env.InstallApp(t, appA, "acme", nil, nil)
	instB := env.InstallApp(t, appB, "acme", nil, nil)
	recvA := ghfaketest.NewReceiver(t)
	recvB := ghfaketest.NewReceiver(t)
	secretA, secretB := "app-a-secret", "app-b-secret"
	clientA := env.Client(t, ghfaketest.AppJWT(appA, time.Now()))
	clientB := env.Client(t, ghfaketest.AppJWT(appB, time.Now()))
	if _, _, err := clientA.Apps.UpdateHookConfig(ctx, github.HookConfig{URL: github.String(recvA.URL), ContentType: github.String("json"), Secret: github.String(secretA)}); err != nil {
		t.Fatalf("update app A hook config: %v", err)
	}
	if _, _, err := clientB.Apps.UpdateHookConfig(ctx, github.HookConfig{URL: github.String(recvB.URL), ContentType: github.String("json"), Secret: github.String(secretB)}); err != nil {
		t.Fatalf("update app B hook config: %v", err)
	}
	cfg, _, err := clientA.Apps.GetHookConfig(ctx)
	if err != nil {
		t.Fatalf("get app A hook config: %v", err)
	}
	if cfg.GetSecret() != "********" || cfg.GetURL() != recvA.URL || cfg.GetContentType() != "json" {
		t.Errorf("app A config = %+v", cfg)
	}

	env.Push(t, "alice", "acme", "r1", "main", map[string]any{"apppush.txt": "x\n"}, "app push")
	flush(t, env)
	for name, recv := range map[string]*ghfaketest.Receiver{"A": recvA, "B": recvB} {
		recs := receivedByEvent(recv.Deliveries(), "push")
		if len(recs) == 0 {
			t.Fatalf("App %s received no push delivery", name)
		}
		for _, d := range recs {
			var body map[string]any
			if err := json.Unmarshal(d.Body, &body); err != nil {
				t.Fatalf("decode push body: %v", err)
			}
			inst, _ := body["installation"].(map[string]any)
			wantID := instA.ID
			secret := secretA
			if name == "B" {
				wantID = instB.ID
				secret = secretB
			}
			if int64(anyInt64Test(inst["id"])) != wantID {
				t.Errorf("App %s push installation.id = %v, want %d", name, inst["id"], wantID)
			}
			if !recv.Verify(secret, d) {
				t.Errorf("App %s push signature did not verify", name)
			}
		}
	}
	recvA.Reset()
	recvB.Reset()

	// check_run goes only to the App that owns the run.
	minterA := newTokenMinter(t, env, appA, instA.ID)
	checksA := env.Client(t, minterA.token(map[string]string{"checks": "write"}, []string{"r1"}))
	mainSHA := bareRef(t, env, "acme", "r1", "refs/heads/main")
	createCheckRun(t, checksA, "acme", "r1", "merge-checkers", mainSHA, "completed", "success")
	flush(t, env)
	checkRecsA := receivedByEvent(recvA.Deliveries(), "check_run")
	if len(checkRecsA) == 0 {
		t.Fatalf("owning App received no check_run delivery")
	}
	for _, d := range checkRecsA {
		var body map[string]any
		_ = json.Unmarshal(d.Body, &body)
		inst, _ := body["installation"].(map[string]any)
		if int64(anyInt64Test(inst["id"])) != instA.ID {
			t.Errorf("check_run installation.id = %v, want %d", inst["id"], instA.ID)
		}
	}
	if recsB := receivedByEvent(recvB.Deliveries(), "check_run"); len(recsB) != 0 {
		t.Errorf("other App received %d check_run deliveries, want 0", len(recsB))
	}
}

func anyInt64Test(v any) int64 {
	switch n := v.(type) {
	case float64:
		return int64(n)
	case int64:
		return n
	case int:
		return int64(n)
	}
	return 0
}

func TestS13_4_StagedLostDeliveryAndFailures(t *testing.T) {
	t.Run("staged_loss", func(t *testing.T) {
		env := startEnvConfig(t, ghfake.Config{ControlToken: "control-token"})
		setupS13Repo(t, env, "acme", "r1")
		alice := env.Client(t, env.Token(t, "alice"))
		recv := ghfaketest.NewReceiver(t)
		active := true
		hook, _, err := alice.Repositories.CreateHook(context.Background(), "acme", "r1", &github.Hook{
			Active: &active,
			Events: []string{"push"},
			Config: &github.HookConfig{URL: github.String(recv.URL), ContentType: github.String("json")},
		})
		if err != nil {
			t.Fatalf("create hook: %v", err)
		}
		flush(t, env)
		recv.Reset()
		hookID := hook.GetID()

		env.Fake.DropDeliveries(ghfake.DeliveryFilter{Event: "push", HookID: hookID}, 1)
		env.Push(t, "alice", "acme", "r1", "main", map[string]any{"lost1.txt": "x\n"}, "lost1")
		flush(t, env)
		if len(recv.Deliveries()) != 0 {
			t.Fatalf("staged lost delivery reached receiver")
		}
		if status := findDeliveryStatus(env.Fake.Deliveries(), "push", hookID); status != "lost" {
			t.Fatalf("lost delivery status = %q, want lost", status)
		}

		// The control surface stages loss the same way.
		res := doHTTP(t, "POST", env.URL+"/_ghfake/v1/webhooks/drop", map[string]string{
			"Authorization": "Bearer control-token", "Content-Type": "application/json",
		}, []byte(fmt.Sprintf(`{"event":"push","hook_id":%d,"count":1}`, hookID)))
		if res.Status != http.StatusOK {
			t.Fatalf("control drop status = %d body=%s", res.Status, res.Body)
		}
		env.Push(t, "alice", "acme", "r1", "main", map[string]any{"lost2.txt": "x\n"}, "lost2")
		flush(t, env)
		if len(recv.Deliveries()) != 0 {
			t.Fatalf("control-staged lost delivery reached receiver")
		}
		lostCount := 0
		for _, d := range env.Fake.Deliveries() {
			if d.Event == "push" && d.HookID == hookID && d.Status == "lost" {
				lostCount++
			}
		}
		if lostCount != 2 {
			t.Fatalf("lost delivery count = %d, want 2", lostCount)
		}

		// The next delivery arrives normally.
		env.Push(t, "alice", "acme", "r1", "main", map[string]any{"next.txt": "x\n"}, "next")
		flush(t, env)
		if len(recv.Deliveries()) != 1 {
			t.Fatalf("next delivery count = %d, want 1", len(recv.Deliveries()))
		}
	})

	t.Run("receiver_failure_no_retry", func(t *testing.T) {
		env := startEnv(t)
		setupS13Repo(t, env, "acme", "r1")
		alice := env.Client(t, env.Token(t, "alice"))
		recv := ghfaketest.NewReceiver(t)
		active := true
		hook, _, err := alice.Repositories.CreateHook(context.Background(), "acme", "r1", &github.Hook{
			Active: &active,
			Events: []string{"push"},
			Config: &github.HookConfig{URL: github.String(recv.URL), ContentType: github.String("json")},
		})
		if err != nil {
			t.Fatalf("create hook: %v", err)
		}
		flush(t, env)
		recv.Reset()
		recv.SetStatus(http.StatusInternalServerError)
		env.Push(t, "alice", "acme", "r1", "main", map[string]any{"fail.txt": "x\n"}, "fail")
		flush(t, env)
		if len(recv.Deliveries()) != 1 {
			t.Fatalf("receiver attempts after 500 = %d, want 1 (no retry)", len(recv.Deliveries()))
		}
		recs := env.Fake.Deliveries()
		found := false
		for _, d := range recs {
			if d.Event == "push" && d.HookID == hook.GetID() {
				found = true
				if d.Status != "failed" || d.StatusCode != http.StatusInternalServerError {
					t.Errorf("failed delivery record = status %q code %d, want failed/500", d.Status, d.StatusCode)
				}
			}
		}
		if !found {
			t.Fatal("no push delivery record after receiver 500")
		}
		recv.SetStatus(http.StatusOK)
		env.Push(t, "alice", "acme", "r1", "main", map[string]any{"ok.txt": "x\n"}, "ok")
		flush(t, env)
		if len(recv.Deliveries()) != 2 {
			t.Fatalf("receiver deliveries after recovery = %d, want 2", len(recv.Deliveries()))
		}
		for _, d := range env.Fake.Deliveries() {
			if d.Event == "push" && d.HookID == hook.GetID() && d.Status == "delivered" {
				if d.StatusCode != http.StatusOK {
					t.Errorf("delivered record code = %d, want 200", d.StatusCode)
				}
			}
		}
	})
}

func findDeliveryStatus(recs []ghfake.Delivery, event string, hookID int64) string {
	status := ""
	for _, d := range recs {
		if d.Event == event && d.HookID == hookID {
			status = d.Status
		}
	}
	return status
}

func TestS13_4_Refusals(t *testing.T) {
	env := startEnv(t)
	setupS13Repo(t, env, "acme", "r1")
	alice := env.Client(t, env.Token(t, "alice"))
	ctx := context.Background()
	active := true
	cases := []struct {
		name string
		hurl string
		ct   string
	}{
		{"non_loopback", "http://example.com/hook", "json"},
		{"form_content_type", "http://127.0.0.1:1/hook", "form"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, resp, err := alice.Repositories.CreateHook(ctx, "acme", "r1", &github.Hook{
				Active: &active, Events: []string{"push"},
				Config: &github.HookConfig{URL: github.String(tc.hurl), ContentType: github.String(tc.ct)},
			})
			if err == nil || resp == nil || resp.StatusCode != http.StatusUnprocessableEntity {
				t.Fatalf("CreateHook %s: err=%v resp=%v, want 422", tc.name, err, resp)
			}
		})
	}
	app := env.NewApp(t, ghfaketest.DesignPermissions())
	appClient := env.Client(t, ghfaketest.AppJWT(app, time.Now()))
	if _, resp, err := appClient.Apps.UpdateHookConfig(ctx, github.HookConfig{URL: github.String("http://example.com/app"), ContentType: github.String("json")}); err == nil || resp.StatusCode != http.StatusUnprocessableEntity {
		t.Errorf("app config non-loopback: err=%v resp=%v, want 422", err, resp)
	}
	if _, resp, err := appClient.Apps.UpdateHookConfig(ctx, github.HookConfig{URL: github.String("http://127.0.0.1:1/app"), ContentType: github.String("form")}); err == nil || resp.StatusCode != http.StatusUnprocessableEntity {
		t.Errorf("app config form: err=%v resp=%v, want 422", err, resp)
	}
}

func TestS13_4_SecretsMaskedAndInMemoryOnly(t *testing.T) {
	env := startEnv(t)
	setupS13Repo(t, env, "acme", "r1")
	token := env.Token(t, "alice")
	alice := env.Client(t, token)
	recv := ghfaketest.NewReceiver(t)
	active := true
	oldSecret := "old-super-secret-value"
	hook, _, err := alice.Repositories.CreateHook(context.Background(), "acme", "r1", &github.Hook{
		Active: &active,
		Events: []string{"push"},
		Config: &github.HookConfig{URL: github.String(recv.URL), ContentType: github.String("json"), Secret: github.String(oldSecret)},
	})
	if err != nil {
		t.Fatalf("create hook: %v", err)
	}
	hookID := hook.GetID()
	flush(t, env)
	recv.Reset()
	got, _, err := alice.Repositories.GetHook(context.Background(), "acme", "r1", hookID)
	if err != nil {
		t.Fatalf("get hook: %v", err)
	}
	if got.GetConfig().GetSecret() != "********" {
		t.Errorf("GET hook secret = %q, want ********", got.GetConfig().GetSecret())
	}
	statePath := filepath.Join(env.Dir, "state.json")
	stateData, err := os.ReadFile(statePath)
	if err != nil {
		t.Fatalf("read state.json: %v", err)
	}
	if strings.Contains(string(stateData), oldSecret) {
		t.Fatalf("state.json contains the hook secret in plaintext")
	}

	// Close and reopen: the hook persists, the secret does not.
	env.Server.Close()
	if err := env.Fake.Close(); err != nil {
		t.Fatalf("close fake: %v", err)
	}
	env2 := ghfaketest.StartWithConfig(t, ghfake.Config{StateDir: env.Dir})
	env2.UseToken("alice", token)
	alice2 := env2.Client(t, token)
	reopened, _, err := alice2.Repositories.GetHook(context.Background(), "acme", "r1", hookID)
	if err != nil {
		t.Fatalf("get hook after reopen: %v", err)
	}
	if reopened.GetConfig().GetURL() != recv.URL || reopened.GetConfig().GetSecret() != "********" {
		t.Errorf("reopened hook config = %+v", reopened.GetConfig())
	}
	recv.Reset()
	env2.Push(t, "alice", "acme", "r1", "main", map[string]any{"after-reopen.txt": "x\n"}, "after reopen")
	flush(t, env2)
	if len(recv.Deliveries()) != 0 {
		t.Fatalf("hook with unavailable secret delivered %d unsigned requests", len(recv.Deliveries()))
	}
	status := ""
	for _, d := range env2.Fake.Deliveries() {
		if d.Event == "push" && d.HookID == hookID {
			status = d.Status
		}
	}
	if status != "secret unavailable" {
		t.Fatalf("delivery status after reopen = %q, want secret unavailable", status)
	}

	// PATCH sets a new secret in memory again.
	newSecret := "new-super-secret-value"
	patched, _, err := alice2.Repositories.EditHook(context.Background(), "acme", "r1", hookID, &github.Hook{
		Config: &github.HookConfig{Secret: github.String(newSecret)},
	})
	if err != nil {
		t.Fatalf("patch hook secret: %v", err)
	}
	if patched.GetConfig().GetSecret() != "********" {
		t.Errorf("PATCH hook secret = %q, want ********", patched.GetConfig().GetSecret())
	}
	env2.Push(t, "alice", "acme", "r1", "main", map[string]any{"resecret.txt": "x\n"}, "resecret")
	flush(t, env2)
	deliveries := recv.Deliveries()
	if len(deliveries) != 1 {
		t.Fatalf("after new secret deliveries = %d, want 1", len(deliveries))
	}
	if !recv.Verify(newSecret, deliveries[0]) {
		t.Errorf("delivery after PATCH did not verify with new secret")
	}
	if recv.Verify(oldSecret, deliveries[0]) {
		t.Errorf("delivery after PATCH verified with old secret")
	}
	stateData, err = os.ReadFile(statePath)
	if err != nil {
		t.Fatalf("read state.json again: %v", err)
	}
	for _, secret := range []string{oldSecret, newSecret} {
		if strings.Contains(string(stateData), secret) {
			t.Errorf("state.json contains secret %q", secret)
		}
	}
}
