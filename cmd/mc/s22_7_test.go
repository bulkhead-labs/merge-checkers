package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/bulkhead-labs/merge-checkers/internal/checkname"
	"io/fs"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/go-github/v93/github"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/bulkhead-labs/merge-checkers/internal/checks"
	"github.com/bulkhead-labs/merge-checkers/internal/devstack/devstacktest"
	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/flow"
	"github.com/bulkhead-labs/merge-checkers/internal/policystore"
	"github.com/bulkhead-labs/merge-checkers/internal/secrets"
	"github.com/bulkhead-labs/merge-checkers/internal/secrets/sopsage"
	"github.com/bulkhead-labs/merge-checkers/internal/store"
)

type secretScanReporter interface {
	Errorf(format string, args ...any)
}

// scanTreeForSecret walks root for mark and then re-reads
// ghfake/state.json, which ghfake rewrites through a temp file and rename.
// An entry that vanished (fs.ErrNotExist) is skipped because a file that is
// gone holds nothing at rest; any other error is returned. A file holding
// mark is reported through t.
func scanTreeForSecret(t secretScanReporter, root string, mark []byte, readFile func(string) ([]byte, error)) error {
	if readFile == nil {
		readFile = os.ReadFile
	}
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				return nil
			}
			return err
		}
		if d.IsDir() || !d.Type().IsRegular() {
			return nil
		}
		data, err := readFile(path)
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				return nil
			}
			return err
		}
		if bytes.Contains(data, mark) {
			t.Errorf("webhook secret found in stack file %s", path)
		}
		return nil
	})
	if err != nil {
		return err
	}
	// The rename target must exist, and reading it after the walk means
	// whatever a vanished temp file held is scanned (or a newer version).
	statePath := filepath.Join(root, "ghfake", "state.json")
	data, err := readFile(statePath)
	if err != nil {
		return fmt.Errorf("read ghfake state.json for secret scan: %w", err)
	}
	if bytes.Contains(data, mark) {
		t.Errorf("webhook secret found in stack file %s", statePath)
	}
	return nil
}

func TestS_22_7_RealStackFlowWebhookAndSecrets(t *testing.T) {
	sf := devstacktest.Start(t, devstacktest.Options{})
	if sf.App == nil || sf.App.URL == "" || sf.Signer == nil || sf.Signer.URL == "" || sf.AppID == "" {
		t.Fatalf("stack.json incomplete: %+v", sf)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()

	controlTokenBytes, err := os.ReadFile(filepath.Join(sf.StackDir, "ghfake", "control.token"))
	if err != nil {
		t.Fatalf("read control token: %v", err)
	}
	controlToken := strings.TrimSpace(string(controlTokenBytes))
	base := strings.TrimSuffix(sf.Ghfake.APIURL, "/api/v3/")
	drive := func(method, path string, body any, want int) []byte {
		t.Helper()
		status, data := controlCall(t, base, controlToken, method, path, body)
		if status != want {
			t.Fatalf("control %s %s status %d body %s, want %d", method, path, status, data, want)
		}
		return data
	}
	drive(http.MethodPost, "/orgs", map[string]string{"login": "acme"}, http.StatusCreated)
	drive(http.MethodPost, "/users", map[string]string{"login": "alice"}, http.StatusCreated)
	drive(http.MethodPut, "/roles", map[string]string{"user": "alice", "org": "acme", "role": "owner"}, http.StatusOK)
	tokData := drive(http.MethodPost, "/users/alice/token", nil, http.StatusCreated)
	var tokResp struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(tokData, &tokResp); err != nil || tokResp.Token == "" {
		t.Fatalf("user token response: %v %s", err, tokData)
	}
	drive(http.MethodPost, "/repos", map[string]any{"owner": "acme", "name": "app", "private": true}, http.StatusCreated)
	baseSHA, headSHA := s14PushCommits(t, sf.Ghfake.GitURL, tokResp.Token, "acme", "app")
	_ = baseSHA
	appID, err := strconv.ParseInt(sf.AppID, 10, 64)
	if err != nil {
		t.Fatalf("app id %q: %v", sf.AppID, err)
	}
	drive(http.MethodPost, "/installations", map[string]any{
		"app_id": appID, "account": "acme", "repos": []string{"acme/app"},
	}, http.StatusCreated)

	appDSN, err := store.DSNAs(sf.DatabaseURL, store.RoleApp)
	if err != nil {
		t.Fatal(err)
	}
	adminPool, err := pgxpool.New(ctx, sf.DatabaseURL)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(adminPool.Close)
	appPool, err := pgxpool.New(ctx, appDSN)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(appPool.Close)

	// Seed the first policy through the same store call mc init will use.
	if _, err := policystore.SeedFirst(ctx, appPool, events.NewLog(flow.Projectors()...), policystore.Seed{
		Org:    "acme",
		Actor:  "init",
		Policy: checks.M1Policy([]string{"alice"}, []string{"acme/app"}),
	}); err != nil {
		t.Fatalf("SeedFirst on stack: %v", err)
	}

	// Open a PR as alice; ghfake delivers the App webhook to serve, which
	// ingests, decides, runs the path rule on the worker and settles.
	client, err := github.NewClient(
		github.WithAuthToken(tokResp.Token),
		github.WithEnterpriseURLs(sf.Ghfake.APIURL, sf.Ghfake.APIURL),
	)
	if err != nil {
		t.Fatal(err)
	}
	pr, _, err := client.PullRequests.Create(ctx, "acme", "app", github.CreatePullRequest{
		Title: github.String("ordinary change"), Head: "feature", Base: "main",
	})
	if err != nil {
		t.Fatalf("create PR on stack: %v", err)
	}

	eventTypes := func(evs []map[string]any) []string {
		var out []string
		for _, ev := range evs {
			out = append(out, ev["_type"].(string))
		}
		return out
	}

	waitStackEvents := func(desc string, pred func([]map[string]any) bool) []map[string]any {
		t.Helper()
		deadline := time.Now().Add(30 * time.Second)
		ticker := time.NewTicker(50 * time.Millisecond)
		defer ticker.Stop()
		var last []map[string]any
		for {
			rows, err := adminPool.Query(ctx, `
				SELECT type, subject, writer, body FROM public.events
				WHERE org_id='acme' ORDER BY seq ASC`)
			if err != nil {
				t.Fatalf("query stack events: %v", err)
			}
			var evs []map[string]any
			for rows.Next() {
				var typ, subject, writer string
				var body []byte
				if err := rows.Scan(&typ, &subject, &writer, &body); err != nil {
					rows.Close()
					t.Fatal(err)
				}
				var env struct {
					Payload map[string]any `json:"payload"`
				}
				if err := json.Unmarshal(body, &env); err != nil {
					rows.Close()
					t.Fatal(err)
				}
				env.Payload["_type"] = typ
				env.Payload["_subject"] = subject
				env.Payload["_writer"] = writer
				evs = append(evs, env.Payload)
			}
			rows.Close()
			if err := rows.Err(); err != nil {
				t.Fatal(err)
			}
			last = evs
			if pred(evs) {
				return evs
			}
			if time.Now().After(deadline) {
				t.Fatalf("timed out waiting for %s on real stack; events=%v", desc, eventTypes(last))
			}
			<-ticker.C
		}
	}
	hasType := func(evs []map[string]any, typ string) map[string]any {
		for _, ev := range evs {
			if ev["_type"] == typ {
				return ev
			}
		}
		return nil
	}
	evs := waitStackEvents("real stack decision settled", func(evs []map[string]any) bool {
		for _, typ := range []string{
			facts.TypePRSnapshot, facts.TypePRInput, facts.TypeDecisionOpened,
			facts.TypeRunRecorded, facts.TypeVerdictRecorded,
			facts.TypeDecisionRecorded, facts.TypeSignerSettled,
		} {
			if hasType(evs, typ) == nil {
				return false
			}
		}
		return true
	})
	if hasType(evs, facts.TypeRepoIdentified) == nil {
		t.Error("real stack ingested PR without repo.identified")
	}
	var repoIdentityRows int
	if err := adminPool.QueryRow(ctx, `
		SELECT count(*) FROM public.repo_identities
		WHERE org_id = 'acme' AND name = 'app'`).Scan(&repoIdentityRows); err != nil {
		t.Fatalf("query stack repo_identities: %v", err)
	}
	if repoIdentityRows != 1 {
		t.Errorf("real stack repo_identities rows for app = %d, want 1 (serve ingest log must include keys.Projectors)", repoIdentityRows)
	}
	identityTx, err := appPool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		t.Fatalf("begin stack repo identity read: %v", err)
	}
	idx, err := facts.LoadRepoIndex(ctx, identityTx, "acme")
	identityTx.Rollback(context.Background())
	if err != nil {
		t.Fatalf("LoadRepoIndex on real stack: %v", err)
	}
	if _, ok := idx.LookupID("app"); !ok {
		t.Error("real stack repo index does not resolve app after serving ingest")
	}
	verdict := hasType(evs, facts.TypeVerdictRecorded)
	if verdict["kind"] != "pass" {
		t.Errorf("stack verdict kind = %v, want pass", verdict["kind"])
	}
	recorded := hasType(evs, facts.TypeDecisionRecorded)
	if recorded["outcome"] != "approved" || recorded["passes"] != true {
		t.Errorf("stack decision = %v, want approved/true", recorded)
	}
	settled := hasType(evs, facts.TypeSignerSettled)
	if settled["conclusion"] != "success" {
		t.Errorf("stack signer.settled conclusion = %v, want success", settled["conclusion"])
	}
	decisionID := settled["decision_id"].(string)
	// The success check run exists in ghfake for the PR head (state.json holds
	// public check-run records; the secret is never stored there).
	stateData, err := os.ReadFile(filepath.Join(sf.StackDir, "ghfake", "state.json"))
	if err != nil {
		t.Fatalf("read ghfake state.json: %v", err)
	}
	var ghState struct {
		CheckRuns map[string]struct {
			Name       string  `json:"name"`
			HeadSHA    string  `json:"head_sha"`
			Status     string  `json:"status"`
			Conclusion *string `json:"conclusion"`
			ExternalID *string `json:"external_id"`
		} `json:"check_runs"`
	}
	if err := json.Unmarshal(stateData, &ghState); err != nil {
		t.Fatalf("parse ghfake state.json: %v", err)
	}
	foundRun := false
	for _, r := range ghState.CheckRuns {
		conclusion := ""
		if r.Conclusion != nil {
			conclusion = *r.Conclusion
		}
		externalID := ""
		if r.ExternalID != nil {
			externalID = *r.ExternalID
		}
		if conclusion == "neutral" {
			t.Errorf("stack check run posted neutral")
		}
		if r.Name == checkname.ContextFor("main") && r.Status == "completed" && conclusion == "success" &&
			r.HeadSHA == headSHA && externalID == decisionID {
			foundRun = true
		}
	}
	if !foundRun {
		t.Errorf("stack ghfake missing success per-base check run for %s (pr %d)", decisionID, pr.GetNumber())
	}

	// The webhook secret never appears in stack.json, logs, files or any
	// stack process's environment or argv.
	ids, err := secrets.LoadIdentityFile(filepath.Join(sf.StackDir, "keys", "app.agekey"))
	if err != nil {
		t.Fatalf("load app age identity: %v", err)
	}
	bundle, err := sopsage.Load(filepath.Join(sf.StackDir, "secrets"), secrets.App, ids)
	if err != nil {
		t.Fatalf("load app secrets: %v", err)
	}
	secretBytes, err := bundle.Bytes(secrets.GitHubWebhookSecret)
	bundle.Destroy()
	if err != nil || len(secretBytes) == 0 {
		t.Fatalf("read app webhook secret: %v", err)
	}
	secret := string(secretBytes)
	clear(secretBytes)
	if len(secret) < 16 {
		t.Fatalf("webhook secret is unexpectedly short")
	}
	secretMark := []byte(secret)
	if err := scanTreeForSecret(t, sf.StackDir, secretMark, nil); err != nil {
		t.Fatalf("scan stack dir: %v", err)
	}
	// Check the supervisor and every role process environment/cmdline.
	checkProcess := func(pid int) {
		t.Helper()
		if pid <= 0 {
			return
		}
		for _, name := range []string{"environ", "cmdline"} {
			data, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), name))
			if err != nil {
				continue
			}
			if bytes.Contains(data, secretMark) {
				t.Errorf("webhook secret found in process %d %s", pid, name)
			}
		}
	}
	pids := map[string]int{}
	if data, err := os.ReadFile(filepath.Join(sf.StackDir, "supervisor.pid")); err == nil {
		var rec struct {
			PID int `json:"pid"`
		}
		if json.Unmarshal(data, &rec) == nil {
			pids["supervisor"] = rec.PID
		}
	}
	for name, pid := range s14RolePIDs(t, sf.StackDir) {
		pids[name] = pid
	}
	for name, pid := range pids {
		checkProcess(pid)
		_ = name
	}

	// Serve refuses to start when app.sops.yaml is missing.
	bin := buildMCS24(t)
	emptyDir := t.TempDir()
	refuseCtx, refuseCancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer refuseCancel()
	cmd := exec.CommandContext(refuseCtx, bin, "serve")
	cmd.Env = []string{
		"PATH=" + os.Getenv("PATH"),
		"HOME=" + os.Getenv("HOME"),
		"TMPDIR=" + os.Getenv("TMPDIR"),
		"MC_DATABASE_URL=" + appDSN,
		"MC_LISTEN_ADDR=127.0.0.1:0",
		"MC_GITHUB_API_URL=" + sf.Ghfake.APIURL,
		"MC_SECRETS_DIR=" + emptyDir,
		"MC_AGE_IDENTITY_FILE=" + filepath.Join(sf.StackDir, "keys", "app.agekey"),
	}
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	err = cmd.Run()
	if err == nil {
		t.Fatalf("mc serve started without webhook secret; output=%s", out.String())
	}
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) || exitErr.ExitCode() != 1 {
		t.Fatalf("mc serve missing secret error = %v; output=%s", err, out.String())
	}
	if strings.Contains(out.String(), `"event":"ready"`) {
		t.Errorf("mc serve printed ready without webhook secret")
	}
	if !strings.Contains(out.String(), "webhook secret") {
		t.Errorf("mc serve missing secret output = %q, want webhook secret error", out.String())
	}
}
