package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/bulkhead-labs/merge-checkers/internal/api"
	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
	"github.com/bulkhead-labs/merge-checkers/internal/api/apitest"
	"github.com/bulkhead-labs/merge-checkers/internal/devstack/devstacktest"
	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/store"
)

func TestS_23_6_RealStackServesEvents(t *testing.T) {
	sf := devstacktest.Start(t, devstacktest.Options{Roles: []string{"serve"}})
	if sf.App == nil || sf.App.URL == "" {
		t.Fatalf("stack.json missing app url: %+v", sf)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	appDSN, err := store.DSNAs(sf.DatabaseURL, store.RoleApp)
	if err != nil {
		t.Fatalf("DSNAs mc_app: %v", err)
	}
	appPool, err := pgxpool.New(ctx, appDSN)
	if err != nil {
		t.Fatalf("open mc_app pool: %v", err)
	}
	t.Cleanup(appPool.Close)

	token, err := apitest.IssueToken(ctx, appPool, "acme", api.ScopeRead, "tester", time.Hour)
	if err != nil {
		t.Fatalf("IssueToken on real stack: %v", err)
	}
	tx, err := appPool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := events.NewLog().Append(ctx, tx, "acme", events.Draft{
		Type: "fixture.added", Actor: "tester", Subject: "fixture",
		Payload: map[string]any{"marker": "stack-marker"},
	}); err != nil {
		_ = tx.Rollback(ctx)
		t.Fatalf("append event on real stack: %v", err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}

	client, err := apigen.NewClient(sf.App.URL+"/v1", apigen.WithRequestEditorFn(func(ctx context.Context, req *http.Request) error {
		req.Header.Set("Authorization", "Bearer "+token)
		return nil
	}))
	if err != nil {
		t.Fatalf("apigen.NewClient: %v", err)
	}
	streamCtx, streamCancel := context.WithTimeout(ctx, 10*time.Second)
	defer streamCancel()
	resp, err := client.StreamEvents(streamCtx, &apigen.StreamEventsParams{})
	if err != nil {
		t.Fatalf("stream events from real stack: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("stream status = %d", resp.StatusCode)
	}
	if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "text/event-stream") {
		t.Errorf("Content-Type = %q", ct)
	}
	sc := bufio.NewScanner(resp.Body)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	found := false
	for sc.Scan() {
		line := sc.Text()
		if !strings.HasPrefix(line, "data: ") {
			continue
		}
		var rec apigen.EventRecord
		if err := json.Unmarshal([]byte(strings.TrimPrefix(line, "data: ")), &rec); err != nil {
			t.Fatalf("decode EventRecord: %v", err)
		}
		if rec.Type == "fixture.added" && rec.Subject == "fixture" && rec.Org == "acme" {
			if rec.Payload["marker"] != "stack-marker" {
				t.Errorf("fixture payload = %v", rec.Payload)
			}
			found = true
			streamCancel()
			break
		}
	}
	if err := sc.Err(); err != nil && !errors.Is(err, context.Canceled) && streamCtx.Err() == nil && !found {
		t.Fatalf("scan SSE: %v", err)
	}
	if !found {
		t.Fatal("appended event did not arrive over SSE from the real stack")
	}

	// Neither the plaintext token nor any mct_ secret appears in server logs
	// or event bodies; the database stores only the hash.
	logPath := filepath.Join(sf.StackDir, "logs", "serve.log")
	if data, err := os.ReadFile(logPath); err == nil {
		if strings.Contains(string(data), token) || strings.Contains(string(data), "mct_") {
			t.Errorf("serve log contains token material")
		}
	} else if !os.IsNotExist(err) {
		t.Fatalf("read serve log: %v", err)
	}
	adminPool, err := pgxpool.New(ctx, sf.DatabaseURL)
	if err != nil {
		t.Fatalf("open admin pool: %v", err)
	}
	t.Cleanup(adminPool.Close)
	rows, err := adminPool.Query(ctx, `SELECT body FROM public.events WHERE org_id = 'acme'`)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var body []byte
		if err := rows.Scan(&body); err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(body, []byte(token)) {
			t.Errorf("event body contains plaintext token")
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
}

func TestS_23_6_ServeRefusesSuperuserAndOwnerDSNs(t *testing.T) {
	sf := devstacktest.Start(t, devstacktest.Options{Roles: []string{"none"}})
	bin := buildMCS24(t)
	ownerDSN, err := store.DSNAs(sf.DatabaseURL, store.RoleOwner)
	if err != nil {
		t.Fatalf("DSNAs mc_owner: %v", err)
	}
	baseEnv := []string{
		"PATH=" + os.Getenv("PATH"),
		"HOME=" + os.Getenv("HOME"),
		"TMPDIR=" + os.Getenv("TMPDIR"),
		"MC_LISTEN_ADDR=127.0.0.1:0",
		"MC_GITHUB_API_URL=" + sf.Ghfake.APIURL,
		"MC_SECRETS_DIR=" + filepath.Join(sf.StackDir, "secrets"),
		"MC_AGE_IDENTITY_FILE=" + filepath.Join(sf.StackDir, "keys", "app.agekey"),
	}
	for name, dsn := range map[string]string{
		"superuser": sf.DatabaseURL,
		"mc_owner":  ownerDSN,
	} {
		t.Run(name, func(t *testing.T) {
			rctx, rcancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer rcancel()
			cmd := exec.CommandContext(rctx, bin, "serve")
			cmd.Env = append(append([]string{}, baseEnv...), "MC_DATABASE_URL="+dsn)
			out, err := cmd.CombinedOutput()
			if err == nil {
				t.Fatalf("mc serve succeeded with %s DSN; output=%s", name, out)
			}
			var exitErr *exec.ExitError
			if !errors.As(err, &exitErr) {
				t.Fatalf("mc serve run: %v\n%s", err, out)
			}
			if exitErr.ExitCode() != 1 {
				t.Errorf("exit code = %d, want 1; output=%s", exitErr.ExitCode(), out)
			}
			if strings.Contains(string(out), `"event":"ready"`) {
				t.Errorf("mc serve printed ready with %s DSN", name)
			}
			if !strings.Contains(string(out), "mc_app") && !strings.Contains(string(out), "mc_owner") {
				t.Errorf("refusal output = %q, want role name", out)
			}
		})
	}
}
