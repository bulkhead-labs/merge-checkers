package signer

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/keys"
	"github.com/bulkhead-labs/merge-checkers/internal/store"
	"github.com/bulkhead-labs/merge-checkers/internal/webauthn/webauthntest"
)

func TestS_57_3_ImportGraph(t *testing.T) {
	const module = "github.com/bulkhead-labs/merge-checkers/"
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("go", "list", "-deps", module+"internal/signer")
	cmd.Dir = root
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("go list -deps internal/signer: %v\n%s", err, out)
	}
	found := map[string]bool{}
	for _, dep := range strings.Fields(string(out)) {
		found[dep] = true
		if strings.HasPrefix(dep, "github.com/go-webauthn/") ||
			strings.HasPrefix(dep, "github.com/fxamacker/cbor") ||
			strings.Contains(strings.ToLower(dep), "cbor") ||
			dep == module+"internal/webauthn/webauthntest" {
			t.Errorf("internal/signer depends on forbidden package %s", dep)
		}
	}
	for _, want := range []string{module + "internal/webauthn", module + "internal/facts"} {
		if !found[want] {
			t.Errorf("internal/signer does not depend on %s", want)
		}
	}

	cmd = exec.Command("go", "list", "-deps", module+"cmd/mc")
	cmd.Dir = root
	out, err = cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("go list -deps cmd/mc: %v\n%s", err, out)
	}
	for _, dep := range strings.Fields(string(out)) {
		if dep == module+"internal/webauthn/webauthntest" {
			t.Errorf("cmd/mc links %s", dep)
		}
	}
}

func s57AppendKeys(t *testing.T, env *testEnv, drafts ...events.Draft) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	tx, err := env.appPool.Begin(ctx)
	if err != nil {
		t.Fatalf("begin key append: %v", err)
	}
	defer tx.Rollback(context.Background())
	if _, err := keys.NewLog().Append(ctx, tx, env.org, drafts...); err != nil {
		t.Fatalf("append key events: %v", err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatalf("commit key events: %v", err)
	}
}

func s57EventCountsByType(t *testing.T, env *testEnv) map[string]int {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	rows, err := env.adminPool.Query(ctx, `SELECT type, count(*) FROM public.events WHERE org_id = $1 GROUP BY type`, env.org)
	if err != nil {
		t.Fatalf("count events by type: %v", err)
	}
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var typ string
		var n int
		if err := rows.Scan(&typ, &n); err != nil {
			t.Fatalf("scan event counts: %v", err)
		}
		out[typ] = n
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("event count rows: %v", err)
	}
	return out
}

func s57ProjectionCounts(t *testing.T, env *testEnv) map[string]int {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	out := map[string]int{}
	for _, table := range []string{"gate_rp", "persons", "credentials", "nonce_uses", "sessions"} {
		var n int
		if err := env.adminPool.QueryRow(ctx, `SELECT count(*) FROM public.`+table).Scan(&n); err != nil {
			t.Fatalf("count %s: %v", table, err)
		}
		out[table] = n
	}
	return out
}

func TestS_57_3_SignerRoleProcess(t *testing.T) {
	p1 := s57PersonID(1)
	p := s57Policy(p1)
	env := newTestEnv(t, nil)
	env.seedPolicy(p)
	k, id := decisionFor(p, "app", 1, env.head, env.base)
	env.seedSnapshot(defaultSnapshot("app", 1, env.head, env.base))
	env.seedVerdicts(id, makeVerdict(id, "review", engine.VerdictDeny, 100))

	signedAt := time.Now().UTC().Truncate(time.Microsecond)
	action := engine.ReleaseAction{
		Action:     "release",
		Org:        k.Org,
		Repo:       k.Repo,
		PR:         1,
		Head:       k.Head,
		Base:       k.Base,
		BaseRef:    k.BaseRef,
		Decision:   id,
		PolicyHash: k.PolicyHash,
		Nonce:      "nonce-process",
		Expires:    signedAt.Add(time.Hour).Unix(),
	}
	digest, err := action.Digest()
	if err != nil {
		t.Fatalf("action.Digest: %v", err)
	}
	c := s57NewCred(t, s57AuthOpts(), p1, 0, s57RP, s57Origin)
	a, raw := s57Sign(t, c, digest, webauthntest.Mutate{})
	drafts := []events.Draft{
		s57DraftRP(),
		s57DraftPerson(p1),
		s57DraftLink(p1, s57Login, s57GitHubID),
		s57DraftEnroll(c),
		s57DraftAsserted(c.CredentialID, p1, action.Nonce, s57Count(a), facts.PurposeRelease, id),
		s57DraftRelease(id, action, signedAt, raw),
	}
	for i := range drafts {
		drafts[i].At = signedAt
	}
	s57AppendKeys(t, env, drafts...)

	beforeEvents := s57EventCountsByType(t, env)
	beforeProjections := s57ProjectionCounts(t, env)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	pr, pw := io.Pipe()
	errCh := make(chan error, 1)
	go func() {
		err := Run(ctx, RoleConfig{
			DatabaseURL:  env.db.DSNAs(store.RoleSigner),
			ListenAddr:   "127.0.0.1:0",
			GitHubAPIURL: env.fake.APIURL,
			AppID:        strconv.FormatInt(env.ghApp.ID, 10),
			Signer:       env.appSigner,
		}, pw)
		_ = pw.Close()
		errCh <- err
	}()
	lineCh := make(chan string, 1)
	readErrCh := make(chan error, 1)
	go func() {
		line, err := bufio.NewReader(pr).ReadString('\n')
		if err != nil {
			readErrCh <- err
			return
		}
		lineCh <- line
	}()
	var ready struct {
		Event string `json:"event"`
		URL   string `json:"url"`
	}
	select {
	case line := <-lineCh:
		if err := json.Unmarshal([]byte(line), &ready); err != nil {
			t.Fatalf("decode ready line %q: %v", line, err)
		}
	case err := <-readErrCh:
		t.Fatalf("signer.Run closed stdout before ready: %v", err)
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for signer ready line")
	}
	if ready.Event != "ready" || ready.URL == "" {
		t.Fatalf("ready line = %+v, want event ready and url", ready)
	}
	t.Cleanup(func() {
		cancel()
		_ = pr.Close()
		select {
		case err := <-errCh:
			if err != nil {
				t.Errorf("signer.Run returned error on shutdown: %v", err)
			}
		case <-time.After(10 * time.Second):
			t.Errorf("signer.Run did not stop after cancel")
		}
	})

	client, err := NewClient(ready.URL, nil)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	resp, err := client.Settle(ctx, settleReq(k, id, 1))
	if err != nil {
		t.Fatalf("settle through signer role: %v", err)
	}
	if resp.Conclusion != "success" {
		t.Fatalf("conclusion = %q, want success (reasons %v)", resp.Conclusion, resp.Reasons)
	}
	run := env.latestRun(env.head)
	if run.GetConclusion() != "success" || !titleMatches(run.GetOutput().GetTitle(), "Released") {
		t.Errorf("check run = %q/%q, want success/Released", run.GetConclusion(), run.GetOutput().GetTitle())
	}
	settled := env.signerSettledFacts()
	if len(settled) != 1 || settled[0]["passes"] != true || settled[0]["conclusion"] != "success" ||
		settled[0]["outcome"] != "held" {
		t.Errorf("signer.settled = %v, want passes=true success held", settled)
	}

	afterEvents := s57EventCountsByType(t, env)
	for typ, n := range beforeEvents {
		want := n
		if typ == facts.TypeSignerSettled {
			want++
		}
		if afterEvents[typ] != want {
			t.Errorf("event type %s count %d -> %d, want %d", typ, n, afterEvents[typ], want)
		}
	}
	if afterEvents[facts.TypeSignerSettled] != beforeEvents[facts.TypeSignerSettled]+1 {
		t.Errorf("signer.settled count = %d, want %d", afterEvents[facts.TypeSignerSettled], beforeEvents[facts.TypeSignerSettled]+1)
	}
	for typ, n := range afterEvents {
		if _, existed := beforeEvents[typ]; !existed && typ != facts.TypeSignerSettled {
			t.Errorf("signer appended unexpected event type %s (%d rows)", typ, n)
		}
	}
	afterProjections := s57ProjectionCounts(t, env)
	for table, n := range beforeProjections {
		if afterProjections[table] != n {
			t.Errorf("projection %s count %d -> %d, signer must not write it", table, n, afterProjections[table])
		}
	}

	// The signer role still cannot write credential or nonce projections.
	ctx2, cancel2 := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel2()
	denied := []string{
		`INSERT INTO public.nonce_uses (org_id, credential_id, nonce, seq, purpose, action, at) VALUES ('acme', 'AQ', 'other', 1, 'release', 'dec', now())`,
		`UPDATE public.nonce_uses SET purpose = 'release'`,
		`INSERT INTO public.credentials (org_id, credential_id, person_id, alg, public_key, aaguid, backup_eligible, usable_after, sign_count, enrolled_seq, enrolled_at) VALUES ('acme', 'AQ', 'per_00000000000000000000000000000001', -7, '\x01', repeat('0', 32), false, 0, 0, 1, now())`,
		`UPDATE public.credentials SET sign_count = sign_count + 1`,
	}
	for _, stmt := range denied {
		tx, err := env.signerPool.Begin(ctx2)
		if err != nil {
			t.Fatalf("begin signer write check: %v", err)
		}
		_, err = tx.Exec(ctx2, stmt)
		_ = tx.Rollback(context.Background())
		if err == nil || !strings.Contains(err.Error(), "permission denied") {
			t.Errorf("mc_signer %q: err = %v, want permission denied", stmt, err)
		}
	}
}
