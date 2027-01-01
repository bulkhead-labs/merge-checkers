package tokenadmin_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/api"
	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
	"github.com/bulkhead-labs/merge-checkers/internal/api/httpapi"
	"github.com/bulkhead-labs/merge-checkers/internal/pgtest"
	"github.com/bulkhead-labs/merge-checkers/internal/store"
	"github.com/bulkhead-labs/merge-checkers/internal/tokenadmin"
)

func TestS_36_1_IssueRevokeListThroughEvents(t *testing.T) {
	db := pgtest.NewDB(t)
	adminPool := db.Pool(t)
	appPool := db.PoolAs(t, store.RoleApp)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	if err := tokenadmin.RequireAppRole(ctx, appPool); err != nil {
		t.Fatalf("RequireAppRole(mc_app): %v", err)
	}
	var wrong *tokenadmin.WrongRoleError
	if err := tokenadmin.RequireAppRole(ctx, adminPool); !errors.As(err, &wrong) {
		t.Fatalf("RequireAppRole(admin) = %v, want WrongRoleError", err)
	}

	admin, err := tokenadmin.New(appPool, tokenadmin.ActorHostCLI)
	if err != nil {
		t.Fatalf("tokenadmin.New: %v", err)
	}
	issued, err := admin.Issue(ctx, "acme", api.ScopeRead, "ci-bot", time.Hour)
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	if !strings.HasPrefix(issued.Token, api.TokenPrefix) || issued.TokenID == "" || issued.Owner != "ci-bot" {
		t.Fatalf("issued = %+v", issued)
	}

	// Stored hash equals sha256(token), Authenticate succeeds, and the event
	// actor is host-cli.
	var storedHash []byte
	if err := adminPool.QueryRow(ctx, `SELECT hash FROM public.api_tokens WHERE org_id='acme' AND token_id=$1`, issued.TokenID).Scan(&storedHash); err != nil {
		t.Fatalf("read stored hash: %v", err)
	}
	wantHash := sha256.Sum256([]byte(issued.Token))
	if !bytes.Equal(storedHash, wantHash[:]) {
		t.Errorf("stored hash != sha256(token)")
	}
	auth := api.NewAuthenticator(appPool)
	p, err := auth.Authenticate(ctx, issued.Token)
	if err != nil {
		t.Fatalf("Authenticate: %v", err)
	}
	if p.Org != "acme" || p.TokenID != issued.TokenID || p.Scope != api.ScopeRead {
		t.Errorf("principal = %+v", p)
	}
	var actor string
	if err := adminPool.QueryRow(ctx, `SELECT actor FROM public.events WHERE org_id='acme' AND type='api_token.issued' AND subject=$1`, issued.TokenID).Scan(&actor); err != nil {
		t.Fatalf("read issued event: %v", err)
	}
	if actor != tokenadmin.ActorHostCLI {
		t.Errorf("issued event actor = %q, want %q", actor, tokenadmin.ActorHostCLI)
	}

	// No plaintext token ever appears in the event bodies or projection.
	rows, err := adminPool.Query(ctx, `SELECT body FROM public.events WHERE org_id='acme'`)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var body []byte
		if err := rows.Scan(&body); err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(body, []byte(issued.Token)) || bytes.Contains(body, []byte("mct_")) {
			t.Errorf("event body leaked token plaintext")
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}

	// Expired token status.
	expired, err := admin.Issue(ctx, "acme", api.ScopePropose, "old-ci", -time.Minute)
	if err != nil {
		t.Fatalf("Issue expired: %v", err)
	}
	list, err := admin.List(ctx, "acme")
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	byID := map[string]tokenadmin.Token{}
	for _, tok := range list {
		byID[tok.TokenID] = tok
	}
	if byID[issued.TokenID].Status != tokenadmin.StatusActive {
		t.Errorf("issued status = %q, want active", byID[issued.TokenID].Status)
	}
	if byID[expired.TokenID].Status != tokenadmin.StatusExpired {
		t.Errorf("expired status = %q, want expired", byID[expired.TokenID].Status)
	}

	// Revoke is idempotent, appends one event, and Authenticate then fails.
	already, err := admin.Revoke(ctx, "acme", issued.TokenID)
	if err != nil || already {
		t.Fatalf("Revoke first = already=%v err=%v", already, err)
	}
	if _, err := auth.Authenticate(ctx, issued.Token); !errors.Is(err, api.ErrUnauthenticated) {
		t.Errorf("Authenticate after revoke = %v, want ErrUnauthenticated", err)
	}
	var revokedEvents int
	if err := adminPool.QueryRow(ctx, `SELECT count(*) FROM public.events WHERE org_id='acme' AND type='api_token.revoked' AND subject=$1`, issued.TokenID).Scan(&revokedEvents); err != nil {
		t.Fatal(err)
	}
	if revokedEvents != 1 {
		t.Fatalf("api_token.revoked events = %d, want 1", revokedEvents)
	}
	already, err = admin.Revoke(ctx, "acme", issued.TokenID)
	if err != nil || !already {
		t.Fatalf("Revoke second = already=%v err=%v", already, err)
	}
	var revokedEventsAfter int
	if err := adminPool.QueryRow(ctx, `SELECT count(*) FROM public.events WHERE org_id='acme' AND type='api_token.revoked' AND subject=$1`, issued.TokenID).Scan(&revokedEventsAfter); err != nil {
		t.Fatal(err)
	}
	if revokedEventsAfter != 1 {
		t.Errorf("second revoke appended an event: count %d", revokedEventsAfter)
	}
	// Expired tokens can still be revoked.
	if already, err := admin.Revoke(ctx, "acme", expired.TokenID); err != nil || already {
		t.Errorf("revoke expired = already=%v err=%v", already, err)
	}
	list, err = admin.List(ctx, "acme")
	if err != nil {
		t.Fatalf("List after revoke: %v", err)
	}
	for _, tok := range list {
		if tok.TokenID == issued.TokenID {
			if tok.Status != tokenadmin.StatusRevoked || tok.RevokedAt == nil {
				t.Errorf("revoked token = %+v", tok)
			}
		}
	}
	if _, err := admin.Revoke(ctx, "acme", "tok_"+strings.Repeat("0", 32)); !errors.Is(err, tokenadmin.ErrNotFound) {
		t.Errorf("revoke unknown = %v, want ErrNotFound", err)
	}
	if _, err := admin.Revoke(ctx, "acme", "not-a-token"); !errors.Is(err, tokenadmin.ErrInvalidTokenID) {
		t.Errorf("revoke malformed = %v, want ErrInvalidTokenID", err)
	}
}

func TestS_36_1_RevokedTokenEndsOpenSSEAndJSONIs401(t *testing.T) {
	db := pgtest.NewDB(t)
	appPool := db.PoolAs(t, store.RoleApp)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	admin, err := tokenadmin.New(appPool, tokenadmin.ActorHostCLI)
	if err != nil {
		t.Fatal(err)
	}
	issued, err := admin.Issue(ctx, "acme", api.ScopeRead, "stream-test", time.Hour)
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	srv := httptest.NewServer(httpapi.NewServer(appPool, httpapi.Options{
		PollInterval:      20 * time.Millisecond,
		KeepAliveInterval: time.Second,
		WriteTimeout:      2 * time.Second,
	}).Handler())
	t.Cleanup(srv.Close)

	streamCtx, streamCancel := context.WithCancel(ctx)
	defer streamCancel()
	req, err := http.NewRequestWithContext(streamCtx, http.MethodGet, srv.URL+"/v1/events?after=0", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+issued.Token)
	req.Header.Set("Accept", "text/event-stream")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("open stream: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("stream status = %d", resp.StatusCode)
	}
	reader := bufio.NewReader(resp.Body)

	// Revoking through tokenadmin must end the open stream with the terminal
	// unauthenticated error event on the next poll.
	if already, err := admin.Revoke(ctx, "acme", issued.TokenID); err != nil || already {
		t.Fatalf("Revoke = already=%v err=%v", already, err)
	}
	problem := readTerminalSSEProblem(t, reader)
	if problem.Code != apigen.ProblemCodeUnauthenticated || problem.Status != http.StatusUnauthorized {
		t.Errorf("terminal problem = %+v, want 401 unauthenticated", problem)
	}

	// The next JSON page request gets a 401 problem+json.
	jreq, err := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/v1/events", nil)
	if err != nil {
		t.Fatal(err)
	}
	jreq.Header.Set("Authorization", "Bearer "+issued.Token)
	jreq.Header.Set("Accept", "application/json")
	jresp, err := http.DefaultClient.Do(jreq)
	if err != nil {
		t.Fatalf("JSON request: %v", err)
	}
	defer jresp.Body.Close()
	if jresp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("JSON status = %d, want 401", jresp.StatusCode)
	}
	var p apigen.Problem
	if err := json.NewDecoder(jresp.Body).Decode(&p); err != nil {
		t.Fatalf("decode problem: %v", err)
	}
	if p.Code != apigen.ProblemCodeUnauthenticated || p.Status != http.StatusUnauthorized {
		t.Errorf("JSON problem = %+v", p)
	}
}

func TestS_36_1_ExpiredTokenEndsOpenSSEAndJSONIs401(t *testing.T) {
	db := pgtest.NewDB(t)
	appPool := db.PoolAs(t, store.RoleApp)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	admin, err := tokenadmin.New(appPool, tokenadmin.ActorHostCLI)
	if err != nil {
		t.Fatal(err)
	}
	issued, err := admin.Issue(ctx, "acme", api.ScopeRead, "expiry-test", time.Hour)
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	// The server's clock passes the expiry only once the stream is open, however long that takes.
	var ahead atomic.Int64
	srv := httptest.NewServer(httpapi.NewServer(appPool, httpapi.Options{
		PollInterval:      20 * time.Millisecond,
		KeepAliveInterval: time.Second,
		WriteTimeout:      2 * time.Second,
		Now:               func() time.Time { return time.Now().Add(time.Duration(ahead.Load())) },
	}).Handler())
	t.Cleanup(srv.Close)

	streamCtx, streamCancel := context.WithCancel(ctx)
	defer streamCancel()
	req, err := http.NewRequestWithContext(streamCtx, http.MethodGet, srv.URL+"/v1/events", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+issued.Token)
	req.Header.Set("Accept", "text/event-stream")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("open stream: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("stream status = %d", resp.StatusCode)
	}
	ahead.Store(int64(2 * time.Hour))
	problem := readTerminalSSEProblem(t, bufio.NewReader(resp.Body))
	if problem.Code != apigen.ProblemCodeUnauthenticated {
		t.Errorf("terminal problem = %+v, want unauthenticated", problem)
	}
}

func readTerminalSSEProblem(t *testing.T, r *bufio.Reader) apigen.Problem {
	t.Helper()
	var eventName string
	var data []string
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			t.Fatalf("read SSE frame before terminal error: %v", err)
		}
		line = strings.TrimRight(line, "\r\n")
		if line == "" {
			if eventName == "error" {
				var p apigen.Problem
				if err := json.Unmarshal([]byte(strings.Join(data, "\n")), &p); err != nil {
					t.Fatalf("decode terminal problem %q: %v", strings.Join(data, "\n"), err)
				}
				return p
			}
			eventName, data = "", nil
			continue
		}
		field, value, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		value = strings.TrimPrefix(value, " ")
		switch field {
		case "event":
			eventName = value
		case "data":
			data = append(data, value)
		}
	}
}
