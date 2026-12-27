package httpapi_test

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/api"
	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
	"github.com/bulkhead-labs/merge-checkers/internal/api/apitest"
	"github.com/bulkhead-labs/merge-checkers/internal/api/httpapi"
	"github.com/bulkhead-labs/merge-checkers/internal/enroll"
	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/keys"
	"github.com/bulkhead-labs/merge-checkers/internal/proposals"
	"github.com/bulkhead-labs/merge-checkers/internal/webauthn/webauthntest"
)

func TestS_201_7_HTTPListPeopleAccessFieldsNoStoreAndIsolation(t *testing.T) {
	admin, app, ctx := testDB(t)
	seedHTTPPolicy(t, ctx, app, "acme")
	world := seedHTTPKeyWorld(t, ctx, app, "acme", httpWorldOpts{
		GitHubLogin: "alice", GitHubID: 42, CounterStep: 1,
	})
	clock := newFakeClock(time.Now().UTC().Truncate(time.Second))
	srv := apitest.NewServer(t, app, httpapi.Options{Now: clock.Now})
	auth := api.NewAuthenticatorWithClock(app, clock.Now)
	svc := api.NewServiceWithClock(app, clock.Now)

	readToken := issueToken(t, ctx, app, "acme", api.ScopeRead, time.Hour)
	proposeToken := issueToken(t, ctx, app, "acme", api.ScopePropose, time.Hour)
	revokedToken := issueToken(t, ctx, app, "acme", api.ScopeRead, time.Hour)
	if err := apitest.RevokeToken(ctx, app, "acme", revokedToken); err != nil {
		t.Fatalf("RevokeToken: %v", err)
	}
	proposeP, err := auth.Authenticate(ctx, proposeToken)
	if err != nil {
		t.Fatalf("Authenticate propose: %v", err)
	}
	sessionToken, _, _ := httpSignIn(t, ctx, srv.URL, world)
	sessionP, err := auth.AuthenticateSession(ctx, sessionToken)
	if err != nil {
		t.Fatalf("AuthenticateSession: %v", err)
	}

	// Create and approve a real person.add proposal, then mint its invite.
	pr, created, err := svc.CreateProposal(ctx, proposeP, proposals.ActionRequest{
		Type: "person.add", GitHubLogin: "bob", Roles: []string{"member"},
	}, "")
	if err != nil || !created {
		t.Fatalf("CreateProposal person.add = %+v created=%v err=%v", pr, created, err)
	}
	challenge, err := base64.RawURLEncoding.DecodeString(pr.Digest)
	if err != nil {
		t.Fatal(err)
	}
	assertion, err := world.auth.GetAssertion(world.rpID, world.origin, challenge, webauthntest.Mutate{})
	if err != nil {
		t.Fatal(err)
	}
	b64 := base64.RawURLEncoding.EncodeToString
	wire := facts.ReleaseAssertion{
		CredentialID:      b64(assertion.CredentialID),
		AuthenticatorData: b64(assertion.AuthenticatorData),
		ClientDataJSON:    b64(assertion.ClientDataJSON),
		Signature:         b64(assertion.Signature),
	}
	if len(assertion.UserHandle) > 0 {
		wire.UserHandle = b64(assertion.UserHandle)
	}
	approved, err := svc.ApproveProposal(ctx, sessionP, pr.ProposalId, wire, "")
	if err != nil || approved.Status != apigen.ProposalStatusApplied {
		t.Fatalf("ApproveProposal = %+v err=%v", approved, err)
	}
	var appliedBody []byte
	if err := admin.QueryRow(ctx,
		`SELECT body FROM public.events WHERE org_id = 'acme' AND type = $1 AND subject = $2 ORDER BY seq DESC LIMIT 1`,
		facts.TypeProposalApplied, pr.ProposalId).Scan(&appliedBody); err != nil {
		t.Fatal(err)
	}
	var envl struct {
		Payload facts.ProposalApplied `json:"payload"`
	}
	if err := json.Unmarshal(appliedBody, &envl); err != nil || envl.Payload.PersonID == "" {
		t.Fatalf("decode applied person id: %v", err)
	}
	bobID := envl.Payload.PersonID
	invBob, created, err := svc.CreateEnrollInvite(ctx, sessionP, pr.ProposalId, "")
	if err != nil || !created {
		t.Fatalf("CreateEnrollInvite = %+v created=%v err=%v", invBob, created, err)
	}
	tokenBob := strings.TrimPrefix(invBob.Url[strings.Index(invBob.Url, "#token="):], "#token=")

	// First-admin-like unlinked person with an open bootstrap invite.
	firstID, err := keys.NewPersonID()
	if err != nil {
		t.Fatal(err)
	}
	tx, err := app.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := keys.NewWriter(nil).AddPerson(ctx, tx, "acme", "init", firstID, []string{"member"}); err != nil {
		tx.Rollback(context.Background())
		t.Fatalf("AddPerson: %v", err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	now := clock.Now().UTC().Truncate(time.Microsecond)
	openExpiry := now.Add(enroll.DefaultInviteTTL)
	sum := sha256.Sum256([]byte("bootstrap:" + firstID))
	firstInviteID := "inv_" + hex.EncodeToString(sum[:16])
	if _, err := admin.Exec(ctx, `
		INSERT INTO public.enroll_invites (
			org_id, invite_id, token_hash, kind, person_id, approved_github_login,
			expires_at, created_at, created_by
		) VALUES ('acme', $1, $2, 'bootstrap', $3, 'firstlogin', $4, $5, 'init')`,
		firstInviteID, sum[:], firstID, openExpiry, now); err != nil {
		t.Fatalf("insert bootstrap invite: %v", err)
	}

	countEvents := func() int {
		t.Helper()
		var n int
		if err := admin.QueryRow(ctx, `SELECT count(*) FROM public.events WHERE org_id = 'acme'`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	beforeEvents := countEvents()

	for _, tc := range []struct {
		name string
		opts reqOpts
	}{
		{"read bearer", reqOpts{method: http.MethodGet, path: "/v1/people", headers: map[string]string{"Authorization": "Bearer " + readToken}}},
		{"propose bearer", reqOpts{method: http.MethodGet, path: "/v1/people", headers: map[string]string{"Authorization": "Bearer " + proposeToken}}},
		{"session", reqOpts{method: http.MethodGet, path: "/v1/people", cookies: []*http.Cookie{sessionCookieReq(sessionToken)}}},
	} {
		resp, data := doReq(t, ctx, srv.URL, tc.opts)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("%s status = %d body=%s, want 200", tc.name, resp.StatusCode, data)
		}
		if ct := resp.Header.Get("Content-Type"); ct != "application/json" {
			t.Errorf("%s Content-Type = %q", tc.name, ct)
		}
		if cc := resp.Header.Get("Cache-Control"); cc != "no-store" {
			t.Errorf("%s Cache-Control = %q", tc.name, cc)
		}
		var list apigen.PersonList
		if err := json.Unmarshal(data, &list); err != nil {
			t.Fatalf("%s decode: %v", tc.name, err)
		}
		if len(list.Items) != 3 {
			t.Fatalf("%s items = %d, want 3", tc.name, len(list.Items))
		}
		byID := map[string]apigen.PersonEntry{}
		for _, item := range list.Items {
			byID[item.PersonId] = item
		}
		alice := byID[world.personID]
		if alice.GithubLogin != "alice" || alice.GithubId == nil || *alice.GithubId != 42 ||
			alice.LinkStatus != apigen.Linked || alice.LinkedAt == nil || alice.AddedByProposalId != nil ||
			len(alice.Roles) != 1 || alice.Roles[0] != "admin" {
			t.Errorf("%s alice = %+v", tc.name, alice)
		}
		bob := byID[bobID]
		if bob.GithubLogin != "bob" || bob.GithubId != nil || bob.LinkStatus != apigen.AwaitingLink ||
			bob.LinkedAt != nil || bob.AddedByProposalId == nil || *bob.AddedByProposalId != pr.ProposalId ||
			bob.OpenInviteExpiresAt == nil || !bob.OpenInviteExpiresAt.Equal(invBob.ExpiresAt.UTC()) {
			t.Errorf("%s bob = %+v", tc.name, bob)
		}
		first := byID[firstID]
		if first.GithubLogin != "" || first.GithubId != nil || first.LinkStatus != apigen.AwaitingLink ||
			first.AddedByProposalId != nil || first.OpenInviteExpiresAt == nil ||
			!first.OpenInviteExpiresAt.Equal(openExpiry) {
			t.Errorf("%s first = %+v", tc.name, first)
		}
		raw := string(data)
		for _, secret := range []string{tokenBob, invBob.Url, invBob.InviteId, firstInviteID, hex.EncodeToString(sum[:])} {
			if strings.Contains(raw, secret) {
				t.Errorf("%s body leaks %q", tc.name, secret)
			}
		}
		for _, keyName := range []string{"token", "url", "invite_id", "token_hash", "key_count", "credential_count"} {
			if strings.Contains(raw, `"`+keyName+`"`) {
				t.Errorf("%s body has unexpected field %q", tc.name, keyName)
			}
		}
	}
	if got := countEvents(); got != beforeEvents {
		t.Errorf("GET /v1/people appended events: %d -> %d", beforeEvents, got)
	}

	// Missing and revoked credentials are refused.
	resp, data := doReq(t, ctx, srv.URL, reqOpts{method: http.MethodGet, path: "/v1/people"})
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("no credential status = %d body=%s, want 401", resp.StatusCode, data)
	}
	if p := decodeProblemBody(t, resp, data); p.Code != apigen.ProblemCodeUnauthenticated {
		t.Errorf("no credential problem = %+v", p)
	}
	resp, data = doReq(t, ctx, srv.URL, reqOpts{method: http.MethodGet, path: "/v1/people", headers: map[string]string{"Authorization": "Bearer " + revokedToken}})
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("revoked token status = %d body=%s, want 401", resp.StatusCode, data)
	}

	// Cross-org isolation: another org's read token sees only its own person.
	other := seedHTTPKeyWorld(t, ctx, app, "other", httpWorldOpts{GitHubLogin: "mallory", GitHubID: 57, UsableAfter: 4102444800})
	otherToken := issueToken(t, ctx, app, "other", api.ScopeRead, time.Hour)
	resp, data = doReq(t, ctx, srv.URL, reqOpts{method: http.MethodGet, path: "/v1/people", headers: map[string]string{"Authorization": "Bearer " + otherToken}})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("other org status = %d body=%s", resp.StatusCode, data)
	}
	var otherList apigen.PersonList
	if err := json.Unmarshal(data, &otherList); err != nil {
		t.Fatal(err)
	}
	if len(otherList.Items) != 1 || otherList.Items[0].PersonId != other.personID ||
		otherList.Items[0].GithubLogin != "mallory" {
		t.Errorf("other org people = %+v", otherList)
	}

	// A tampered projection fails closed with 500 chain_invalid and no-store.
	if _, err := admin.Exec(ctx, `UPDATE public.persons SET github_login = 'mallory' WHERE org_id = 'acme' AND person_id = $1`, world.personID); err != nil {
		t.Fatal(err)
	}
	resp, data = doReq(t, ctx, srv.URL, reqOpts{method: http.MethodGet, path: "/v1/people", headers: map[string]string{"Authorization": "Bearer " + readToken}})
	if resp.StatusCode != http.StatusInternalServerError {
		t.Fatalf("tampered status = %d body=%s, want 500", resp.StatusCode, data)
	}
	if p := decodeProblemBody(t, resp, data); p.Code != apigen.ProblemCodeChainInvalid {
		t.Errorf("tampered problem = %+v", p)
	}
	if cc := resp.Header.Get("Cache-Control"); cc != "no-store" {
		t.Errorf("tampered Cache-Control = %q, want no-store", cc)
	}

	// Restore the link projection, then link the waiting bob end to end: the
	// next GET /v1/people reports linked with github_id/linked_at set and no
	// added_by_proposal_id.
	if _, err := admin.Exec(ctx,
		`UPDATE public.persons SET github_login = 'alice' WHERE org_id = 'acme' AND person_id = $1`,
		world.personID); err != nil {
		t.Fatal(err)
	}
	log := events.NewLog(keys.Projectors()...)
	log.Clock = clock.Now
	tx, err = app.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := keys.NewWriter(log).LinkGitHub(ctx, tx, "acme", "app", bobID, "bob", 98765); err != nil {
		tx.Rollback(context.Background())
		t.Fatalf("LinkGitHub bob: %v", err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	resp, data = doReq(t, ctx, srv.URL, reqOpts{method: http.MethodGet, path: "/v1/people", headers: map[string]string{"Authorization": "Bearer " + readToken}})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("linked status = %d body=%s, want 200", resp.StatusCode, data)
	}
	var linkedList apigen.PersonList
	if err := json.Unmarshal(data, &linkedList); err != nil {
		t.Fatal(err)
	}
	var linkedBob *apigen.PersonEntry
	for i := range linkedList.Items {
		if linkedList.Items[i].PersonId == bobID {
			linkedBob = &linkedList.Items[i]
		}
	}
	if linkedBob == nil {
		t.Fatal("linked list missing bob")
	}
	if linkedBob.GithubLogin != "bob" || linkedBob.GithubId == nil || *linkedBob.GithubId != 98765 ||
		linkedBob.LinkStatus != apigen.Linked || linkedBob.LinkedAt == nil ||
		linkedBob.AddedByProposalId != nil {
		t.Errorf("linked bob = %+v", *linkedBob)
	}
}
