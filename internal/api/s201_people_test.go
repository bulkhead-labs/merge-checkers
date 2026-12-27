package api_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/bulkhead-labs/merge-checkers/internal/api"
	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
	"github.com/bulkhead-labs/merge-checkers/internal/enroll"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/keys"
)

func s201PeopleAddUnlinked(t *testing.T, ctx context.Context, app *pgxpool.Pool, org string, roles []string) string {
	t.Helper()
	personID, err := keys.NewPersonID()
	if err != nil {
		t.Fatal(err)
	}
	tx, err := app.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(context.Background())
	if _, err := keys.NewWriter(nil).AddPerson(ctx, tx, org, "init", personID, roles); err != nil {
		t.Fatalf("AddPerson %s: %v", personID, err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	return personID
}

func s201PeopleInsertInvite(t *testing.T, ctx context.Context, admin *pgxpool.Pool, org, personID, kind, login string, createdAt, expiresAt time.Time) (string, [32]byte) {
	t.Helper()
	sum := sha256.Sum256([]byte(fmt.Sprintf("%s:%s:%s:%d", kind, personID, login, createdAt.UnixNano())))
	inviteID := "inv_" + hex.EncodeToString(sum[:16])
	if _, err := admin.Exec(ctx, `
		INSERT INTO public.enroll_invites (
			org_id, invite_id, token_hash, kind, person_id, approved_github_login,
			expires_at, created_at, created_by
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 'init')`,
		org, inviteID, sum[:], kind, personID, login, expiresAt, createdAt); err != nil {
		t.Fatalf("insert %s invite for %s: %v", kind, personID, err)
	}
	return inviteID, sum
}

func TestS_201_7_ListPeopleFieldsAccessIsolationAndTamper(t *testing.T) {
	env := newS58Env(t, s58Options{
		extra: []extraKeyOpts{{Roles: []string{"member"}, Login: "carol", GitHubID: 43}},
	})
	carol := env.extras[0]

	// Waiting person with an applied person.add and an open invite.
	prBob := s201CreatePersonAdd(t, env, "bob", "member")
	s201Approve(t, env, prBob)
	bobID := s201AppliedPersonID(t, env, prBob.ProposalId)
	invBob, created, err := env.svc.CreateEnrollInvite(env.ctx, env.sessionP, prBob.ProposalId, "")
	if err != nil || !created {
		t.Fatalf("bob invite = %+v created=%v err=%v", invBob, created, err)
	}
	tokenBob := s126InviteToken(t, invBob.Url)

	// Waiting person whose invite was consumed: no open invite shows.
	prDave := s201CreatePersonAdd(t, env, "dave", "member")
	s201Approve(t, env, prDave)
	daveID := s201AppliedPersonID(t, env, prDave.ProposalId)
	invDave, created, err := env.svc.CreateEnrollInvite(env.ctx, env.sessionP, prDave.ProposalId, "")
	if err != nil || !created {
		t.Fatalf("dave invite = %+v created=%v err=%v", invDave, created, err)
	}
	if _, err := env.adminPool.Exec(env.ctx,
		`UPDATE public.enroll_invites SET consumed_at = $3 WHERE org_id = $1 AND invite_id = $2`,
		"acme", invDave.InviteId, env.clock.Now().UTC()); err != nil {
		t.Fatal(err)
	}

	// First-admin-like unlinked person added without a proposal: unknown
	// login "", no added_by_proposal_id, open bootstrap invite expiry.
	firstID := s201PeopleAddUnlinked(t, env.ctx, env.appPool, "acme", []string{"admin"})
	now := env.clock.Now().UTC()
	openExpiry := now.Add(enroll.DefaultInviteTTL).Truncate(time.Microsecond)
	firstInviteID, firstHash := s201PeopleInsertInvite(t, env.ctx, env.adminPool, "acme", firstID, "bootstrap", "firstlogin", now, openExpiry)

	// Unknown person with only an expired invite: no open invite shows.
	expiredID := s201PeopleAddUnlinked(t, env.ctx, env.appPool, "acme", []string{"member"})
	expiredInviteID, _ := s201PeopleInsertInvite(t, env.ctx, env.adminPool, "acme", expiredID, "bootstrap", "expiredlogin", now.Add(-time.Hour), now.Add(-time.Minute))

	// Deterministic sessions for both roles; capture expected verified times.
	carolSession := env.sessionFor(carol)
	var aliceAdded, aliceLinked, carolLinked time.Time
	if err := env.adminPool.QueryRow(env.ctx,
		`SELECT added_at, linked_at FROM public.persons WHERE org_id = 'acme' AND person_id = $1`, env.admin.personID).
		Scan(&aliceAdded, &aliceLinked); err != nil {
		t.Fatal(err)
	}
	if err := env.adminPool.QueryRow(env.ctx,
		`SELECT linked_at FROM public.persons WHERE org_id = 'acme' AND person_id = $1`, carol.personID).
		Scan(&carolLinked); err != nil {
		t.Fatal(err)
	}
	beforeEvents := env.countEvents()

	// Read bearer, propose bearer, admin session and member session all reach
	// ListPeople and see the same verified list; no events are appended.
	for _, tc := range []struct {
		name string
		p    api.Principal
	}{
		{"read bearer", env.readP},
		{"propose bearer", env.proposeP},
		{"admin session", env.sessionP},
		{"member session", carolSession},
	} {
		list, err := env.svc.ListPeople(env.ctx, tc.p)
		if err != nil {
			t.Fatalf("%s ListPeople: %v", tc.name, err)
		}
		if len(list.Items) != 6 {
			t.Fatalf("%s people = %d, want 6", tc.name, len(list.Items))
		}
		byID := map[string]apigen.PersonEntry{}
		for _, item := range list.Items {
			byID[item.PersonId] = item
		}
		alice, ok := byID[env.admin.personID]
		if !ok {
			t.Fatalf("%s missing alice", tc.name)
		}
		if alice.GithubLogin != "alice" || alice.GithubId == nil || *alice.GithubId != 42 ||
			alice.LinkStatus != apigen.Linked || alice.LinkedAt == nil || !alice.LinkedAt.Equal(aliceLinked.UTC()) ||
			len(alice.Roles) != 1 || alice.Roles[0] != "admin" ||
			!alice.AddedAt.Equal(aliceAdded.UTC()) || alice.AddedByProposalId != nil || alice.OpenInviteExpiresAt != nil {
			t.Errorf("%s alice = %+v", tc.name, alice)
		}
		carolEntry, ok := byID[carol.personID]
		if !ok {
			t.Fatalf("%s missing carol", tc.name)
		}
		if carolEntry.GithubLogin != "carol" || carolEntry.GithubId == nil || *carolEntry.GithubId != 43 ||
			carolEntry.LinkStatus != apigen.Linked || carolEntry.LinkedAt == nil || !carolEntry.LinkedAt.Equal(carolLinked.UTC()) ||
			len(carolEntry.Roles) != 1 || carolEntry.Roles[0] != "member" || carolEntry.AddedByProposalId != nil {
			t.Errorf("%s carol = %+v", tc.name, carolEntry)
		}
		bob, ok := byID[bobID]
		if !ok {
			t.Fatalf("%s missing bob", tc.name)
		}
		if bob.GithubLogin != "bob" || bob.GithubId != nil || bob.LinkStatus != apigen.AwaitingLink ||
			bob.LinkedAt != nil || len(bob.Roles) != 1 || bob.Roles[0] != "member" ||
			bob.AddedByProposalId == nil || *bob.AddedByProposalId != prBob.ProposalId ||
			bob.OpenInviteExpiresAt == nil || !bob.OpenInviteExpiresAt.Equal(invBob.ExpiresAt.UTC()) {
			t.Errorf("%s bob = %+v", tc.name, bob)
		}
		dave, ok := byID[daveID]
		if !ok {
			t.Fatalf("%s missing dave", tc.name)
		}
		if dave.GithubLogin != "dave" || dave.GithubId != nil || dave.LinkStatus != apigen.AwaitingLink ||
			dave.LinkedAt != nil || dave.AddedByProposalId == nil || *dave.AddedByProposalId != prDave.ProposalId ||
			dave.OpenInviteExpiresAt != nil {
			t.Errorf("%s dave = %+v", tc.name, dave)
		}
		first, ok := byID[firstID]
		if !ok {
			t.Fatalf("%s missing first admin", tc.name)
		}
		if first.GithubLogin != "" || first.GithubId != nil || first.LinkStatus != apigen.AwaitingLink ||
			first.LinkedAt != nil || len(first.Roles) != 1 || first.Roles[0] != "admin" ||
			first.AddedByProposalId != nil || first.OpenInviteExpiresAt == nil ||
			!first.OpenInviteExpiresAt.Equal(openExpiry) {
			t.Errorf("%s first = %+v", tc.name, first)
		}
		expired, ok := byID[expiredID]
		if !ok {
			t.Fatalf("%s missing expired person", tc.name)
		}
		if expired.GithubLogin != "" || expired.GithubId != nil || expired.LinkStatus != apigen.AwaitingLink ||
			expired.AddedByProposalId != nil || expired.OpenInviteExpiresAt != nil {
			t.Errorf("%s expired person = %+v", tc.name, expired)
		}
	}
	if got := env.countEvents(); got != beforeEvents {
		t.Errorf("ListPeople appended events: %d -> %d", beforeEvents, got)
	}

	// The serialized shape is exactly the documented fields and never carries
	// invite token material or key counts.
	list, err := env.svc.ListPeople(env.ctx, env.readP)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(list)
	if err != nil {
		t.Fatal(err)
	}
	var top map[string]json.RawMessage
	if err := json.Unmarshal(raw, &top); err != nil {
		t.Fatal(err)
	}
	if len(top) != 1 || top["items"] == nil {
		t.Errorf("PersonList top-level fields = %v, want only items", keysOfRaw(top))
	}
	var rawItems []map[string]any
	if err := json.Unmarshal(top["items"], &rawItems); err != nil {
		t.Fatal(err)
	}
	wantKeys := []string{
		"person_id", "roles", "added_at", "github_login", "github_id",
		"link_status", "linked_at", "added_by_proposal_id", "open_invite_expires_at",
	}
	for i, item := range rawItems {
		if len(item) != len(wantKeys) {
			t.Errorf("item %d fields = %v, want %v", i, item, wantKeys)
		}
		for _, k := range wantKeys {
			if _, ok := item[k]; !ok {
				t.Errorf("item %d missing field %q: %v", i, k, item)
			}
		}
	}
	body := string(raw)
	for _, secret := range []string{
		tokenBob, invBob.Url, invBob.InviteId, invDave.InviteId,
		firstInviteID, expiredInviteID, hex.EncodeToString(firstHash[:]),
		"key_count", "credential_count", "open_invite_token",
	} {
		if strings.Contains(body, secret) {
			t.Errorf("ListPeople body leaks %q", secret)
		}
	}

	// Another org's people never appear.
	seedKeyWorld(t, env.ctx, env.appPool, "other", keyWorldOpts{GitHubLogin: "mallory", GitHubID: 57, CounterStep: 1})
	_, otherReadP := issueAndAuth(t, env.ctx, env.appPool, "other", api.ScopeRead)
	otherList, err := env.svc.ListPeople(env.ctx, otherReadP)
	if err != nil {
		t.Fatalf("other ListPeople: %v", err)
	}
	if len(otherList.Items) != 1 || otherList.Items[0].GithubLogin != "mallory" ||
		otherList.Items[0].PersonId == env.admin.personID || otherList.Items[0].PersonId == bobID {
		t.Errorf("other org people = %+v", otherList)
	}

	// Missing auth is refused by the service.
	if _, err := env.svc.ListPeople(env.ctx, api.Principal{}); !errors.Is(err, api.ErrUnauthenticated) {
		t.Errorf("zero principal ListPeople = %v, want ErrUnauthenticated", err)
	}

	// Tampered person projection, roster and link/proposal facts fail closed.
	if _, err := env.adminPool.Exec(env.ctx,
		`UPDATE public.persons SET github_login = 'mallory' WHERE org_id = 'acme' AND person_id = $1`, env.admin.personID); err != nil {
		t.Fatal(err)
	}
	if _, err := env.svc.ListPeople(env.ctx, env.readP); !errors.Is(err, api.ErrChainInvalid) {
		t.Errorf("tampered link projection ListPeople = %v, want ErrChainInvalid", err)
	}
	if _, err := env.adminPool.Exec(env.ctx,
		`UPDATE public.persons SET github_login = 'alice' WHERE org_id = 'acme' AND person_id = $1`, env.admin.personID); err != nil {
		t.Fatal(err)
	}

	if _, err := env.adminPool.Exec(env.ctx,
		`UPDATE public.persons SET roles = ARRAY['member']::text[] WHERE org_id = 'acme' AND person_id = $1`, env.admin.personID); err != nil {
		t.Fatal(err)
	}
	if _, err := env.svc.ListPeople(env.ctx, env.readP); !errors.Is(err, api.ErrChainInvalid) {
		t.Errorf("tampered roles projection ListPeople = %v, want ErrChainInvalid", err)
	}
	if _, err := env.adminPool.Exec(env.ctx,
		`UPDATE public.persons SET roles = ARRAY['admin']::text[] WHERE org_id = 'acme' AND person_id = $1`, env.admin.personID); err != nil {
		t.Fatal(err)
	}

	// Tamper a roster event body (person.added) and a waiting person's
	// applied proposal projection; both must fail closed.
	var addedSeq int64
	var oldAddedBody []byte
	if err := env.adminPool.QueryRow(env.ctx,
		`SELECT seq, body FROM public.events WHERE org_id = 'acme' AND type = $1 AND subject = $2`,
		facts.TypePersonAdded, env.admin.personID).Scan(&addedSeq, &oldAddedBody); err != nil {
		t.Fatal(err)
	}
	if _, err := env.adminPool.Exec(env.ctx, `ALTER TABLE public.events DISABLE TRIGGER ALL`); err != nil {
		t.Fatal(err)
	}
	if _, err := env.adminPool.Exec(env.ctx,
		`UPDATE public.events SET body = $3 WHERE org_id = $1 AND seq = $2`, "acme", addedSeq, []byte(`{}`)); err != nil {
		t.Fatal(err)
	}
	if _, err := env.svc.ListPeople(env.ctx, env.readP); !errors.Is(err, api.ErrChainInvalid) {
		t.Errorf("tampered person.added fact ListPeople = %v, want ErrChainInvalid", err)
	}
	if _, err := env.adminPool.Exec(env.ctx,
		`UPDATE public.events SET body = $3 WHERE org_id = $1 AND seq = $2`, "acme", addedSeq, oldAddedBody); err != nil {
		t.Fatal(err)
	}

	var oldActionBody []byte
	if err := env.adminPool.QueryRow(env.ctx,
		`SELECT action_body FROM public.proposals WHERE org_id = 'acme' AND proposal_id = $1`, prBob.ProposalId).
		Scan(&oldActionBody); err != nil {
		t.Fatal(err)
	}
	if _, err := env.adminPool.Exec(env.ctx,
		`UPDATE public.proposals SET action_body = $3 WHERE org_id = $1 AND proposal_id = $2`,
		"acme", prBob.ProposalId, []byte(`{"tampered":true}`)); err != nil {
		t.Fatal(err)
	}
	if _, err := env.svc.ListPeople(env.ctx, env.readP); !errors.Is(err, api.ErrChainInvalid) {
		t.Errorf("tampered applied person.add proposal ListPeople = %v, want ErrChainInvalid", err)
	}
	if _, err := env.adminPool.Exec(env.ctx,
		`UPDATE public.proposals SET action_body = $3 WHERE org_id = $1 AND proposal_id = $2`,
		"acme", prBob.ProposalId, oldActionBody); err != nil {
		t.Fatal(err)
	}

	// Restored data reads cleanly again.
	if _, err := env.svc.ListPeople(env.ctx, env.readP); err != nil {
		t.Errorf("restored ListPeople = %v, want nil", err)
	}
}

func keysOfRaw(m map[string]json.RawMessage) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}
