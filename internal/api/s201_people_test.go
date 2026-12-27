package api_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/bulkhead-labs/merge-checkers/internal/api"
	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
	"github.com/bulkhead-labs/merge-checkers/internal/enroll"
	"github.com/bulkhead-labs/merge-checkers/internal/events"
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

	// A changed proposals row (status, applied columns or action_type) is a
	// chain mismatch: the proposal is found from verified events, not the
	// unverified projection columns, and every case fails closed.
	var bobAppliedSeq int64
	var bobAppliedAt time.Time
	if err := env.adminPool.QueryRow(env.ctx,
		`SELECT applied_seq, applied_at FROM public.proposals WHERE org_id = 'acme' AND proposal_id = $1`,
		prBob.ProposalId).Scan(&bobAppliedSeq, &bobAppliedAt); err != nil {
		t.Fatal(err)
	}
	restoreProposal := func() {
		t.Helper()
		if _, err := env.adminPool.Exec(env.ctx, `
			UPDATE public.proposals
			SET status = 'applied', action_type = 'person.add', applied_seq = $3, applied_at = $4
			WHERE org_id = $1 AND proposal_id = $2`,
			"acme", prBob.ProposalId, bobAppliedSeq, bobAppliedAt); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		name string
		sql  string
	}{
		{"status approved", `UPDATE public.proposals SET status = 'approved' WHERE org_id = $1 AND proposal_id = $2`},
		{"status superseded", `UPDATE public.proposals SET status = 'superseded' WHERE org_id = $1 AND proposal_id = $2`},
		{"status pending with applied columns null", `UPDATE public.proposals SET status = 'pending', applied_seq = NULL, applied_at = NULL WHERE org_id = $1 AND proposal_id = $2`},
		{"action_type key.enroll", `UPDATE public.proposals SET action_type = 'key.enroll' WHERE org_id = $1 AND proposal_id = $2`},
	} {
		if _, err := env.adminPool.Exec(env.ctx, tc.sql, "acme", prBob.ProposalId); err != nil {
			t.Fatalf("%s: tamper: %v", tc.name, err)
		}
		if _, err := env.svc.ListPeople(env.ctx, env.readP); !errors.Is(err, api.ErrChainInvalid) {
			t.Errorf("%s ListPeople = %v, want ErrChainInvalid", tc.name, err)
		}
		restoreProposal()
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

func s201AppendAppEvents(t *testing.T, env *s58Env, drafts ...events.Draft) {
	t.Helper()
	log := events.NewLog(keys.Projectors()...)
	log.Clock = env.clock.Now
	tx, err := env.appPool.Begin(env.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(context.Background())
	if _, err := log.Append(env.ctx, tx, "acme", drafts...); err != nil {
		t.Fatalf("append events: %v", err)
	}
	if err := tx.Commit(env.ctx); err != nil {
		t.Fatal(err)
	}
}

func TestS_201_23_ListPeopleRemovedAndRolesSetAccess(t *testing.T) {
	env := newS58Env(t, s58Options{
		extra: []extraKeyOpts{{Roles: []string{"member"}, Login: "carol", GitHubID: 43}},
	})
	// Removed person disappears from the list.
	removedID := s201PeopleAddUnlinked(t, env.ctx, env.appPool, "acme", []string{"member"})
	var removedAddedSeq int64
	if err := env.adminPool.QueryRow(env.ctx,
		`SELECT seq FROM public.events WHERE org_id = 'acme' AND type = $1 AND subject = $2`,
		facts.TypePersonAdded, removedID).Scan(&removedAddedSeq); err != nil {
		t.Fatal(err)
	}
	s201AppendAppEvents(t, env, events.Draft{
		Type: facts.TypePersonRemoved, Actor: "app", Subject: removedID,
		Payload: facts.PersonRemoved{
			PersonID: removedID, PreviousSeq: removedAddedSeq,
			RevokedCredentialIDs: []string{},
			ProposalID:           "prp_" + strings.Repeat("f", 32),
			Authority:            facts.Authority{Permission: facts.PermissionPeoplePropose, Seq: 1},
		},
	})
	list, err := env.svc.ListPeople(env.ctx, env.readP)
	if err != nil {
		t.Fatalf("ListPeople with removed person: %v", err)
	}
	for _, item := range list.Items {
		if item.PersonId == removedID {
			t.Errorf("removed person %s still listed: %+v", removedID, item)
		}
	}
	if len(list.Items) != 2 {
		t.Errorf("ListPeople items = %d, want 2 (alice + carol)", len(list.Items))
	}
	// Clearing the removal projection columns while the person.removed fact
	// exists fails closed.
	var removedSeq int64
	var removedAt time.Time
	if err := env.adminPool.QueryRow(env.ctx,
		`SELECT removed_seq, removed_at FROM public.persons WHERE org_id = 'acme' AND person_id = $1`,
		removedID).Scan(&removedSeq, &removedAt); err != nil {
		t.Fatal(err)
	}
	if _, err := env.adminPool.Exec(env.ctx,
		`UPDATE public.persons SET removed_seq = NULL, removed_at = NULL WHERE org_id = 'acme' AND person_id = $1`,
		removedID); err != nil {
		t.Fatal(err)
	}
	if _, err := env.svc.ListPeople(env.ctx, env.readP); !errors.Is(err, api.ErrChainInvalid) {
		t.Errorf("cleared removal columns ListPeople = %v, want ErrChainInvalid", err)
	}
	if _, err := env.adminPool.Exec(env.ctx,
		`UPDATE public.persons SET removed_seq = $2, removed_at = $3 WHERE org_id = 'acme' AND person_id = $1`,
		removedID, removedSeq, removedAt); err != nil {
		t.Fatal(err)
	}

	// Person with person.roles_set shows the access roles, and a changed
	// person_access projection row fails closed.
	accessID := s201PeopleAddUnlinked(t, env.ctx, env.appPool, "acme", []string{"member"})
	var accessAddedSeq int64
	if err := env.adminPool.QueryRow(env.ctx,
		`SELECT seq FROM public.events WHERE org_id = 'acme' AND type = $1 AND subject = $2`,
		facts.TypePersonAdded, accessID).Scan(&accessAddedSeq); err != nil {
		t.Fatal(err)
	}
	s201AppendAppEvents(t, env, events.Draft{
		Type: facts.TypePersonRolesSet, Actor: "app", Subject: accessID,
		Payload: facts.PersonRolesSet{
			PersonID: accessID, PreviousSeq: accessAddedSeq,
			Access: facts.Access{
				Grants:   []facts.Grant{{Role: facts.RoleAdmin, AllRepos: true}},
				Switches: []facts.PermissionSwitch{},
			},
			ProposalID: "prp_" + strings.Repeat("e", 32),
			Authority:  facts.Authority{Permission: facts.PermissionPeoplePropose, Seq: 1},
		},
	})
	list, err = env.svc.ListPeople(env.ctx, env.readP)
	if err != nil {
		t.Fatalf("ListPeople with roles_set person: %v", err)
	}
	var accessRoles []string
	for _, item := range list.Items {
		if item.PersonId == accessID {
			accessRoles = item.Roles
		}
	}
	if len(accessRoles) != 1 || accessRoles[0] != facts.RoleAdmin {
		t.Errorf("roles_set person roles = %v, want [admin]", accessRoles)
	}
	var oldAccess []byte
	var accessSeq int64
	if err := env.adminPool.QueryRow(env.ctx,
		`SELECT seq, access FROM public.person_access WHERE org_id = 'acme' AND person_id = $1`,
		accessID).Scan(&accessSeq, &oldAccess); err != nil {
		t.Fatal(err)
	}
	if _, err := env.adminPool.Exec(env.ctx,
		`UPDATE public.person_access SET access = $3 WHERE org_id = 'acme' AND person_id = $1 AND seq = $2`,
		accessID, accessSeq, []byte(`{"grants":[],"switches":[]}`)); err != nil {
		t.Fatal(err)
	}
	if _, err := env.svc.ListPeople(env.ctx, env.readP); !errors.Is(err, api.ErrChainInvalid) {
		t.Errorf("tampered person_access ListPeople = %v, want ErrChainInvalid", err)
	}
	if _, err := env.adminPool.Exec(env.ctx,
		`UPDATE public.person_access SET access = $3 WHERE org_id = 'acme' AND person_id = $1 AND seq = $2`,
		accessID, accessSeq, oldAccess); err != nil {
		t.Fatal(err)
	}
	if _, err := env.svc.ListPeople(env.ctx, env.readP); err != nil {
		t.Errorf("restored access ListPeople = %v, want nil", err)
	}
}

func TestS_201_24_ListPeopleLatestOpenInviteExpiry(t *testing.T) {
	env := newS58Env(t, s58Options{})
	now := env.clock.Now().UTC().Truncate(time.Microsecond)
	personID := s201PeopleAddUnlinked(t, env.ctx, env.appPool, "acme", []string{"member"})
	// Insert the latest-expiring open invite first, then an earlier one, and a
	// consumed invite with an even later expiry. Only the latest unconsumed
	// unexpired expiry must be reported.
	latestExpiry := now.Add(10 * time.Minute)
	earlierExpiry := now.Add(5 * time.Minute)
	s201PeopleInsertInvite(t, env.ctx, env.adminPool, "acme", personID, "bootstrap", "login-latest", now.Add(-2*time.Minute), latestExpiry)
	s201PeopleInsertInvite(t, env.ctx, env.adminPool, "acme", personID, "bootstrap", "login-later", now.Add(-1*time.Minute), earlierExpiry)
	consumedID, _ := s201PeopleInsertInvite(t, env.ctx, env.adminPool, "acme", personID, "bootstrap", "login-consumed", now.Add(-3*time.Minute), now.Add(30*time.Minute))
	if _, err := env.adminPool.Exec(env.ctx,
		`UPDATE public.enroll_invites SET consumed_at = $2 WHERE org_id = 'acme' AND invite_id = $1`,
		consumedID, now); err != nil {
		t.Fatal(err)
	}
	list, err := env.svc.ListPeople(env.ctx, env.readP)
	if err != nil {
		t.Fatal(err)
	}
	var got *time.Time
	for _, item := range list.Items {
		if item.PersonId == personID {
			got = item.OpenInviteExpiresAt
		}
	}
	if got == nil || !got.Equal(latestExpiry) {
		t.Errorf("open_invite_expires_at = %v, want %s (latest unexpired unconsumed)", got, latestExpiry)
	}
}

// s201QueryTracer counts database queries and rows returned while enabled.
type s201QueryTracer struct {
	mu      sync.Mutex
	on      bool
	queries int
	rows    int64
}

func (tr *s201QueryTracer) TraceQueryStart(ctx context.Context, _ *pgx.Conn, _ pgx.TraceQueryStartData) context.Context {
	return ctx
}

func (tr *s201QueryTracer) TraceQueryEnd(_ context.Context, _ *pgx.Conn, data pgx.TraceQueryEndData) {
	tr.mu.Lock()
	defer tr.mu.Unlock()
	if !tr.on {
		return
	}
	tr.queries++
	tr.rows += data.CommandTag.RowsAffected()
}

func (tr *s201QueryTracer) start() {
	tr.mu.Lock()
	defer tr.mu.Unlock()
	tr.on = true
	tr.queries = 0
	tr.rows = 0
}

func (tr *s201QueryTracer) stop() (int, int64) {
	tr.mu.Lock()
	defer tr.mu.Unlock()
	tr.on = false
	return tr.queries, tr.rows
}

func TestS_201_26_ListPeopleVerificationWorkGrowsLinearly(t *testing.T) {
	env := newS58Env(t, s58Options{})
	// The fixture runs a full proposal lifecycle (create, sign, approve, apply)
	// for each waiting person. Every transaction re-verifies the growing event
	// log (fail-closed fact loaders), so setup cost is quadratic in the number
	// of people. Keep both fixture sizes small and use a deadline only as a
	// safety net: the guard below counts deterministic database rows read by
	// one ListPeople call, never wall-clock time, so it is race-detector safe.
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	t.Cleanup(cancel)
	env.ctx = ctx

	tracer := &s201QueryTracer{}
	cfg := env.appPool.Config()
	cfg.ConnConfig.Tracer = tracer
	tracedPool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatalf("traced pool: %v", err)
	}
	t.Cleanup(tracedPool.Close)
	svc := api.NewServiceWithClock(tracedPool, env.clock.Now)

	const small, large = 8, 24
	// A waiting person's approved login lives in its applied person.add
	// proposal. ListPeople must load and verify applied person.add proposals
	// once per request; doing it per waiting person re-reads every applied
	// proposal and roster fact once per person, so rows read grow quadratically
	// with the number of waiting people. Measure one ListPeople call at two
	// sizes and require rows read per waiting person not to grow.
	measure := func(waiting int) (queries int, rows int64) {
		t.Helper()
		// Warm the pooled connection and statement cache outside the count.
		if _, err := svc.ListPeople(ctx, env.readP); err != nil {
			t.Fatalf("warm ListPeople with %d waiting people: %v", waiting, err)
		}
		tracer.start()
		list, err := svc.ListPeople(ctx, env.readP)
		queries, rows = tracer.stop()
		if err != nil {
			t.Fatalf("ListPeople with %d waiting people: %v", waiting, err)
		}
		if len(list.Items) != waiting+1 {
			t.Fatalf("%d waiting people ListPeople items = %d, want %d", waiting, len(list.Items), waiting+1)
		}
		t.Logf("%d waiting people: %d queries, %d rows (%.1f rows/waiting person)",
			waiting, queries, rows, float64(rows)/float64(waiting))
		return queries, rows
	}

	addWaiting := func(from, to int) {
		t.Helper()
		for i := from; i < to; i++ {
			pr := s201CreatePersonAdd(t, env, fmt.Sprintf("waiting%03d", i), "member")
			approved := s201Approve(t, env, pr)
			if approved.Status != apigen.ProposalStatusApplied {
				t.Fatalf("person.add %d status = %s, want applied", i, approved.Status)
			}
		}
	}

	addWaiting(0, small)
	qSmall, rSmall := measure(small)
	addWaiting(small, large)
	qLarge, rLarge := measure(large)

	if rSmall <= 0 || rLarge <= 0 {
		t.Fatalf("ListPeople rows read = %d and %d, want positive", rSmall, rLarge)
	}
	// rows(N) is c0 + c1*N when each waiting person costs a fixed number of
	// rows (c0 and c1 >= 0), so rows per waiting person can only stay level or
	// fall with N. Per-person verification makes c1 grow with N and fails here.
	if rLarge*int64(small) > rSmall*int64(large) {
		t.Fatalf("ListPeople rows read per waiting person grew from %.1f at %d people to %.1f at %d people (rows %d -> %d, queries %d -> %d); applied person.add proposals must be verified once per request, not once per waiting person",
			float64(rSmall)/float64(small), small,
			float64(rLarge)/float64(large), large,
			rSmall, rLarge, qSmall, qLarge)
	}
}

// TestS_201_28_ListPeopleWithRealSetupCode covers the first admin created by
// enroll.Bootstrap (#259 V6a): ListPeople shows only the expiry of the current
// setup code, never the code, its link, hash, invite id or the GitHub login
// the code is bound to, and a rerun's closed code no longer counts as open.
func TestS_201_28_ListPeopleWithRealSetupCode(t *testing.T) {
	_, admin, app, ctx := testDB(t)
	clock := newTestClock(time.Now().UTC().Truncate(time.Second))
	svc := api.NewServiceWithClock(app, clock.Now)
	bootstrap := func(login string, ttl time.Duration) enroll.BootstrapResult {
		t.Helper()
		res, err := enroll.Bootstrap(ctx, app, enroll.BootstrapOptions{
			Org: "acme", Actor: "init", GitHubLogin: login,
			RPID: "gate.example.test", Origin: "https://gate.example.test",
			Now: clock.Now, InviteTTL: ttl,
		})
		if err != nil {
			t.Fatalf("Bootstrap %s: %v", login, err)
		}
		return res
	}
	// The first code outlives its replacement, so max(expires_at) would pick
	// it if the rerun left it open.
	first := bootstrap("setuplogin-one", 15*time.Minute)
	second := bootstrap("setuplogin-two", 5*time.Minute)
	if first.PersonID != second.PersonID || !first.ExpiresAt.After(second.ExpiresAt) {
		t.Fatalf("bootstrap rerun = %s/%s expiries %s/%s, want one person and a shorter second code",
			first.PersonID, second.PersonID, first.ExpiresAt, second.ExpiresAt)
	}
	_, readP := issueAndAuth(t, ctx, app, "acme", api.ScopeRead)

	secrets := []string{"setuplogin-one", "setuplogin-two", "create-organization"}
	for _, res := range []enroll.BootstrapResult{first, second} {
		code, ok := enroll.NormalizeSetupCode(res.Code)
		if !ok {
			t.Fatal("bootstrap returned a malformed setup code")
		}
		var hash []byte
		if err := admin.QueryRow(ctx,
			`SELECT token_hash FROM public.enroll_invites WHERE org_id = 'acme' AND invite_id = $1`,
			res.InviteID).Scan(&hash); err != nil {
			t.Fatal(err)
		}
		secrets = append(secrets, code, res.Code, res.InviteURL, res.InviteID, hex.EncodeToString(hash))
	}

	check := func(name string, wantExpiry *time.Time) {
		t.Helper()
		list, err := svc.ListPeople(ctx, readP)
		if err != nil {
			t.Fatalf("%s ListPeople: %v", name, err)
		}
		if len(list.Items) != 1 {
			t.Fatalf("%s people = %d, want 1", name, len(list.Items))
		}
		got := list.Items[0]
		if got.PersonId != second.PersonID || got.GithubLogin != "" || got.GithubId != nil ||
			got.LinkStatus != apigen.AwaitingLink || got.LinkedAt != nil || got.AddedByProposalId != nil ||
			len(got.Roles) != 1 || got.Roles[0] != facts.RoleAdmin {
			t.Errorf("%s first admin = %+v", name, got)
		}
		if (got.OpenInviteExpiresAt == nil) != (wantExpiry == nil) ||
			(wantExpiry != nil && !got.OpenInviteExpiresAt.Equal(*wantExpiry)) {
			t.Errorf("%s open_invite_expires_at = %v, want %v", name, got.OpenInviteExpiresAt, wantExpiry)
		}
		raw, err := json.Marshal(list)
		if err != nil {
			t.Fatal(err)
		}
		for i, secret := range secrets {
			if strings.Contains(string(raw), secret) {
				t.Errorf("%s ListPeople body leaks setup material #%d", name, i)
			}
		}
	}
	check("open code", &second.ExpiresAt)
	clock.Advance(6 * time.Minute)
	check("expired code", nil)
}
