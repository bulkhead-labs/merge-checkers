package api_test

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgtype"

	"github.com/bulkhead-labs/merge-checkers/internal/api"
	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/enroll"
	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/proposals"
	"github.com/bulkhead-labs/merge-checkers/internal/webauthn/webauthntest"
)

func s126ApplyKeyEnroll(t *testing.T, env *s58Env, targetPersonID string) apigen.Proposal {
	t.Helper()
	pr, created, err := env.svc.CreateProposal(env.ctx, env.proposeP, proposals.ActionRequest{Type: "key.enroll", PersonID: targetPersonID}, "")
	if err != nil || !created {
		t.Fatalf("create key.enroll target %s = %+v created=%v err=%v", targetPersonID, pr, created, err)
	}
	wire := s58SignWire(t, env.admin, pr.Digest, webauthntest.Mutate{})
	approved, err := env.svc.ApproveProposal(env.ctx, env.sessionP, pr.ProposalId, wire, "")
	if err != nil {
		t.Fatalf("approve key.enroll target %s: %v", targetPersonID, err)
	}
	if approved.Status != apigen.ProposalStatusApplied {
		t.Fatalf("key.enroll proposal status = %s, want applied", approved.Status)
	}
	return approved
}

func s126ApplyProposal(t *testing.T, env *s58Env, req proposals.ActionRequest) apigen.Proposal {
	t.Helper()
	pr, created, err := env.svc.CreateProposal(env.ctx, env.proposeP, req, "")
	if err != nil || !created {
		t.Fatalf("create %s = %+v created=%v err=%v", req.Type, pr, created, err)
	}
	wire := s58SignWire(t, env.admin, pr.Digest, webauthntest.Mutate{})
	approved, err := env.svc.ApproveProposal(env.ctx, env.sessionP, pr.ProposalId, wire, "")
	if err != nil {
		t.Fatalf("approve %s: %v", req.Type, err)
	}
	if approved.Status != apigen.ProposalStatusApplied {
		t.Fatalf("%s proposal status = %s, want applied", req.Type, approved.Status)
	}
	return approved
}

func s126InviteToken(t *testing.T, inviteURL string) string {
	t.Helper()
	u, err := url.Parse(inviteURL)
	if err != nil {
		t.Fatalf("parse invite URL: %v", err)
	}
	if u.Scheme != "https" || u.Host != testRPID || u.Path != "/enroll" || u.RawQuery != "" {
		t.Fatalf("invite URL shape = scheme %q host %q path %q query %q", u.Scheme, u.Host, u.Path, u.RawQuery)
	}
	token := strings.TrimPrefix(u.Fragment, "token=")
	if !strings.HasPrefix(u.Fragment, "token=") || u.Fragment != "token="+token {
		t.Fatalf("invite fragment is not token=<token>")
	}
	if _, err := facts.DecodeCanonicalBase64URL(token, enroll.InviteTokenBytes, enroll.InviteTokenBytes); err != nil {
		t.Fatalf("invite token is not canonical 32 bytes: %v", err)
	}
	return token
}

func s126CountEventsFor(t *testing.T, env *s58Env, typ string) int {
	t.Helper()
	return env.countEventsType(typ)
}

func TestS_126_1_ServiceCreateEnrollInvite(t *testing.T) {
	env := newS58Env(t, s58Options{
		extra: []extraKeyOpts{
			{Roles: []string{"member"}, Login: "carol", GitHubID: 43},
			{Roles: []string{"member"}, Login: "dave", GitHubID: 44},
			{Roles: []string{"member"}}, // unlinked target
		},
	})
	carol := env.extras[0]
	dave := env.extras[1]
	unlinked := env.extras[2]
	carolSession := env.sessionFor(carol)
	daveSession := env.sessionFor(dave)

	// Applied key.enroll proposal: admin mints an invite, target can redeem it,
	// repeat returns invalid_state, and nothing is leaked into events/rows.
	applied := s126ApplyKeyEnroll(t, env, carol.personID)
	beforeEvents := env.countEvents()
	inv, created, err := env.svc.CreateEnrollInvite(env.ctx, env.sessionP, applied.ProposalId, "idem-valid")
	if err != nil || !created {
		t.Fatalf("CreateEnrollInvite admin = %+v created=%v err=%v", inv, created, err)
	}
	if got := env.countEvents(); got != beforeEvents {
		t.Errorf("invite creation appended events: %d -> %d", beforeEvents, got)
	}
	if !strings.HasPrefix(inv.InviteId, "inv_") || len(inv.InviteId) != len("inv_")+32 {
		t.Errorf("invite_id = %q", inv.InviteId)
	}
	if inv.Person.PersonId != carol.personID || inv.Person.GithubLogin != "carol" {
		t.Errorf("invite person = %+v, want carol", inv.Person)
	}
	wantExpiry := env.clock.Now().UTC().Truncate(time.Microsecond).Add(enroll.DefaultInviteTTL)
	if !inv.ExpiresAt.Equal(wantExpiry) {
		t.Errorf("invite expires_at = %s, want %s", inv.ExpiresAt, wantExpiry)
	}
	token := s126InviteToken(t, inv.Url)
	sum := sha256.Sum256([]byte(token))
	var (
		storedHash []byte
		kind       string
		personID   string
		login      string
		createdBy  string
		proposalID pgtype.Text
		expiresAt  time.Time
		createdAt  time.Time
	)
	if err := env.adminPool.QueryRow(env.ctx, `
		SELECT token_hash, kind, person_id, approved_github_login, created_by, proposal_id, expires_at, created_at
		FROM public.enroll_invites WHERE org_id = 'acme' AND invite_id = $1`, inv.InviteId).
		Scan(&storedHash, &kind, &personID, &login, &createdBy, &proposalID, &expiresAt, &createdAt); err != nil {
		t.Fatalf("load stored invite: %v", err)
	}
	if !bytes.Equal(storedHash, sum[:]) || len(storedHash) != 32 {
		t.Error("stored token hash does not equal sha256(token)")
	}
	if bytes.Equal(storedHash, []byte(token)) {
		t.Error("plaintext token stored")
	}
	if kind != "enroll" || personID != carol.personID || login != "carol" || createdBy != env.admin.personID ||
		!proposalID.Valid || proposalID.String != applied.ProposalId ||
		!expiresAt.Equal(wantExpiry) || !createdAt.Equal(env.clock.Now().UTC().Truncate(time.Microsecond)) {
		t.Errorf("stored invite = kind %q person %q login %q by %q proposal %+v expires %s created %s",
			kind, personID, login, createdBy, proposalID, expiresAt, createdAt)
	}
	var hits int
	if err := env.adminPool.QueryRow(env.ctx,
		`SELECT count(*) FROM public.events WHERE org_id = 'acme' AND position($1::bytea in body) > 0`,
		[]byte(token)).Scan(&hits); err != nil {
		t.Fatal(err)
	}
	if hits != 0 {
		t.Errorf("invite token appears in %d event bodies", hits)
	}
	if err := env.adminPool.QueryRow(env.ctx,
		`SELECT count(*) FROM public.enroll_invites WHERE org_id = 'acme' AND position($1::bytea in token_hash) > 0`,
		[]byte(token)).Scan(&hits); err != nil {
		t.Fatal(err)
	}
	if hits != 0 {
		t.Error("invite token plaintext appears in token_hash")
	}

	// Redeem requires the sealed browser sign-in proof cookie issued by
	// FinishGitHubLink; without it the invite fails closed and appends nothing.
	enrollSvc := enroll.NewService(env.appPool, enroll.Options{Now: env.clock.Now})
	if _, err := enrollSvc.Redeem(env.ctx, token, ""); !errors.Is(err, enroll.ErrGitHubSignInFailed) || !errors.Is(err, enroll.ErrUnauthenticated) {
		t.Fatalf("Redeem without proof = %v, want ErrGitHubSignInFailed wrapping ErrUnauthenticated", err)
	}
	if got := env.countEvents(); got != beforeEvents {
		t.Errorf("refused invite redemption appended events: %d -> %d", beforeEvents, got)
	}

	// Repeat by admin or target is invalid_state and creates no second row.
	for _, tc := range []struct {
		name string
		p    api.Principal
	}{
		{"admin repeat", env.sessionP},
		{"target repeat", carolSession},
	} {
		before := env.countEvents()
		if _, _, err := env.svc.CreateEnrollInvite(env.ctx, tc.p, applied.ProposalId, ""); !errors.Is(err, api.ErrInvalidState) {
			t.Errorf("%s = %v, want ErrInvalidState", tc.name, err)
		}
		if got := env.countEvents(); got != before {
			t.Errorf("%s appended events", tc.name)
		}
	}
	var invitesForProposal int
	if err := env.adminPool.QueryRow(env.ctx,
		`SELECT count(*) FROM public.enroll_invites WHERE org_id = 'acme' AND proposal_id = $1`,
		applied.ProposalId).Scan(&invitesForProposal); err != nil {
		t.Fatal(err)
	}
	if invitesForProposal != 1 {
		t.Errorf("invites for proposal = %d, want 1", invitesForProposal)
	}

	// The target person may also mint for a fresh applied proposal.
	targetInviteProposal := s126ApplyKeyEnroll(t, env, carol.personID)
	targetInv, created, err := env.svc.CreateEnrollInvite(env.ctx, carolSession, targetInviteProposal.ProposalId, "")
	if err != nil || !created {
		t.Fatalf("CreateEnrollInvite target = %+v created=%v err=%v", targetInv, created, err)
	}
	if targetInv.Person.PersonId != carol.personID {
		t.Errorf("target invite person = %+v", targetInv.Person)
	}
	var targetCreatedBy string
	if err := env.adminPool.QueryRow(env.ctx,
		`SELECT created_by FROM public.enroll_invites WHERE org_id = 'acme' AND invite_id = $1`,
		targetInv.InviteId).Scan(&targetCreatedBy); err != nil {
		t.Fatal(err)
	}
	if targetCreatedBy != carol.personID {
		t.Errorf("target invite created_by = %q, want %q", targetCreatedBy, carol.personID)
	}

	// Concurrent same-proposal requests: exactly one 201 and one invalid_state,
	// one row, one URL.
	concurrentProposal := s126ApplyKeyEnroll(t, env, carol.personID)
	type result struct {
		inv     apigen.EnrollmentInvite
		created bool
		err     error
	}
	results := make(chan result, 2)
	var wg sync.WaitGroup
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			inv, created, err := env.svc.CreateEnrollInvite(env.ctx, env.sessionP, concurrentProposal.ProposalId, "")
			results <- result{inv: inv, created: created, err: err}
		}()
	}
	wg.Wait()
	close(results)
	createdCount, invalidCount := 0, 0
	for r := range results {
		switch {
		case r.err == nil && r.created:
			createdCount++
			s126InviteToken(t, r.inv.Url)
		case errors.Is(r.err, api.ErrInvalidState) && !r.created:
			invalidCount++
		default:
			t.Errorf("concurrent result = created %v inv %+v err %v", r.created, r.inv, r.err)
		}
	}
	if createdCount != 1 || invalidCount != 1 {
		t.Errorf("concurrent created=%d invalid_state=%d, want 1 and 1", createdCount, invalidCount)
	}
	var concurrentRows int
	if err := env.adminPool.QueryRow(env.ctx,
		`SELECT count(*) FROM public.enroll_invites WHERE org_id = 'acme' AND proposal_id = $1`,
		concurrentProposal.ProposalId).Scan(&concurrentRows); err != nil {
		t.Fatal(err)
	}
	if concurrentRows != 1 {
		t.Errorf("concurrent invite rows = %d, want 1", concurrentRows)
	}

	// Validation, authorization and caller restrictions.
	validProposal := s126ApplyKeyEnroll(t, env, carol.personID)
	if _, _, err := env.svc.CreateEnrollInvite(env.ctx, env.sessionP, validProposal.ProposalId, strings.Repeat("k", 129)); !errors.Is(err, api.ErrInvalidParameter) {
		t.Errorf("129-byte idempotency key = %v, want ErrInvalidParameter", err)
	}
	if _, _, err := env.svc.CreateEnrollInvite(env.ctx, env.sessionP, "bad", ""); !errors.Is(err, api.ErrInvalidParameter) {
		t.Errorf("bad proposal id = %v, want ErrInvalidParameter", err)
	}
	if _, _, err := env.svc.CreateEnrollInvite(env.ctx, api.Principal{}, validProposal.ProposalId, ""); !errors.Is(err, api.ErrUnauthenticated) {
		t.Errorf("zero principal = %v, want ErrUnauthenticated", err)
	}
	for label, p := range map[string]api.Principal{"read": env.readP, "propose": env.proposeP} {
		if _, _, err := env.svc.CreateEnrollInvite(env.ctx, p, validProposal.ProposalId, ""); !errors.Is(err, api.ErrInsufficientScope) {
			t.Errorf("%s bearer = %v, want ErrInsufficientScope", label, err)
		}
	}
	if _, _, err := env.svc.CreateEnrollInvite(env.ctx, env.sessionP, "prp_"+strings.Repeat("0", 32), ""); !errors.Is(err, api.ErrNotFound) {
		t.Errorf("missing proposal = %v, want ErrNotFound", err)
	}
	if _, _, err := env.svc.CreateEnrollInvite(env.ctx, daveSession, validProposal.ProposalId, ""); !errors.Is(err, api.ErrForbidden) {
		t.Errorf("non-admin non-target caller = %v, want ErrForbidden", err)
	}

	// An applied person.add with first_key (one approval round) authorizes one
	// first-key invite using the signed login.
	added := s126ApplyProposal(t, env, proposals.ActionRequest{Type: "person.add", GitHubLogin: "erin", Roles: []string{"member"}})
	firstInv, createdFirst, err := env.svc.CreateEnrollInvite(env.ctx, env.sessionP, added.ProposalId, "")
	if err != nil || !createdFirst {
		t.Fatalf("applied person.add first_key invite = %+v created=%v err=%v", firstInv, createdFirst, err)
	}
	if firstInv.Person.GithubLogin != "erin" || firstInv.Person.PersonId == "" {
		t.Errorf("first_key invite person = %+v, want erin", firstInv.Person)
	}
	if _, _, err := env.svc.CreateEnrollInvite(env.ctx, env.sessionP, added.ProposalId, ""); !errors.Is(err, api.ErrInvalidState) {
		t.Errorf("repeat person.add invite = %v, want ErrInvalidState", err)
	}

	// Wrong action, pending, expired, superseded and unlinked target are
	// invalid_state.
	revoke := s126ApplyProposal(t, env, proposals.ActionRequest{Type: "key.revoke", CredentialID: dave.credentialID})
	if _, _, err := env.svc.CreateEnrollInvite(env.ctx, env.sessionP, revoke.ProposalId, ""); !errors.Is(err, api.ErrInvalidState) {
		t.Errorf("applied key.revoke proposal = %v, want ErrInvalidState", err)
	}
	pending, created, err := env.svc.CreateProposal(env.ctx, env.proposeP, proposals.ActionRequest{Type: "key.enroll", PersonID: carol.personID}, "")
	if err != nil || !created {
		t.Fatalf("create pending key.enroll: %v", err)
	}
	if _, _, err := env.svc.CreateEnrollInvite(env.ctx, env.sessionP, pending.ProposalId, ""); !errors.Is(err, api.ErrInvalidState) {
		t.Errorf("pending proposal = %v, want ErrInvalidState", err)
	}

	// Expired proposal (clock past 24h lifetime but within session TTL).
	expEnv := newS58Env(t, s58Options{extra: []extraKeyOpts{{Roles: []string{"member"}, Login: "carol", GitHubID: 43}}})
	expPending, created, err := expEnv.svc.CreateProposal(expEnv.ctx, expEnv.proposeP, proposals.ActionRequest{Type: "key.enroll", PersonID: expEnv.extras[0].personID}, "")
	if err != nil || !created {
		t.Fatalf("create expiring key.enroll: %v", err)
	}
	expEnv.clock.Advance(time.Duration(proposals.DefaultProposalLifetime+1) * time.Second)
	if _, _, err := expEnv.svc.CreateEnrollInvite(expEnv.ctx, expEnv.sessionP, expPending.ProposalId, ""); !errors.Is(err, api.ErrInvalidState) {
		t.Errorf("expired proposal = %v, want ErrInvalidState", err)
	}

	// Approved-but-not-applied proposal (change delay not elapsed).
	delayedEnv := newS58Env(t, s58Options{
		policy: func(e *s58Env) engine.Policy {
			return s58Policy([]string{e.admin.personID}, func(p *engine.Policy) {
				p.Governance = &engine.Governance{
					Admins:             []string{e.admin.personID},
					AdminQuorum:        intPtrAPI(1),
					ChangeDelaySeconds: intPtrAPI(3600),
				}
			})
		},
	})
	delayed, created, err := delayedEnv.svc.CreateProposal(delayedEnv.ctx, delayedEnv.proposeP, proposals.ActionRequest{Type: "key.enroll", PersonID: delayedEnv.admin.personID}, "")
	if err != nil || !created {
		t.Fatalf("create delayed key.enroll: %v", err)
	}
	wire := s58SignWire(t, delayedEnv.admin, delayed.Digest, webauthntest.Mutate{})
	approvedDelayed, err := delayedEnv.svc.ApproveProposal(delayedEnv.ctx, delayedEnv.sessionP, delayed.ProposalId, wire, "")
	if err != nil || approvedDelayed.Status != apigen.ProposalStatusApproved {
		t.Fatalf("approve delayed key.enroll = %+v err=%v, want approved", approvedDelayed, err)
	}
	if _, _, err := delayedEnv.svc.CreateEnrollInvite(delayedEnv.ctx, delayedEnv.sessionP, delayed.ProposalId, ""); !errors.Is(err, api.ErrInvalidState) {
		t.Errorf("approved-not-applied proposal = %v, want ErrInvalidState", err)
	}

	// Superseded proposal: applying a new policy supersedes the open one.
	supEnv := newS58Env(t, s58Options{extra: []extraKeyOpts{{Roles: []string{"member"}, Login: "carol", GitHubID: 43}}})
	open, created, err := supEnv.svc.CreateProposal(supEnv.ctx, supEnv.proposeP, proposals.ActionRequest{Type: "key.enroll", PersonID: supEnv.extras[0].personID}, "")
	if err != nil || !created {
		t.Fatalf("create superseded key.enroll: %v", err)
	}
	newPolicy := supEnv.policy
	newPolicy.Release.RequestTTLSeconds = 1800
	change := s126ApplyProposal(t, supEnv, proposals.ActionRequest{Type: "policy.change", Policy: &newPolicy})
	_ = change
	superseded, err := supEnv.svc.GetProposal(supEnv.ctx, supEnv.readP, open.ProposalId)
	if err != nil || superseded.Status != apigen.ProposalStatusSuperseded {
		t.Fatalf("open proposal = %+v err=%v, want superseded", superseded, err)
	}
	if _, _, err := supEnv.svc.CreateEnrollInvite(supEnv.ctx, supEnv.sessionP, open.ProposalId, ""); !errors.Is(err, api.ErrInvalidState) {
		t.Errorf("superseded proposal = %v, want ErrInvalidState", err)
	}

	// Unlinked target fails closed.
	unlinkedProposal := s126ApplyKeyEnroll(t, env, unlinked.personID)
	if _, _, err := env.svc.CreateEnrollInvite(env.ctx, env.sessionP, unlinkedProposal.ProposalId, ""); !errors.Is(err, api.ErrInvalidState) {
		t.Errorf("unlinked target = %v, want ErrInvalidState", err)
	}

	// Tampered proposal and person projection fail closed with chain_invalid
	// and create no invite.
	tamperEnv := newS58Env(t, s58Options{extra: []extraKeyOpts{{Roles: []string{"member"}, Login: "carol", GitHubID: 43}}})
	tamperTarget := tamperEnv.extras[0]
	tamperedProposal := s126ApplyKeyEnroll(t, tamperEnv, tamperTarget.personID)
	if _, err := tamperEnv.adminPool.Exec(tamperEnv.ctx,
		`UPDATE public.proposals SET action_body = $2 WHERE org_id = 'acme' AND proposal_id = $1`,
		tamperedProposal.ProposalId, []byte(`{"tampered":true}`)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := tamperEnv.svc.CreateEnrollInvite(tamperEnv.ctx, tamperEnv.sessionP, tamperedProposal.ProposalId, ""); !errors.Is(err, api.ErrChainInvalid) {
		t.Errorf("tampered proposal = %v, want ErrChainInvalid", err)
	}
	// Restore the proposal body? Use a fresh proposal for the person projection
	// tamper instead so the proposal facts stay valid.
	tamperEnv2 := newS58Env(t, s58Options{extra: []extraKeyOpts{{Roles: []string{"member"}, Login: "carol", GitHubID: 43}}})
	tamperTarget2 := tamperEnv2.extras[0]
	personTamperProposal := s126ApplyKeyEnroll(t, tamperEnv2, tamperTarget2.personID)
	if _, err := tamperEnv2.adminPool.Exec(tamperEnv2.ctx,
		`UPDATE public.persons SET roles = $2 WHERE org_id = 'acme' AND person_id = $1`,
		tamperTarget2.personID, []string{"member", "admin"}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := tamperEnv2.svc.CreateEnrollInvite(tamperEnv2.ctx, tamperEnv2.sessionP, personTamperProposal.ProposalId, ""); !errors.Is(err, api.ErrChainInvalid) {
		t.Errorf("tampered person projection = %v, want ErrChainInvalid", err)
	}
	var tamperInvites int
	if err := tamperEnv2.adminPool.QueryRow(tamperEnv2.ctx,
		`SELECT count(*) FROM public.enroll_invites WHERE org_id = 'acme' AND proposal_id = $1`,
		personTamperProposal.ProposalId).Scan(&tamperInvites); err != nil {
		t.Fatal(err)
	}
	if tamperInvites != 0 {
		t.Errorf("tampered projection created %d invites", tamperInvites)
	}

	// The event log still verifies after all successful invite operations.
	reports, err := events.Verify(env.ctx, env.adminPool, "acme")
	if err != nil {
		t.Fatalf("events.Verify: %v", err)
	}
	if len(reports) != 1 || !reports[0].OK() {
		t.Errorf("audit verify reports = %+v, want one OK org", reports)
	}
}

func TestS_126_2_ServiceRevokeKey(t *testing.T) {
	env := newS58Env(t, s58Options{
		extra: []extraKeyOpts{
			{Roles: []string{"member"}, Login: "dave", GitHubID: 44},
			{Roles: []string{"member"}, Login: "erin", GitHubID: 45},
		},
	})
	dave := env.extras[0]
	daveSession := env.sessionFor(dave)
	dave2 := seedExtraCredentialForPerson(t, env.ctx, env.appPool, env.admin, dave.personID)
	erin := env.extras[1]

	// Session creates a key.revoke proposal; no credential.revoked event yet.
	before := env.countEvents()
	view, created, err := env.svc.RevokeKey(env.ctx, daveSession, dave.credentialID, "")
	if err != nil || !created {
		t.Fatalf("RevokeKey = %+v created=%v err=%v", view, created, err)
	}
	action := proposalActionMap(t, view.Action)
	if action["action"] != "key.revoke" || action["credential_id"] != dave.credentialID ||
		view.Status != apigen.ProposalStatusPending || view.ApproveUrl != "/proposals/"+view.ProposalId ||
		view.Digest == "" || strings.TrimSpace(view.Display) == "" {
		t.Errorf("key.revoke proposal = %+v action=%v", view, action)
	}
	if got := env.countEvents(); got != before+1 {
		t.Errorf("RevokeKey appended %d events, want 1 proposal.created", got-before)
	}
	if n := s126CountEventsFor(t, env, facts.TypeCredentialRevoked); n != 0 {
		t.Errorf("credential.revoked before approval = %d, want 0", n)
	}
	var revokedAt pgtype.Timestamptz
	if err := env.adminPool.QueryRow(env.ctx,
		`SELECT revoked_at FROM public.credentials WHERE org_id = 'acme' AND credential_id = $1`, dave.credentialID).Scan(&revokedAt); err != nil {
		t.Fatal(err)
	}
	if revokedAt.Valid {
		t.Error("credential projection revoked before approval")
	}

	// Repeat returns the existing open proposal with 200 semantics and no event.
	beforeRepeat := env.countEvents()
	dup, created, err := env.svc.RevokeKey(env.ctx, env.sessionP, dave.credentialID, "")
	if err != nil || created || dup.ProposalId != view.ProposalId {
		t.Errorf("duplicate RevokeKey = %+v created=%v err=%v", dup, created, err)
	}
	if got := env.countEvents(); got != beforeRepeat {
		t.Errorf("duplicate RevokeKey appended events")
	}

	// Idempotency: same key/action replays the proposal; different action
	// conflicts; bad header value is invalid_parameter.
	keyed, created, err := env.svc.RevokeKey(env.ctx, env.sessionP, dave2.credentialID, "idem-revoke")
	if err != nil || !created {
		t.Fatalf("keyed RevokeKey = %+v created=%v err=%v", keyed, created, err)
	}
	replay, created, err := env.svc.RevokeKey(env.ctx, env.sessionP, dave2.credentialID, "idem-revoke")
	if err != nil || created || replay.ProposalId != keyed.ProposalId {
		t.Errorf("idempotent RevokeKey replay = %+v created=%v err=%v", replay, created, err)
	}
	if _, _, err := env.svc.RevokeKey(env.ctx, env.sessionP, erin.credentialID, "idem-revoke"); !errors.Is(err, api.ErrConflict) {
		t.Errorf("idempotency conflict = %v, want ErrConflict", err)
	}
	if _, _, err := env.svc.RevokeKey(env.ctx, env.sessionP, erin.credentialID, strings.Repeat("k", 129)); !errors.Is(err, api.ErrInvalidParameter) {
		t.Errorf("bad idempotency key = %v, want ErrInvalidParameter", err)
	}

	// Missing, malformed, bearer and zero-principal refusals.
	if _, _, err := env.svc.RevokeKey(env.ctx, env.sessionP, "AQID", ""); !errors.Is(err, api.ErrNotFound) {
		t.Errorf("missing credential = %v, want ErrNotFound", err)
	}
	if _, _, err := env.svc.RevokeKey(env.ctx, env.sessionP, "bad!", ""); !errors.Is(err, api.ErrInvalidParameter) {
		t.Errorf("malformed credential = %v, want ErrInvalidParameter", err)
	}
	if _, _, err := env.svc.RevokeKey(env.ctx, api.Principal{}, dave.credentialID, ""); !errors.Is(err, api.ErrUnauthenticated) {
		t.Errorf("zero principal = %v, want ErrUnauthenticated", err)
	}
	for label, p := range map[string]api.Principal{"read": env.readP, "propose": env.proposeP} {
		if _, _, err := env.svc.RevokeKey(env.ctx, p, dave.credentialID, ""); !errors.Is(err, api.ErrInsufficientScope) {
			t.Errorf("%s bearer = %v, want ErrInsufficientScope", label, err)
		}
	}

	// Approval with admin-quorum fresh assertion applies credential.revoked,
	// updates the projection, and revokes the key.
	wire := s58SignWire(t, env.admin, view.Digest, webauthntest.Mutate{})
	approved, err := env.svc.ApproveProposal(env.ctx, env.sessionP, view.ProposalId, wire, "")
	if err != nil {
		t.Fatalf("ApproveProposal key.revoke: %v", err)
	}
	if approved.Status != apigen.ProposalStatusApplied {
		t.Fatalf("key.revoke proposal status = %s, want applied", approved.Status)
	}
	if n := s126CountEventsFor(t, env, facts.TypeCredentialRevoked); n != 1 {
		t.Errorf("credential.revoked events = %d, want 1", n)
	}
	if err := env.adminPool.QueryRow(env.ctx,
		`SELECT revoked_at FROM public.credentials WHERE org_id = 'acme' AND credential_id = $1`, dave.credentialID).Scan(&revokedAt); err != nil {
		t.Fatal(err)
	}
	if !revokedAt.Valid {
		t.Error("credential projection not revoked after apply")
	}
	if _, _, err := env.svc.RevokeKey(env.ctx, env.sessionP, dave.credentialID, ""); !errors.Is(err, api.ErrInvalidState) {
		t.Errorf("revoke already revoked key = %v, want ErrInvalidState", err)
	}
	// The revoked key can no longer sign in.
	begin, err := env.signIn.BeginSignIn(env.ctx)
	if err != nil {
		t.Fatalf("BeginSignIn: %v", err)
	}
	challenge, err := decodeBase64URL(begin.Options.Challenge)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := env.signIn.FinishSignIn(env.ctx, assertionInput(t, dave.rpID, dave.origin, challenge, dave.auth, webauthntest.Mutate{})); !errors.Is(err, api.ErrUnauthenticated) {
		t.Errorf("sign-in with revoked key = %v, want ErrUnauthenticated", err)
	}
	reports, err := events.Verify(env.ctx, env.adminPool, "acme")
	if err != nil || len(reports) != 1 || !reports[0].OK() {
		t.Errorf("events.Verify = %+v err=%v, want one OK org", reports, err)
	}

	// Tampered proposal facts fail closed with chain_invalid.
	tamperEnv := newS58Env(t, s58Options{extra: []extraKeyOpts{{Roles: []string{"member"}, Login: "dave", GitHubID: 44}}})
	tamperTarget := tamperEnv.extras[0]
	prop, created, err := tamperEnv.svc.RevokeKey(tamperEnv.ctx, tamperEnv.sessionP, tamperTarget.credentialID, "")
	if err != nil || !created {
		t.Fatalf("create tamper key.revoke: %v", err)
	}
	if _, err := tamperEnv.adminPool.Exec(tamperEnv.ctx,
		`UPDATE public.proposals SET action_body = $2 WHERE org_id = 'acme' AND proposal_id = $1`,
		prop.ProposalId, []byte(`{"tampered":true}`)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := tamperEnv.svc.RevokeKey(tamperEnv.ctx, tamperEnv.sessionP, tamperTarget.credentialID, ""); !errors.Is(err, api.ErrChainInvalid) {
		t.Errorf("tampered key.revoke proposal = %v, want ErrChainInvalid", err)
	}
}

func TestS_126_2_ServiceRevokeKeyRequiresAdminQuorum(t *testing.T) {
	env := newS58Env(t, s58Options{
		extra: []extraKeyOpts{
			{Roles: []string{"admin"}, Login: "bob", GitHubID: 43},
			{Roles: []string{"member"}, Login: "dave", GitHubID: 44},
		},
	})
	bob := env.extras[0]
	dave := env.extras[1]
	daveSession := env.sessionFor(dave)
	adminSecond := seedExtraCredentialForPerson(t, env.ctx, env.appPool, env.admin, env.admin.personID)
	adminSecondSession := env.sessionFor(adminSecond)
	bobSession := env.sessionFor(bob)

	view, created, err := env.svc.RevokeKey(env.ctx, daveSession, dave.credentialID, "")
	if err != nil || !created {
		t.Fatalf("RevokeKey: %v", err)
	}
	// Non-admin approval is refused with no event.
	nonAdminWire := s58SignWire(t, dave, view.Digest, webauthntest.Mutate{})
	before := env.countEvents()
	if _, err := env.svc.ApproveProposal(env.ctx, daveSession, view.ProposalId, nonAdminWire, ""); !errors.Is(err, api.ErrForbidden) {
		t.Errorf("non-admin approval = %v, want ErrForbidden", err)
	}
	if got := env.countEvents(); got != before {
		t.Errorf("non-admin approval appended events: %d -> %d", before, got)
	}

	// One admin approval satisfies only half of quorum 2; two keys of one admin
	// count once.
	wire := s58SignWire(t, env.admin, view.Digest, webauthntest.Mutate{})
	first, err := env.svc.ApproveProposal(env.ctx, env.sessionP, view.ProposalId, wire, "")
	if err != nil {
		t.Fatalf("first admin approval: %v", err)
	}
	if first.Status != apigen.ProposalStatusPending || first.Quorum.RequiredPeople != 2 ||
		first.Quorum.ApprovedPeople != 1 || first.Quorum.Satisfied {
		t.Errorf("after first admin approval = %+v", first)
	}
	if n := s126CountEventsFor(t, env, facts.TypeCredentialRevoked); n != 0 {
		t.Errorf("credential.revoked before quorum = %d, want 0", n)
	}
	secondKeyWire := s58SignWire(t, adminSecond, view.Digest, webauthntest.Mutate{})
	afterSecondKey, err := env.svc.ApproveProposal(env.ctx, adminSecondSession, view.ProposalId, secondKeyWire, "")
	if err != nil {
		t.Fatalf("admin second-key approval: %v", err)
	}
	if afterSecondKey.Status != apigen.ProposalStatusPending || afterSecondKey.Quorum.ApprovedPeople != 1 ||
		afterSecondKey.Quorum.Satisfied {
		t.Errorf("after admin second key = %+v, want pending with still 1 distinct person", afterSecondKey)
	}
	if n := s126CountEventsFor(t, env, facts.TypeCredentialRevoked); n != 0 {
		t.Errorf("credential.revoked with two keys of one admin = %d, want 0", n)
	}
	bobWire := s58SignWire(t, bob, view.Digest, webauthntest.Mutate{})
	final, err := env.svc.ApproveProposal(env.ctx, bobSession, view.ProposalId, bobWire, "")
	if err != nil {
		t.Fatalf("second admin approval: %v", err)
	}
	if final.Status != apigen.ProposalStatusApplied || final.Quorum.ApprovedPeople != 2 || !final.Quorum.Satisfied {
		t.Errorf("after second admin = %+v, want applied", final)
	}
	if n := s126CountEventsFor(t, env, facts.TypeCredentialRevoked); n != 1 {
		t.Errorf("credential.revoked after second admin = %d, want 1", n)
	}
}

func decodeBase64URL(s string) ([]byte, error) {
	return facts.DecodeCanonicalBase64URL(s, 1, 1024)
}

func TestS_126_4_ContractCountsAndErrorLists(t *testing.T) {
	table := api.OperationScopes()
	implemented, stubs := 0, 0
	for name, op := range table {
		if op.Implemented {
			implemented++
		} else {
			stubs++
		}
		if name == "CreateEnrollInvite" || name == "RevokeKey" {
			if !op.Implemented || !op.SessionOnly() || op.AllowsBearer() {
				t.Errorf("%s = %+v, want implemented session-only", name, op)
			}
		}
	}
	if len(table) != 29 || implemented != 29 || stubs != 0 {
		t.Errorf("operations=%d implemented=%d stubs=%d, want 29/29/0", len(table), implemented, stubs)
	}
	doc := loadSpec(t)
	byID := map[string]specOperation{}
	for _, item := range doc.Paths {
		for method, op := range item {
			if method != "get" && method != "post" && method != "put" && method != "patch" && method != "delete" {
				continue
			}
			byID[op.OperationID] = op
		}
	}
	for _, id := range []string{"createEnrollInvite", "revokeKey"} {
		op, ok := byID[id]
		if !ok {
			t.Fatalf("spec missing %s", id)
		}
		has := map[string]bool{}
		for _, code := range op.ErrorCodes {
			has[code] = true
		}
		if has["not_implemented"] {
			t.Errorf("%s still declares not_implemented", id)
		}
		if !has["chain_invalid"] {
			t.Errorf("%s missing chain_invalid", id)
		}
		if len(op.Security) != 1 || len(op.Security[0]) != 1 {
			t.Errorf("%s security = %+v, want session only", id, op.Security)
		}
		if _, ok := op.Security[0]["session"]; !ok {
			t.Errorf("%s security = %+v, want session only", id, op.Security)
		}
	}
}
