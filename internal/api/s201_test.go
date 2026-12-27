package api_test

import (
	"encoding/json"
	"errors"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/api"
	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/enroll"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/proposals"
	"github.com/bulkhead-labs/merge-checkers/internal/webauthn/webauthntest"
)

func s201AppliedPersonID(t *testing.T, env *s58Env, proposalID string) string {
	t.Helper()
	var body []byte
	if err := env.adminPool.QueryRow(env.ctx,
		`SELECT body FROM public.events WHERE org_id='acme' AND type=$1 AND subject=$2 ORDER BY seq DESC LIMIT 1`,
		facts.TypeProposalApplied, proposalID).Scan(&body); err != nil {
		t.Fatalf("load proposal.applied for %s: %v", proposalID, err)
	}
	var envl struct {
		Payload facts.ProposalApplied `json:"payload"`
	}
	if err := json.Unmarshal(body, &envl); err != nil || envl.Payload.PersonID == "" {
		t.Fatalf("decode proposal.applied person id: %v body=%s", err, body)
	}
	return envl.Payload.PersonID
}

func s201Approve(t *testing.T, env *s58Env, pr apigen.Proposal) apigen.Proposal {
	t.Helper()
	wire := s58SignWire(t, env.admin, pr.Digest, webauthntest.Mutate{})
	approved, err := env.svc.ApproveProposal(env.ctx, env.sessionP, pr.ProposalId, wire, "")
	if err != nil {
		t.Fatalf("approve proposal %s: %v", pr.ProposalId, err)
	}
	return approved
}

func s201CreatePersonAdd(t *testing.T, env *s58Env, login string, roles ...string) apigen.Proposal {
	t.Helper()
	if len(roles) == 0 {
		roles = []string{"member"}
	}
	pr, created, err := env.svc.CreateProposal(env.ctx, env.proposeP, proposals.ActionRequest{
		Type: "person.add", GitHubLogin: login, Roles: roles,
	}, "")
	if err != nil || !created {
		t.Fatalf("create person.add %s = %+v created=%v err=%v", login, pr, created, err)
	}
	return pr
}

func TestS_201_1_OneRoundPersonAddInviteNoEvents(t *testing.T) {
	env := newS58Env(t, s58Options{
		extra: []extraKeyOpts{{Roles: []string{"member"}, Login: "carol", GitHubID: 43}},
	})
	pr := s201CreatePersonAdd(t, env, "bob", "member")
	action := proposalActionMap(t, pr.Action)
	if action["first_key"] != true {
		t.Errorf("one-round person.add first_key = %v, want true; action=%v", action["first_key"], action)
	}
	if !strings.Contains(pr.Display, "first_key: true\n") {
		t.Errorf("person.add display missing first_key:\n%s", pr.Display)
	}
	approved := s201Approve(t, env, pr)
	if approved.Status != apigen.ProposalStatusApplied {
		t.Fatalf("person.add status = %s, want applied", approved.Status)
	}
	if got := proposalActionMap(t, approved.Action)["first_key"]; got != true {
		t.Errorf("applied person.add first_key = %v, want true", got)
	}
	bobID := s201AppliedPersonID(t, env, pr.ProposalId)
	beforeEvents := env.countEvents()
	inv, created, err := env.svc.CreateEnrollInvite(env.ctx, env.sessionP, pr.ProposalId, "idem-first-key")
	if err != nil || !created {
		t.Fatalf("CreateEnrollInvite = %+v created=%v err=%v", inv, created, err)
	}
	if inv.Person.PersonId != bobID || inv.Person.GithubLogin != "bob" {
		t.Errorf("invite person = %+v, want %s bob", inv.Person, bobID)
	}
	if got := env.countEvents(); got != beforeEvents {
		t.Errorf("person.add invite appended events: %d -> %d", beforeEvents, got)
	}
	token := s126InviteToken(t, inv.Url)
	wantExpiry := env.clock.Now().UTC().Truncate(time.Microsecond).Add(enroll.DefaultInviteTTL)
	if !inv.ExpiresAt.Equal(wantExpiry) {
		t.Errorf("invite expires_at = %s, want %s", inv.ExpiresAt, wantExpiry)
	}
	var storedProposal, login, kind, createdBy string
	var tokenHash []byte
	if err := env.adminPool.QueryRow(env.ctx, `
		SELECT proposal_id, approved_github_login, kind, created_by, token_hash
		FROM public.enroll_invites WHERE org_id='acme' AND invite_id=$1`, inv.InviteId).
		Scan(&storedProposal, &login, &kind, &createdBy, &tokenHash); err != nil {
		t.Fatalf("load stored invite: %v", err)
	}
	if storedProposal != pr.ProposalId || login != "bob" || kind != "enroll" ||
		createdBy != env.admin.personID || len(tokenHash) != 32 {
		t.Errorf("stored invite = proposal %q login %q kind %q by %q hashlen %d",
			storedProposal, login, kind, createdBy, len(tokenHash))
	}
	var hits int
	if err := env.adminPool.QueryRow(env.ctx,
		`SELECT count(*) FROM public.events WHERE org_id='acme' AND position($1::bytea in body) > 0`,
		[]byte(token)).Scan(&hits); err != nil {
		t.Fatal(err)
	}
	if hits != 0 {
		t.Errorf("invite token appears in %d event bodies", hits)
	}
	if _, _, err := env.svc.CreateEnrollInvite(env.ctx, env.sessionP, pr.ProposalId, ""); !errors.Is(err, api.ErrInvalidState) {
		t.Errorf("repeat person.add invite = %v, want ErrInvalidState", err)
	}
	// Non-admin caller is refused.
	carolSession := env.sessionFor(env.extras[0])
	pr2 := s201CreatePersonAdd(t, env, "dave", "member")
	approved2 := s201Approve(t, env, pr2)
	if _, _, err := env.svc.CreateEnrollInvite(env.ctx, carolSession, approved2.ProposalId, ""); !errors.Is(err, api.ErrForbidden) {
		t.Errorf("non-admin person.add invite = %v, want ErrForbidden", err)
	}
}

func s201ApplyPolicyChange(t *testing.T, env *s58Env, policy engine.Policy) apigen.Proposal {
	t.Helper()
	pr, created, err := env.svc.CreateProposal(env.ctx, env.proposeP,
		proposals.ActionRequest{Type: "policy.change", Policy: &policy}, "")
	if err != nil || !created {
		t.Fatalf("create policy.change = %+v created=%v err=%v", pr, created, err)
	}
	approved := s201Approve(t, env, pr)
	if approved.Status != apigen.ProposalStatusApplied {
		t.Fatalf("policy.change status = %s, want applied", approved.Status)
	}
	return approved
}

func TestS_201_12_13_14_TwoRoundsAndPolicyChange(t *testing.T) {
	env := newS58Env(t, s58Options{
		extra: []extraKeyOpts{{Roles: []string{"member"}, Login: "carol", GitHubID: 43}},
	})
	// Switch to two rounds.
	two := env.policy
	two.Governance = &engine.Governance{PersonAddRounds: intPtrAPI(2)}
	s201ApplyPolicyChange(t, env, two)

	pr := s201CreatePersonAdd(t, env, "bob", "member")
	action := proposalActionMap(t, pr.Action)
	if _, present := action["first_key"]; present {
		t.Errorf("two-round person.add gained first_key: %v", action)
	}
	if strings.Contains(pr.Display, "first_key") {
		t.Errorf("two-round person.add display contains first_key:\n%s", pr.Display)
	}
	approved := s201Approve(t, env, pr)
	bobID := s201AppliedPersonID(t, env, pr.ProposalId)
	if _, _, err := env.svc.CreateEnrollInvite(env.ctx, env.sessionP, approved.ProposalId, ""); !errors.Is(err, api.ErrInvalidState) {
		t.Errorf("two-round person.add invite = %v, want ErrInvalidState", err)
	}
	// key.enroll then works for the unlinked person using the signed login.
	enrollProposal := s126ApplyKeyEnroll(t, env, bobID)
	inv, created, err := env.svc.CreateEnrollInvite(env.ctx, env.sessionP, enrollProposal.ProposalId, "")
	if err != nil || !created {
		t.Fatalf("two-round key.enroll invite = %+v created=%v err=%v", inv, created, err)
	}
	if inv.Person.PersonId != bobID || inv.Person.GithubLogin != "bob" {
		t.Errorf("two-round key.enroll invite person = %+v, want bob", inv.Person)
	}

	// Old person.add without first_key still cannot mint an invite even after
	// the policy returns to one round.
	one := two
	one.Governance = &engine.Governance{PersonAddRounds: intPtrAPI(1)}
	s201ApplyPolicyChange(t, env, one)
	if _, _, err := env.svc.CreateEnrollInvite(env.ctx, env.sessionP, approved.ProposalId, ""); !errors.Is(err, api.ErrInvalidState) {
		t.Errorf("old no-first_key person.add invite after one-round switch = %v, want ErrInvalidState", err)
	}
	// New person.add under one round gets first_key again.
	frank := s201CreatePersonAdd(t, env, "frank", "member")
	if proposalActionMap(t, frank.Action)["first_key"] != true {
		t.Errorf("new one-round person.add missing first_key: %v", proposalActionMap(t, frank.Action))
	}

	// Approved person.add with first_key whose invite was not created yet is
	// blocked after switching back to two rounds.
	frankApproved := s201Approve(t, env, frank)
	twoAgain := one
	twoAgain.Governance = &engine.Governance{PersonAddRounds: intPtrAPI(2)}
	s201ApplyPolicyChange(t, env, twoAgain)
	if _, _, err := env.svc.CreateEnrollInvite(env.ctx, env.sessionP, frankApproved.ProposalId, ""); !errors.Is(err, api.ErrInvalidState) {
		t.Errorf("approved person.add invite after switching to two rounds = %v, want ErrInvalidState", err)
	}
}

func TestS_201_2_InviteRefusedForEnrolledPersonAndClosedStates(t *testing.T) {
	env := newS58Env(t, s58Options{
		extra: []extraKeyOpts{{Roles: []string{"member"}, Login: "carol", GitHubID: 43}},
	})
	// Pending proposal is invalid_state.
	pending := s201CreatePersonAdd(t, env, "bob", "member")
	if _, _, err := env.svc.CreateEnrollInvite(env.ctx, env.sessionP, pending.ProposalId, ""); !errors.Is(err, api.ErrInvalidState) {
		t.Errorf("pending person.add invite = %v, want ErrInvalidState", err)
	}

	// Person who already has a key cannot use a person.add first-key invite.
	withKey := s201CreatePersonAdd(t, env, "dave", "member")
	withKeyApproved := s201Approve(t, env, withKey)
	daveID := s201AppliedPersonID(t, env, withKey.ProposalId)
	dave := seedExtraCredentialForPerson(t, env.ctx, env.appPool, env.admin, daveID)
	if _, _, err := env.svc.CreateEnrollInvite(env.ctx, env.sessionP, withKeyApproved.ProposalId, ""); !errors.Is(err, api.ErrInvalidState) {
		t.Errorf("person.add invite for person with key = %v, want ErrInvalidState", err)
	}
	// Revoked keys still count as having enrolled a key.
	revoke, created, err := env.svc.CreateProposal(env.ctx, env.proposeP, proposals.ActionRequest{
		Type: "key.revoke", CredentialID: dave.credentialID,
	}, "")
	if err != nil || !created {
		t.Fatalf("create key.revoke = %+v created=%v err=%v", revoke, created, err)
	}
	revoked := s201Approve(t, env, revoke)
	if revoked.Status != apigen.ProposalStatusApplied {
		t.Fatalf("key.revoke status = %s, want applied", revoked.Status)
	}
	if _, _, err := env.svc.CreateEnrollInvite(env.ctx, env.sessionP, withKeyApproved.ProposalId, ""); !errors.Is(err, api.ErrInvalidState) {
		t.Errorf("person.add invite for person with revoked key = %v, want ErrInvalidState", err)
	}

	// Superseded proposal is invalid_state.
	frank := s201CreatePersonAdd(t, env, "frank", "member")
	changed := env.policy
	changed.Release.RequestTTLSeconds = 1800
	s201ApplyPolicyChange(t, env, changed)
	if _, _, err := env.svc.CreateEnrollInvite(env.ctx, env.sessionP, frank.ProposalId, ""); !errors.Is(err, api.ErrInvalidState) {
		t.Errorf("superseded person.add invite = %v, want ErrInvalidState", err)
	}

	// Expired pending proposal is invalid_state.
	expiring := s201CreatePersonAdd(t, env, "erin", "member")
	env.clock.Advance(time.Duration(proposals.DefaultProposalLifetime+1) * time.Second)
	if _, _, err := env.svc.CreateEnrollInvite(env.ctx, env.sessionP, expiring.ProposalId, ""); !errors.Is(err, api.ErrInvalidState) {
		t.Errorf("expired person.add invite = %v, want ErrInvalidState", err)
	}
}

func TestS_201_4_DuplicateLoginAPI(t *testing.T) {
	env := newS58Env(t, s58Options{
		extra: []extraKeyOpts{{Roles: []string{"member"}, Login: "carol", GitHubID: 43}},
	})
	// Linked login is taken ignoring case.
	if _, _, err := env.svc.CreateProposal(env.ctx, env.proposeP, proposals.ActionRequest{
		Type: "person.add", GitHubLogin: "CAROL", Roles: []string{"member"},
	}, ""); !errors.Is(err, api.ErrConflict) {
		t.Errorf("duplicate linked login create = %v, want ErrConflict", err)
	}
	// Two open proposals for the same waiting login can both be created.
	open1 := s201CreatePersonAdd(t, env, "bob", "member")
	open2 := s201CreatePersonAdd(t, env, "BOB", "admin")
	first := s201Approve(t, env, open1)
	if first.Status != apigen.ProposalStatusApplied {
		t.Fatalf("first person.add status = %s, want applied", first.Status)
	}
	// Once applied and waiting to link, the login is taken ignoring case.
	if _, _, err := env.svc.CreateProposal(env.ctx, env.proposeP, proposals.ActionRequest{
		Type: "person.add", GitHubLogin: "bob", Roles: []string{"member"},
	}, ""); !errors.Is(err, api.ErrConflict) {
		t.Errorf("duplicate waiting login create = %v, want ErrConflict", err)
	}
	// Applying the second open proposal is a precondition supersede.
	second := s201Approve(t, env, open2)
	if second.Status != apigen.ProposalStatusSuperseded {
		t.Errorf("second person.add status = %s, want superseded", second.Status)
	}
}

func TestS_201_3_PersonAddInviteTamperChainInvalid(t *testing.T) {
	env := newS58Env(t, s58Options{})
	pr := s201CreatePersonAdd(t, env, "bob", "member")
	approved := s201Approve(t, env, pr)
	if _, err := env.adminPool.Exec(env.ctx,
		`UPDATE public.proposals SET action_body=$2 WHERE org_id='acme' AND proposal_id=$1`,
		approved.ProposalId, []byte(`{"tampered":true}`)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := env.svc.CreateEnrollInvite(env.ctx, env.sessionP, approved.ProposalId, ""); !errors.Is(err, api.ErrChainInvalid) {
		t.Errorf("tampered person.add proposal invite = %v, want ErrChainInvalid", err)
	}
}

func TestS_201_21_FormerAdminCannotCreateInvite(t *testing.T) {
	env := newS58Env(t, s58Options{
		extra: []extraKeyOpts{{Roles: []string{"admin"}, Login: "carol", GitHubID: 43}},
		policy: func(e *s58Env) engine.Policy {
			admins := []string{e.admin.personID, e.extras[0].personID}
			sort.Strings(admins)
			return s58Policy([]string{e.admin.personID}, func(p *engine.Policy) {
				p.Governance = &engine.Governance{
					Admins:      admins,
					AdminQuorum: intPtrAPI(1),
				}
			})
		},
	})
	carol := env.extras[0]
	// Approved under the old policy where alice is an effective admin.
	personAdd := s201CreatePersonAdd(t, env, "bob", "member")
	personAddApplied := s201Approve(t, env, personAdd)
	bobID := s201AppliedPersonID(t, env, personAdd.ProposalId)
	keyEnroll := s126ApplyKeyEnroll(t, env, bobID)

	// Demote alice: the new policy's only effective admin is carol.
	demote := env.policy
	demote.Governance = &engine.Governance{
		Admins:      []string{carol.personID},
		AdminQuorum: intPtrAPI(1),
	}
	s201ApplyPolicyChange(t, env, demote)

	if _, _, err := env.svc.CreateEnrollInvite(env.ctx, env.sessionP, personAddApplied.ProposalId, ""); !errors.Is(err, api.ErrForbidden) {
		t.Errorf("former admin person.add invite = %v, want ErrForbidden", err)
	}
	if _, _, err := env.svc.CreateEnrollInvite(env.ctx, env.sessionP, keyEnroll.ProposalId, ""); !errors.Is(err, api.ErrForbidden) {
		t.Errorf("former admin key.enroll invite = %v, want ErrForbidden", err)
	}

	// The current effective admin can still mint both invites.
	carolSession := env.sessionFor(carol)
	if inv, created, err := env.svc.CreateEnrollInvite(env.ctx, carolSession, personAddApplied.ProposalId, ""); err != nil || !created {
		t.Errorf("current admin person.add invite = %+v created=%v err=%v", inv, created, err)
	}
	if inv, created, err := env.svc.CreateEnrollInvite(env.ctx, carolSession, keyEnroll.ProposalId, ""); err != nil || !created {
		t.Errorf("current admin key.enroll invite = %+v created=%v err=%v", inv, created, err)
	}
}
