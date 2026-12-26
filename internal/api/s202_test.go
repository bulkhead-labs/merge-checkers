package api_test

import (
	"context"
	"errors"
	"sort"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/bulkhead-labs/merge-checkers/internal/api"
	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
	"github.com/bulkhead-labs/merge-checkers/internal/checks"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/proposals"
	"github.com/bulkhead-labs/merge-checkers/internal/store"
	"github.com/bulkhead-labs/merge-checkers/internal/webauthn/webauthntest"
)

func s202SoloPolicy(e *s58Env) engine.Policy {
	return s58Policy([]string{e.admin.personID}, func(p *engine.Policy) {
		p.Release.AllowInitiators = false
		p.Governance = &engine.Governance{Admins: []string{e.admin.personID}, AdminQuorum: intPtrAPI(1)}
	})
}

func s202Proposer(t *testing.T, e *s58Env, proposalID string) string {
	t.Helper()
	var body []byte
	if err := e.adminPool.QueryRow(e.ctx,
		`SELECT body FROM public.events WHERE org_id='acme' AND type=$1 AND subject=$2`,
		facts.TypeProposalCreated, proposalID).Scan(&body); err != nil {
		t.Fatalf("load proposal.created: %v", err)
	}
	env, err := events.Decode(body)
	if err != nil {
		t.Fatalf("decode proposal.created: %v", err)
	}
	payload, ok := env.Payload.(map[string]any)
	if !ok {
		t.Fatalf("proposal.created payload is %T", env.Payload)
	}
	proposer, _ := payload["proposer_person_id"].(string)
	return proposer
}

func TestS_202_1_ServiceStarterOwnApprovalCounts(t *testing.T) {
	actions := []string{"policy.change", "person.add", "key.enroll", "key.revoke"}
	for _, actionType := range actions {
		t.Run(actionType, func(t *testing.T) {
			env := newS58Env(t, s58Options{policy: s202SoloPolicy})
			var req proposals.ActionRequest
			var newHash string
			switch actionType {
			case "policy.change":
				newPolicy := env.policy
				newPolicy.Release.AllowSyncedPasskeys = !newPolicy.Release.AllowSyncedPasskeys
				newHash = engine.HashPolicy(newPolicy)
				req = proposals.ActionRequest{Type: "policy.change", Policy: &newPolicy}
			case "person.add":
				req = proposals.ActionRequest{Type: "person.add", GitHubLogin: "newbie", Roles: []string{facts.RoleMember}}
			case "key.enroll":
				req = proposals.ActionRequest{Type: "key.enroll", PersonID: env.admin.personID}
			case "key.revoke":
				req = proposals.ActionRequest{Type: "key.revoke", CredentialID: env.admin.credentialID}
			}
			view, created, err := env.svc.CreateProposal(env.ctx, env.sessionP, req, "")
			if err != nil || !created {
				t.Fatalf("session CreateProposal %s = %+v created=%v err=%v", actionType, view, created, err)
			}
			if got := s202Proposer(t, env, view.ProposalId); got != env.admin.personID {
				t.Fatalf("proposal created by session proposer = %q, want %q", got, env.admin.personID)
			}
			approved, err := env.svc.ApproveProposal(env.ctx, env.sessionP, view.ProposalId,
				s58SignWire(t, env.admin, view.Digest, webauthntest.Mutate{}), "")
			if err != nil {
				t.Fatalf("starter ApproveProposal %s: %v", actionType, err)
			}
			if approved.Status != apigen.ProposalStatusApplied || len(approved.Approvals) != 1 ||
				approved.Quorum != (apigen.QuorumState{RequiredPeople: 1, ApprovedPeople: 1, Satisfied: true}) {
				t.Fatalf("approved %s = %+v", actionType, approved)
			}
			if approved.Approvals[0].PersonId != env.admin.personID {
				t.Errorf("approval person = %q, want starter %q", approved.Approvals[0].PersonId, env.admin.personID)
			}
			if got := env.countEventsType(facts.TypeProposalApplied); got != 1 {
				t.Errorf("proposal.applied events = %d, want 1", got)
			}
			switch actionType {
			case "policy.change":
				tx, err := env.appPool.Begin(env.ctx)
				if err != nil {
					t.Fatal(err)
				}
				_, latestHash, err := facts.LatestPolicy(env.ctx, tx, "acme")
				_ = tx.Rollback(env.ctx)
				if err != nil || latestHash != newHash {
					t.Errorf("latest policy = %s err=%v, want %s", latestHash, err, newHash)
				}
				if got := env.countEventsType(facts.TypePolicyVersion); got != 2 {
					t.Errorf("policy.version events = %d, want 2", got)
				}
			case "person.add":
				if got := env.countEventsType(facts.TypePersonAdded); got != 2 {
					t.Errorf("person.added events = %d, want 2", got)
				}
			case "key.revoke":
				if got := env.countEventsType(facts.TypeCredentialRevoked); got != 1 {
					t.Errorf("credential.revoked events = %d, want 1", got)
				}
			case "key.enroll":
				if got := env.countEventsType(facts.TypePolicyVersion); got != 1 {
					t.Errorf("policy.version events = %d, want 1", got)
				}
				if got := env.countEventsType(facts.TypePersonAdded); got != 1 {
					t.Errorf("person.added events = %d, want 1", got)
				}
				if got := env.countEventsType(facts.TypeCredentialRevoked); got != 0 {
					t.Errorf("credential.revoked events = %d, want 0", got)
				}
			}
		})
	}
}

func TestS_202_2_ServiceQuorumTwoStarterCountsOnce(t *testing.T) {
	env := newS58Env(t, s58Options{
		extra: []extraKeyOpts{{Roles: []string{facts.RoleAdmin}, Login: "bob", GitHubID: 43}},
		policy: func(e *s58Env) engine.Policy {
			admins := []string{e.admin.personID, e.extras[0].personID}
			sort.Strings(admins)
			return s58Policy([]string{admins[0], admins[1]}, func(p *engine.Policy) {
				p.Release.AllowInitiators = false
				p.Governance = &engine.Governance{
					Admins:      admins,
					AdminQuorum: intPtrAPI(2),
				}
			})
		},
	})
	prop, created, err := env.svc.CreateProposal(env.ctx, env.sessionP,
		proposals.ActionRequest{Type: "key.enroll", PersonID: env.admin.personID}, "")
	if err != nil || !created {
		t.Fatalf("create = %+v created=%v err=%v", prop, created, err)
	}
	after1, err := env.svc.ApproveProposal(env.ctx, env.sessionP, prop.ProposalId,
		s58SignWire(t, env.admin, prop.Digest, webauthntest.Mutate{}), "")
	if err != nil || after1.Status != apigen.ProposalStatusPending ||
		after1.Quorum != (apigen.QuorumState{RequiredPeople: 2, ApprovedPeople: 1, Satisfied: false}) {
		t.Fatalf("after starter approval = %+v err=%v", after1, err)
	}
	alice2 := seedExtraCredentialForPerson(t, env.ctx, env.appPool, env.admin, env.admin.personID)
	alice2Session := env.sessionFor(alice2)
	after2, err := env.svc.ApproveProposal(env.ctx, alice2Session, prop.ProposalId,
		s58SignWire(t, alice2, prop.Digest, webauthntest.Mutate{}), "")
	if err != nil || after2.Status != apigen.ProposalStatusPending || len(after2.Approvals) != 2 ||
		after2.Quorum != (apigen.QuorumState{RequiredPeople: 2, ApprovedPeople: 1, Satisfied: false}) {
		t.Fatalf("second key of starter = %+v err=%v", after2, err)
	}
	bob := env.extras[0]
	bobSession := env.sessionFor(bob)
	after3, err := env.svc.ApproveProposal(env.ctx, bobSession, prop.ProposalId,
		s58SignWire(t, bob, prop.Digest, webauthntest.Mutate{}), "")
	if err != nil || after3.Status != apigen.ProposalStatusApplied ||
		after3.Quorum != (apigen.QuorumState{RequiredPeople: 2, ApprovedPeople: 2, Satisfied: true}) {
		t.Fatalf("second admin approval = %+v err=%v", after3, err)
	}
}

func TestS_202_3_ServiceOmittedQuorumNeedsAllAdmins(t *testing.T) {
	env := newS58Env(t, s58Options{
		extra: []extraKeyOpts{{Roles: []string{facts.RoleAdmin}, Login: "bob", GitHubID: 43}},
		policy: func(e *s58Env) engine.Policy {
			admins := []string{e.admin.personID, e.extras[0].personID}
			sort.Strings(admins)
			return s58Policy([]string{admins[0], admins[1]}, func(p *engine.Policy) {
				p.Release.AllowInitiators = false
				p.Governance = &engine.Governance{Admins: admins}
			})
		},
	})
	prop, created, err := env.svc.CreateProposal(env.ctx, env.sessionP,
		proposals.ActionRequest{Type: "key.enroll", PersonID: env.admin.personID}, "")
	if err != nil || !created {
		t.Fatalf("create = %+v created=%v err=%v", prop, created, err)
	}
	if prop.Quorum != (apigen.QuorumState{RequiredPeople: 2, ApprovedPeople: 0, Satisfied: false}) {
		t.Fatalf("initial quorum = %+v, want 2 required", prop.Quorum)
	}
	after1, err := env.svc.ApproveProposal(env.ctx, env.sessionP, prop.ProposalId,
		s58SignWire(t, env.admin, prop.Digest, webauthntest.Mutate{}), "")
	if err != nil || after1.Status != apigen.ProposalStatusPending ||
		after1.Quorum != (apigen.QuorumState{RequiredPeople: 2, ApprovedPeople: 1, Satisfied: false}) {
		t.Fatalf("after starter approval = %+v err=%v", after1, err)
	}
	bob := env.extras[0]
	after2, err := env.svc.ApproveProposal(env.ctx, env.sessionFor(bob), prop.ProposalId,
		s58SignWire(t, bob, prop.Digest, webauthntest.Mutate{}), "")
	if err != nil || after2.Status != apigen.ProposalStatusApplied ||
		after2.Quorum != (apigen.QuorumState{RequiredPeople: 2, ApprovedPeople: 2, Satisfied: true}) {
		t.Fatalf("after second admin approval = %+v err=%v", after2, err)
	}
}

func TestS_202_4_ServiceNonAdminStarterRefused(t *testing.T) {
	env := newS58Env(t, s58Options{
		extra:  []extraKeyOpts{{Roles: []string{facts.RoleMember}, Login: "bob", GitHubID: 43}},
		policy: s202SoloPolicy,
	})
	member := env.extras[0]
	memberSession := env.sessionFor(member)
	prop, created, err := env.svc.CreateProposal(env.ctx, memberSession,
		proposals.ActionRequest{Type: "key.enroll", PersonID: env.admin.personID}, "")
	if err != nil || !created {
		t.Fatalf("member create = %+v created=%v err=%v", prop, created, err)
	}
	if got := s202Proposer(t, env, prop.ProposalId); got != member.personID {
		t.Fatalf("proposer = %q, want member %q", got, member.personID)
	}
	before := env.countEvents()
	if _, err := env.svc.ApproveProposal(env.ctx, memberSession, prop.ProposalId,
		s58SignWire(t, member, prop.Digest, webauthntest.Mutate{}), ""); !errors.Is(err, api.ErrForbidden) {
		t.Fatalf("non-admin starter approve = %v, want ErrForbidden", err)
	}
	if got := env.countEvents(); got != before {
		t.Errorf("non-admin starter refusal appended events: %d -> %d", before, got)
	}
}

func TestS_202_7_ServiceTokenCreatedProposalHasNoStarter(t *testing.T) {
	env := newS58Env(t, s58Options{policy: s202SoloPolicy})
	prop, created, err := env.svc.CreateProposal(env.ctx, env.proposeP,
		proposals.ActionRequest{Type: "key.enroll", PersonID: env.admin.personID}, "")
	if err != nil || !created {
		t.Fatalf("token create = %+v created=%v err=%v", prop, created, err)
	}
	if got := s202Proposer(t, env, prop.ProposalId); got != "" {
		t.Fatalf("token proposal proposer = %q, want empty", got)
	}
	approved, err := env.svc.ApproveProposal(env.ctx, env.sessionP, prop.ProposalId,
		s58SignWire(t, env.admin, prop.Digest, webauthntest.Mutate{}), "")
	if err != nil || approved.Status != apigen.ProposalStatusApplied ||
		approved.Quorum != (apigen.QuorumState{RequiredPeople: 1, ApprovedPeople: 1, Satisfied: true}) {
		t.Fatalf("token proposal approval = %+v err=%v", approved, err)
	}
}

func TestS_202_8_ReleaseInitiatorRuleUnchanged(t *testing.T) {
	db, admin, app, ctx := testDB(t)
	signer := db.PoolAs(t, store.RoleSigner)
	alice := seedKeyWorld(t, ctx, app, "acme", keyWorldOpts{GitHubLogin: "alice", GitHubID: 101, CounterStep: 1})
	basePolicy := checks.M1Policy([]string{alice.personID}, []string{"acme/app"})
	basePolicy.Release.AllowInitiators = false
	basePolicy.Governance = &engine.Governance{Admins: []string{alice.personID}, AdminQuorum: intPtrAPI(1)}
	baseHash := s58SeedPolicy(t, ctx, app, "acme", basePolicy)
	clock := newTestClock(time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC))
	svc := api.NewServiceWithClock(app, clock.Now)
	auth := api.NewAuthenticatorWithClock(app, clock.Now)
	signIn := api.NewSignInService(app, api.SignInOptions{Now: clock.Now, SessionTTL: 72 * time.Hour})
	res := beginAndSignIn(t, ctx, app, signIn, alice)
	sessionP, err := auth.AuthenticateSession(ctx, res.Token)
	if err != nil {
		t.Fatal(err)
	}
	newPolicy := basePolicy
	newPolicy.Release.AllowSyncedPasskeys = true
	newHash := engine.HashPolicy(newPolicy)
	if newHash == baseHash {
		t.Fatal("new policy hash equals base")
	}
	prop, created, err := svc.CreateProposal(ctx, sessionP,
		proposals.ActionRequest{Type: "policy.change", Policy: &newPolicy}, "")
	if err != nil || !created {
		t.Fatalf("admin create policy.change = %+v created=%v err=%v", prop, created, err)
	}
	approved, err := svc.ApproveProposal(ctx, sessionP, prop.ProposalId,
		s58SignWire(t, alice, prop.Digest, webauthntest.Mutate{}), "")
	if err != nil || approved.Status != apigen.ProposalStatusApplied {
		t.Fatalf("admin approve own policy.change = %+v err=%v", approved, err)
	}
	tx, err := app.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	_, latestHash, err := facts.LatestPolicy(ctx, tx, "acme")
	_ = tx.Rollback(ctx)
	if err != nil || latestHash != newHash {
		t.Fatalf("latest policy = %s err=%v, want %s", latestHash, err, newHash)
	}
	// The held decision's PR initiator list includes the admin's GitHub id
	// (101), so the same person who started and approved the policy change is
	// still refused when releasing their own PR.
	decisionID, _, _, _ := seedDecision(t, ctx, app, signer, decisionSeed{
		Org: "acme", Repo: "app", PR: 1, Head: "0123456789abcdef0123456789abcdef01234567",
		Policy: newPolicy, PolicyHash: newHash,
		Outcome: engine.OutcomeHeld, VerdictKind: engine.VerdictDeny,
	})
	req, created, err := svc.CreateReleaseRequest(ctx, sessionP, decisionID, "")
	if err != nil || !created {
		t.Fatalf("CreateReleaseRequest = %+v created=%v err=%v", req, created, err)
	}
	beforeReleaseRecorded := countEventsTypeAPI(t, ctx, admin, "acme", facts.TypeReleaseRecorded)
	if _, err := svc.ApproveReleaseRequest(ctx, sessionP, req.ReleaseRequestId,
		s58SignWire(t, alice, req.Digest, webauthntest.Mutate{}), ""); !errors.Is(err, api.ErrForbidden) {
		t.Fatalf("initiator release approval = %v, want ErrForbidden", err)
	}
	if got := countEventsTypeAPI(t, ctx, admin, "acme", facts.TypeReleaseRecorded); got != beforeReleaseRecorded {
		t.Errorf("initiator refusal appended release.recorded: %d -> %d", beforeReleaseRecorded, got)
	}
}

func countEventsTypeAPI(t *testing.T, ctx context.Context, pool *pgxpool.Pool, org, typ string) int {
	t.Helper()
	var n int
	if err := pool.QueryRow(ctx,
		`SELECT count(*) FROM public.events WHERE org_id=$1 AND type=$2`, org, typ).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}
