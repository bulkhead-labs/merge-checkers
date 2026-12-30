package enroll_test

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/enroll"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/keys"
	"github.com/bulkhead-labs/merge-checkers/internal/proposals"
	"github.com/bulkhead-labs/merge-checkers/internal/webauthn"
	"github.com/bulkhead-labs/merge-checkers/internal/webauthn/webauthntest"
)

type s201World struct {
	w         *enrollWorld
	adminID   string
	adminCred string
	adminAuth *webauthntest.Authenticator
}

func newS201World(t *testing.T) *s201World {
	t.Helper()
	w := newEnrollWorld(t)
	res := w.bootstrap()
	auth := newAuthenticator(t, false)
	if _, err := w.linkPerson(res.InviteURL, testLogin); err != nil {
		t.Fatalf("link alice: %v", err)
	}
	reg, err := w.registerKey(res.InviteURL, auth)
	if err != nil {
		t.Fatalf("register alice first key: %v", err)
	}
	return &s201World{w: w, adminID: res.PersonID, adminCred: reg.Credential.CredentialId, adminAuth: auth}
}

func (s *s201World) latestPolicyHash() string {
	s.w.t.Helper()
	tx, err := s.w.app.BeginTx(s.w.ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		s.w.t.Fatal(err)
	}
	defer tx.Rollback(context.Background())
	_, hash, err := facts.LatestPolicy(s.w.ctx, tx, testOrg)
	if err != nil {
		s.w.t.Fatalf("LatestPolicy: %v", err)
	}
	return hash
}

func (s *s201World) appendApprovedProposal(action engine.ProposalAction, baseHash string) (string, string) {
	s.w.t.Helper()
	now := s.w.clock.Now().UTC().Truncate(time.Microsecond)
	pid, err := proposals.NewProposalID()
	if err != nil {
		s.w.t.Fatal(err)
	}
	rawNonce := make([]byte, 32)
	if _, err := rand.Read(rawNonce); err != nil {
		s.w.t.Fatal(err)
	}
	action.Org = testOrg
	action.BasePolicyHash = baseHash
	action.AppliesAt = now.Unix()
	action.Nonce = base64.RawURLEncoding.EncodeToString(rawNonce)
	action.Expires = now.Unix() + proposals.DefaultProposalLifetime
	digest, err := action.Digest()
	if err != nil {
		s.w.t.Fatal(err)
	}
	digestStr := base64.RawURLEncoding.EncodeToString(digest[:])
	a, err := s.adminAuth.GetAssertion(s.w.rpID, s.w.origin, digest[:], webauthntest.Mutate{})
	if err != nil {
		s.w.t.Fatalf("GetAssertion proposal: %v", err)
	}
	b64 := base64.RawURLEncoding.EncodeToString
	wire := facts.ReleaseAssertion{
		CredentialID:      b64(a.CredentialID),
		AuthenticatorData: b64(a.AuthenticatorData),
		ClientDataJSON:    b64(a.ClientDataJSON),
		Signature:         b64(a.Signature),
	}
	if len(a.UserHandle) > 0 {
		wire.UserHandle = b64(a.UserHandle)
	}
	tx, err := s.w.app.Begin(s.w.ctx)
	if err != nil {
		s.w.t.Fatal(err)
	}
	defer tx.Rollback(context.Background())
	log := proposals.NewFullLog(now)
	writer := proposals.NewWriter(log)
	if _, err := writer.AppendProposalCreated(s.w.ctx, tx, testOrg, "app", facts.ProposalCreated{
		ProposalID: pid, Action: action,
	}, now); err != nil {
		s.w.t.Fatalf("AppendProposalCreated: %v", err)
	}
	if _, err := keys.VerifyAndRecordAssertion(s.w.ctx, tx, keys.NewWriter(log), keys.AssertionRequest{
		Org:          testOrg,
		Actor:        "app",
		CredentialID: s.adminCred,
		Nonce:        action.Nonce,
		Purpose:      facts.PurposeProposal,
		Action:       pid,
		Expect:       webauthn.Expect{RPID: s.w.rpID, Origin: s.w.origin, Challenge: digest},
		Assertion: webauthn.Assertion{
			CredentialID:      a.CredentialID,
			AuthenticatorData: a.AuthenticatorData,
			ClientDataJSON:    a.ClientDataJSON,
			Signature:         a.Signature,
			UserHandle:        a.UserHandle,
		},
		RequireUsable: true,
		SignedAt:      now.Unix(),
	}); err != nil {
		s.w.t.Fatalf("VerifyAndRecordAssertion: %v", err)
	}
	if _, err := writer.AppendProposalApproved(s.w.ctx, tx, testOrg, "app", facts.ProposalApproved{
		ProposalID: pid, PersonID: s.adminID, CredentialID: s.adminCred,
		Digest: digestStr, Assertion: wire,
	}, now); err != nil {
		s.w.t.Fatalf("AppendProposalApproved: %v", err)
	}
	if err := tx.Commit(s.w.ctx); err != nil {
		s.w.t.Fatalf("commit approved proposal: %v", err)
	}
	if err := proposals.NewSweeperWithClock(s.w.app, s.w.clock.Now).RunSweep(s.w.ctx); err != nil {
		s.w.t.Fatalf("sweep apply: %v", err)
	}
	var personID string
	rtx, err := s.w.app.BeginTx(s.w.ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		s.w.t.Fatal(err)
	}
	defer rtx.Rollback(context.Background())
	v, err := proposals.LoadVerified(s.w.ctx, rtx, testOrg, pid)
	if err != nil {
		s.w.t.Fatalf("LoadVerified applied: %v", err)
	}
	if v.Applied == nil {
		s.w.t.Fatalf("proposal %s not applied: %+v", pid, v.Row)
	}
	if v.Action.Action == "person.add" {
		personID = v.Applied.Applied.PersonID
	}
	return pid, personID
}

func (s *s201World) addPerson(login string) (proposalID, personID string) {
	s.w.t.Helper()
	return s.appendApprovedProposal(engine.ProposalAction{
		Action: "person.add", GitHubLogin: login, Roles: []string{facts.RoleMember}, FirstKey: true,
	}, s.latestPolicyHash())
}

func (s *s201World) keyEnroll(personID string) string {
	s.w.t.Helper()
	pid, _ := s.appendApprovedProposal(engine.ProposalAction{
		Action: "key.enroll", PersonID: personID,
	}, s.latestPolicyHash())
	return pid
}

func (s *s201World) mintInvite(proposalID, personID, login string) (url, token string) {
	s.w.t.Helper()
	now := s.w.clock.Now().UTC().Truncate(time.Microsecond)
	tx, err := s.w.app.Begin(s.w.ctx)
	if err != nil {
		s.w.t.Fatal(err)
	}
	defer tx.Rollback(context.Background())
	var seq int64
	var hash []byte
	var writer string
	if err := tx.QueryRow(s.w.ctx, `SELECT seq, hash, writer FROM public.mc_lock_head($1::text)`, testOrg).
		Scan(&seq, &hash, &writer); err != nil {
		s.w.t.Fatal(err)
	}
	issued, err := enroll.MintInviteTx(s.w.ctx, tx, enroll.MintInviteRequest{
		Org: testOrg, PersonID: personID, ApprovedGitHubLogin: login,
		ProposalID: proposalID, Actor: s.adminID, Now: now, InviteTTL: enroll.DefaultInviteTTL,
	})
	if err != nil {
		s.w.t.Fatalf("MintInviteTx: %v", err)
	}
	if err := tx.Commit(s.w.ctx); err != nil {
		s.w.t.Fatal(err)
	}
	tok := inviteToken(s.w.t, issued.URL)
	return issued.URL, tok
}

func (s *s201World) registerInputForInvite(inviteURL string, auth *webauthntest.Authenticator) enroll.RegisterInput {
	s.w.t.Helper()
	token := inviteToken(s.w.t, inviteURL)
	proof := s.w.proofForToken(s.w.t, token)
	redeem, err := s.w.svc.Redeem(s.w.ctx, token, proof)
	if err != nil {
		s.w.t.Fatalf("Redeem: %v", err)
	}
	challenge, err := base64.RawURLEncoding.DecodeString(redeem.Options.Challenge)
	if err != nil {
		s.w.t.Fatal(err)
	}
	handle, err := base64.RawURLEncoding.DecodeString(redeem.Options.UserId)
	if err != nil {
		s.w.t.Fatal(err)
	}
	reg, err := auth.MakeCredential(redeem.Options.RpId, s.w.origin, challenge, handle)
	if err != nil {
		s.w.t.Fatal(err)
	}
	return enroll.RegisterInput{
		InviteToken:       token,
		ChallengeID:       redeem.ChallengeId,
		CredentialID:      base64.RawURLEncoding.EncodeToString(reg.CredentialID),
		ClientDataJSON:    base64.RawURLEncoding.EncodeToString(reg.ClientDataJSON),
		AttestationObject: base64.RawURLEncoding.EncodeToString(reg.AttestationObject),
		ProofCookie:       proof,
	}
}

func (s *s201World) finishInputFromRedeem(token string, redeem apigen.EnrollRedeemResponse, auth *webauthntest.Authenticator, proof string) enroll.RegisterInput {
	s.w.t.Helper()
	challenge, err := base64.RawURLEncoding.DecodeString(redeem.Options.Challenge)
	if err != nil {
		s.w.t.Fatal(err)
	}
	handle, err := base64.RawURLEncoding.DecodeString(redeem.Options.UserId)
	if err != nil {
		s.w.t.Fatal(err)
	}
	reg, err := auth.MakeCredential(redeem.Options.RpId, s.w.origin, challenge, handle)
	if err != nil {
		s.w.t.Fatal(err)
	}
	return enroll.RegisterInput{
		InviteToken:       token,
		ChallengeID:       redeem.ChallengeId,
		CredentialID:      base64.RawURLEncoding.EncodeToString(reg.CredentialID),
		ClientDataJSON:    base64.RawURLEncoding.EncodeToString(reg.ClientDataJSON),
		AttestationObject: base64.RawURLEncoding.EncodeToString(reg.AttestationObject),
		ProofCookie:       proof,
	}
}

func s201TamperEventBody(t *testing.T, w *enrollWorld, typ, subject string, mutate func([]byte) []byte) {
	t.Helper()
	if _, err := w.admin.Exec(w.ctx, `ALTER TABLE public.events DISABLE TRIGGER ALL`); err != nil {
		t.Fatal(err)
	}
	var seq int64
	var body []byte
	if err := w.admin.QueryRow(w.ctx,
		`SELECT seq, body FROM public.events WHERE org_id=$1 AND type=$2 AND subject=$3 ORDER BY seq DESC LIMIT 1`,
		testOrg, typ, subject).Scan(&seq, &body); err != nil {
		t.Fatal(err)
	}
	if _, err := w.admin.Exec(w.ctx, `UPDATE public.events SET body=$1 WHERE org_id=$2 AND seq=$3`,
		mutate(body), testOrg, seq); err != nil {
		t.Fatal(err)
	}
	if _, err := w.admin.Exec(w.ctx, `ALTER TABLE public.events ENABLE TRIGGER ALL`); err != nil {
		t.Fatal(err)
	}
}

func TestS_201_1_OneRoundPersonAddLinkAndFirstKey(t *testing.T) {
	s := newS201World(t)
	proposalID, bobID := s.addPerson("bob")
	var beforeInvite int
	if err := s.w.admin.QueryRow(s.w.ctx, `SELECT count(*) FROM public.events WHERE org_id=$1`, testOrg).Scan(&beforeInvite); err != nil {
		t.Fatal(err)
	}
	inviteURL, token := s.mintInvite(proposalID, bobID, "bob")
	var afterInvite int
	if err := s.w.admin.QueryRow(s.w.ctx, `SELECT count(*) FROM public.events WHERE org_id=$1`, testOrg).Scan(&afterInvite); err != nil {
		t.Fatal(err)
	}
	if afterInvite != beforeInvite {
		t.Errorf("mint appended %d events", afterInvite-beforeInvite)
	}
	var storedHash []byte
	var storedProposal, login string
	if err := s.w.admin.QueryRow(s.w.ctx, `
		SELECT token_hash, proposal_id, approved_github_login
		FROM public.enroll_invites WHERE org_id=$1 AND invite_id=(SELECT invite_id FROM public.enroll_invites WHERE org_id=$1 AND proposal_id=$2)`,
		testOrg, proposalID).Scan(&storedHash, &storedProposal, &login); err != nil {
		t.Fatal(err)
	}
	if len(storedHash) != 32 || storedProposal != proposalID || login != "bob" {
		t.Errorf("stored invite hashlen=%d proposal=%q login=%q", len(storedHash), storedProposal, login)
	}
	if strings.Contains(string(storedHash), token) {
		t.Error("plaintext token stored")
	}

	// Wrong GitHub account is 403 wrong-account, names no expected login, and
	// leaves the invite valid for the right account.
	linkedBefore := countEvents(t, s.w.admin, s.w.ctx, testOrg, facts.TypePersonGitHubLinked)
	_, err := s.w.linkPerson(inviteURL, "carol")
	if !errors.Is(err, enroll.ErrWrongGitHubAccount) || !errors.Is(err, enroll.ErrForbidden) {
		t.Fatalf("wrong account link = %v, want ErrWrongGitHubAccount wrapping ErrForbidden", err)
	}
	if strings.Contains(err.Error(), "bob") {
		t.Errorf("wrong account error names expected login: %v", err)
	}
	if got := countEvents(t, s.w.admin, s.w.ctx, testOrg, facts.TypePersonGitHubLinked); got != linkedBefore {
		t.Fatalf("wrong account appended %d person.github_linked events", got-linkedBefore)
	}

	person, err := s.w.linkPerson(inviteURL, "bob")
	if err != nil {
		t.Fatalf("right account link: %v", err)
	}
	if person.PersonId != bobID || person.GithubLogin != "bob" {
		t.Errorf("linked person = %+v, want bob", person)
	}
	auth := newAuthenticator(t, false)
	reg, err := s.w.registerKey(inviteURL, auth)
	if err != nil {
		t.Fatalf("register bob first key: %v", err)
	}
	if reg.Person.PersonId != bobID || reg.Credential.UsableAfter.Before(reg.Credential.EnrolledAt) {
		t.Errorf("registered = %+v", reg)
	}
	if got := countEvents(t, s.w.admin, s.w.ctx, testOrg, facts.TypeCredentialEnrolled); got != 2 {
		t.Errorf("credential.enrolled events = %d, want 2 (alice + bob)", got)
	}
	var consumed bool
	if err := s.w.admin.QueryRow(s.w.ctx,
		`SELECT consumed_at IS NOT NULL FROM public.enroll_invites WHERE org_id=$1 AND proposal_id=$2`,
		testOrg, proposalID).Scan(&consumed); err != nil {
		t.Fatal(err)
	}
	if !consumed {
		t.Error("invite was not consumed by registration")
	}

	// Expired and reused links map to the same unavailable error class.
	if _, err := s.w.svc.Redeem(s.w.ctx, token, s.w.proofForToken(s.w.t, token)); !errors.Is(err, enroll.ErrInviteUnavailable) || !errors.Is(err, enroll.ErrUnauthenticated) {
		t.Errorf("reused invite = %v, want ErrInviteUnavailable wrapping ErrUnauthenticated", err)
	}
	ex := newS201World(t)
	exProposal, exBob := ex.addPerson("bob")
	exURL, exToken := ex.mintInvite(exProposal, exBob, "bob")
	ex.w.clock.Advance(16 * time.Minute)
	if _, err := ex.w.svc.Redeem(ex.w.ctx, exToken, ""); !errors.Is(err, enroll.ErrInviteUnavailable) {
		t.Errorf("expired invite = %v, want ErrInviteUnavailable", err)
	}
	if _, err := ex.w.linkPerson(exURL, "bob"); !errors.Is(err, enroll.ErrInviteUnavailable) {
		t.Errorf("expired link = %v, want ErrInviteUnavailable", err)
	}
}

func TestS_201_3_TamperedInviteProposalApprovalOrPersonChainInvalid(t *testing.T) {
	cases := []struct {
		name   string
		tamper func(t *testing.T, s *s201World, proposalID, personID, inviteURL string)
	}{
		{
			name: "tampered proposal row",
			tamper: func(t *testing.T, s *s201World, proposalID, _, _ string) {
				if _, err := s.w.admin.Exec(s.w.ctx,
					`UPDATE public.proposals SET action_body=$2 WHERE org_id=$1 AND proposal_id=$3`,
					testOrg, []byte(`{"tampered":true}`), proposalID); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "tampered approval event",
			tamper: func(t *testing.T, s *s201World, proposalID, _, _ string) {
				s201TamperEventBody(t, s.w, facts.TypeProposalApproved, proposalID, func(b []byte) []byte {
					return append(append([]byte(nil), b...), ' ')
				})
			},
		},
		{
			name: "tampered person.added event",
			tamper: func(t *testing.T, s *s201World, _, personID, _ string) {
				s201TamperEventBody(t, s.w, facts.TypePersonAdded, personID, func(b []byte) []byte {
					return append(append([]byte(nil), b...), ' ')
				})
			},
		},
		{
			name: "tampered invite login",
			tamper: func(t *testing.T, s *s201World, proposalID, _, _ string) {
				if _, err := s.w.admin.Exec(s.w.ctx,
					`UPDATE public.enroll_invites SET approved_github_login='carol' WHERE org_id=$1 AND proposal_id=$2`,
					testOrg, proposalID); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "tampered invite person",
			tamper: func(t *testing.T, s *s201World, proposalID, _, _ string) {
				if _, err := s.w.admin.Exec(s.w.ctx,
					`UPDATE public.enroll_invites SET person_id=$2 WHERE org_id=$1 AND proposal_id=$3`,
					testOrg, s.adminID, proposalID); err != nil {
					t.Fatal(err)
				}
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := newS201World(t)
			proposalID, bobID := s.addPerson("bob")
			inviteURL, _ := s.mintInvite(proposalID, bobID, "bob")
			linkedBefore := countEvents(t, s.w.admin, s.w.ctx, testOrg, facts.TypePersonGitHubLinked)
			tc.tamper(t, s, proposalID, bobID, inviteURL)
			_, err := s.w.linkPerson(inviteURL, "bob")
			if !errors.Is(err, enroll.ErrChainInvalid) {
				t.Fatalf("link with %s = %v, want ErrChainInvalid", tc.name, err)
			}
			if got := countEvents(t, s.w.admin, s.w.ctx, testOrg, facts.TypePersonGitHubLinked); got != linkedBefore {
				t.Errorf("%s linked %d people", tc.name, got-linkedBefore)
			}
		})
	}
}

func TestS_201_5_TwoConcurrentFinishesEnrollOneKey(t *testing.T) {
	s := newS201World(t)
	proposalID, bobID := s.addPerson("bob")
	inviteURL, _ := s.mintInvite(proposalID, bobID, "bob")
	linkedBefore := countEvents(t, s.w.admin, s.w.ctx, testOrg, facts.TypePersonGitHubLinked)
	if _, err := s.w.linkPerson(inviteURL, "bob"); err != nil {
		t.Fatalf("link bob: %v", err)
	}
	// Redeem twice before either finish consumes the invite, producing two
	// independent challenges.
	auth1 := newAuthenticator(t, false)
	auth2 := newAuthenticator(t, false)
	in1 := s.registerInputForInvite(inviteURL, auth1)
	in2 := s.registerInputForInvite(inviteURL, auth2)
	before := countEvents(t, s.w.admin, s.w.ctx, testOrg, facts.TypeCredentialEnrolled)
	results := make(chan error, 2)
	var wg sync.WaitGroup
	for _, in := range []enroll.RegisterInput{in1, in2} {
		wg.Add(1)
		go func(input enroll.RegisterInput) {
			defer wg.Done()
			_, err := s.w.svc.FinishEnroll(s.w.ctx, input)
			results <- err
		}(in)
	}
	wg.Wait()
	close(results)
	success, failed := 0, 0
	for err := range results {
		if err == nil {
			success++
		} else {
			failed++
		}
	}
	if success != 1 || failed != 1 {
		t.Fatalf("concurrent finishes success=%d failed=%d, want 1 and 1", success, failed)
	}
	if got := countEvents(t, s.w.admin, s.w.ctx, testOrg, facts.TypeCredentialEnrolled); got != before+1 {
		t.Errorf("credential.enrolled events = %d, want %d", got, before+1)
	}
	if got := countEvents(t, s.w.admin, s.w.ctx, testOrg, facts.TypePersonGitHubLinked); got != linkedBefore+1 {
		t.Errorf("person.github_linked events = %d, want %d", got, linkedBefore+1)
	}
}

func TestS_201_16_ExpiredFirstLinkReplacementAndOpenPersonAddInvite(t *testing.T) {
	t.Run("expired first link replaced by key.enroll approval", func(t *testing.T) {
		s := newS201World(t)
		firstProposal, bobID := s.addPerson("bob")
		firstURL, firstToken := s.mintInvite(firstProposal, bobID, "bob")
		s.w.clock.Advance(16 * time.Minute)
		if _, err := s.w.svc.Redeem(s.w.ctx, firstToken, ""); !errors.Is(err, enroll.ErrInviteUnavailable) {
			t.Fatalf("expired first invite redeem = %v, want ErrInviteUnavailable", err)
		}

		keyEnrollProposal := s.keyEnroll(bobID)
		// The replacement uses the approved person.add login for the unlinked person.
		replacementURL, _ := s.mintInvite(keyEnrollProposal, bobID, "bob")
		// The expired first invite remains expired.
		if _, err := s.w.linkPerson(firstURL, "bob"); !errors.Is(err, enroll.ErrInviteUnavailable) {
			t.Fatalf("expired first link = %v, want ErrInviteUnavailable", err)
		}
		linkedBefore := countEvents(t, s.w.admin, s.w.ctx, testOrg, facts.TypePersonGitHubLinked)
		if _, err := s.w.linkPerson(replacementURL, "bob"); err != nil {
			t.Fatalf("replacement link: %v", err)
		}
		auth := newAuthenticator(t, false)
		if _, err := s.w.registerKey(replacementURL, auth); err != nil {
			t.Fatalf("replacement register: %v", err)
		}
		if got := countEvents(t, s.w.admin, s.w.ctx, testOrg, facts.TypePersonGitHubLinked); got != linkedBefore+1 {
			t.Errorf("person.github_linked events = %d, want %d", got, linkedBefore+1)
		}
	})

	t.Run("open person.add invite cannot enroll a second key", func(t *testing.T) {
		s := newS201World(t)
		personProposal, bobID := s.addPerson("bob")
		personAddURL, _ := s.mintInvite(personProposal, bobID, "bob")
		keyEnrollProposal := s.keyEnroll(bobID)
		replacementURL, _ := s.mintInvite(keyEnrollProposal, bobID, "bob")

		if _, err := s.w.linkPerson(replacementURL, "bob"); err != nil {
			t.Fatalf("link via key.enroll invite: %v", err)
		}
		auth1 := newAuthenticator(t, false)
		if _, err := s.w.registerKey(replacementURL, auth1); err != nil {
			t.Fatalf("register via key.enroll invite: %v", err)
		}

		// The person.add invite is still open but the person already enrolled
		// a key, so FinishEnroll refuses with 409 conflict.
		before := countEvents(t, s.w.admin, s.w.ctx, testOrg, facts.TypeCredentialEnrolled)
		input := s.registerInputForInvite(personAddURL, newAuthenticator(t, false))
		if _, err := s.w.svc.FinishEnroll(s.w.ctx, input); !errors.Is(err, enroll.ErrConflict) {
			t.Fatalf("second key via open person.add invite = %v, want ErrConflict", err)
		}
		if got := countEvents(t, s.w.admin, s.w.ctx, testOrg, facts.TypeCredentialEnrolled); got != before {
			t.Errorf("refused second key appended credential.enrolled: %d -> %d", before, got)
		}
	})
}

func TestS_201_18_FirstKeyRecheckedUnderOrgLock(t *testing.T) {
	s := newS201World(t)
	personProposal, bobID := s.addPerson("bob")
	keyProposal := s.keyEnroll(bobID)
	personURL, _ := s.mintInvite(personProposal, bobID, "bob")
	keyURL, keyToken := s.mintInvite(keyProposal, bobID, "bob")
	// Link bob and complete GitHub sign-in for both invites so both FinishEnroll
	// calls pass the read-phase checks.
	if _, err := s.w.linkPerson(keyURL, "bob"); err != nil {
		t.Fatalf("link bob via key.enroll invite: %v", err)
	}
	personInput := s.registerInputForInvite(personURL, newAuthenticator(t, false))
	keyInput := s.registerInputForInvite(keyURL, newAuthenticator(t, false))

	// Hold the row lock on the key.enroll invite so its FinishEnroll commits
	// last while holding the org head lock; then the person.add FinishEnroll
	// blocks on the org lock after its read snapshot saw no credentials.
	keyHash := sha256HexBytes(keyToken)
	var keyInviteID string
	if err := s.w.admin.QueryRow(s.w.ctx,
		`SELECT invite_id FROM public.enroll_invites WHERE org_id=$1 AND token_hash=$2`,
		testOrg, keyHash).Scan(&keyInviteID); err != nil {
		t.Fatalf("load key.enroll invite id: %v", err)
	}
	blockTx, err := s.w.admin.Begin(s.w.ctx)
	if err != nil {
		t.Fatalf("begin block tx: %v", err)
	}
	defer func() { _ = blockTx.Rollback(s.w.ctx) }()
	if err := blockTx.QueryRow(s.w.ctx,
		`SELECT invite_id FROM public.enroll_invites WHERE org_id=$1 AND invite_id=$2 FOR UPDATE`,
		testOrg, keyInviteID).Scan(&keyInviteID); err != nil {
		t.Fatalf("lock key.enroll invite row: %v", err)
	}

	keyDone := make(chan error, 1)
	go func() {
		_, err := s.w.svc.FinishEnroll(s.w.ctx, keyInput)
		keyDone <- err
	}()
	waitLockWaiters := func(want int, desc string) {
		t.Helper()
		deadline := time.Now().Add(15 * time.Second)
		for time.Now().Before(deadline) {
			var n int
			if err := s.w.admin.QueryRow(s.w.ctx, `
				SELECT count(*) FROM pg_stat_activity
				WHERE datname = current_database() AND state = 'active' AND wait_event_type = 'Lock'
				  AND (query ILIKE '%UPDATE public.enroll\_invites%' OR query ILIKE '%mc\_lock\_head%')`).Scan(&n); err != nil {
				t.Fatalf("query lock waiters: %v", err)
			}
			if n >= want {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatalf("timed out waiting for %s (%d waiters)", desc, want)
	}
	waitLockWaiters(1, "key.enroll finish waiting on invite row lock")

	personDone := make(chan error, 1)
	go func() {
		_, err := s.w.svc.FinishEnroll(s.w.ctx, personInput)
		personDone <- err
	}()
	waitLockWaiters(2, "person.add finish waiting on org lock")

	if err := blockTx.Commit(s.w.ctx); err != nil {
		t.Fatalf("commit block tx: %v", err)
	}
	var keyErr, personErr error
	select {
	case keyErr = <-keyDone:
	case <-time.After(15 * time.Second):
		t.Fatal("key.enroll FinishEnroll did not finish")
	}
	select {
	case personErr = <-personDone:
	case <-time.After(15 * time.Second):
		t.Fatal("person.add FinishEnroll did not finish")
	}
	if keyErr != nil {
		t.Fatalf("key.enroll FinishEnroll = %v, want success", keyErr)
	}
	if !errors.Is(personErr, enroll.ErrConflict) {
		t.Fatalf("person.add FinishEnroll = %v, want ErrConflict from first-key re-check under org lock", personErr)
	}
	if got := countEvents(t, s.w.admin, s.w.ctx, testOrg, facts.TypeCredentialEnrolled); got != 2 {
		t.Errorf("credential.enrolled events = %d, want 2 (alice + one key for bob)", got)
	}
}

func TestS_201_3_TamperedKeyEnrollInviteLoginChainInvalid(t *testing.T) {
	s := newS201World(t)
	_, bobID := s.addPerson("bob")
	keyProposal := s.keyEnroll(bobID)
	inviteURL, _ := s.mintInvite(keyProposal, bobID, "bob")
	if _, err := s.w.admin.Exec(s.w.ctx,
		`UPDATE public.enroll_invites SET approved_github_login='carol' WHERE org_id=$1 AND proposal_id=$2`,
		testOrg, keyProposal); err != nil {
		t.Fatal(err)
	}
	linkedBefore := countEvents(t, s.w.admin, s.w.ctx, testOrg, facts.TypePersonGitHubLinked)
	for _, login := range []string{"carol", "bob"} {
		if _, err := s.w.linkPerson(inviteURL, login); !errors.Is(err, enroll.ErrChainInvalid) {
			t.Fatalf("link key.enroll invite with tampered login as %s = %v, want ErrChainInvalid", login, err)
		}
	}
	if got := countEvents(t, s.w.admin, s.w.ctx, testOrg, facts.TypePersonGitHubLinked); got != linkedBefore {
		t.Errorf("tampered key.enroll invite linked %d people", got-linkedBefore)
	}
}

func TestS_201_19_BrowserProofCookieBindsEnrollmentToGitHubSignIn(t *testing.T) {
	t.Run("hijack from another browser fails and same browser succeeds", func(t *testing.T) {
		s := newS201World(t)
		proposalID, bobID := s.addPerson("bob")
		_, token := s.mintInvite(proposalID, bobID, "bob")

		// Before bob signs in, the URL holder has no proof cookie.
		if _, err := s.w.svc.Redeem(s.w.ctx, token, ""); !errors.Is(err, enroll.ErrEnrollmentProof) || !errors.Is(err, enroll.ErrGitHubSignInFailed) || !errors.Is(err, enroll.ErrUnauthenticated) {
			t.Fatalf("redeem before sign-in without proof = %v, want ErrEnrollmentProof wrapping sign-in failed/unauthenticated", err)
		}

		// Bob completes GitHub sign-in in his own browser.
		_, bobProof, err := s.w.finishLinkToken(token, "bob")
		if err != nil {
			t.Fatalf("bob GitHub sign-in: %v", err)
		}

		// The URL holder still cannot redeem or register after bob links.
		if _, err := s.w.svc.Redeem(s.w.ctx, token, ""); !errors.Is(err, enroll.ErrEnrollmentProof) {
			t.Fatalf("holder redeem after bob linked = %v, want ErrEnrollmentProof", err)
		}
		for _, badProof := range []string{"", "not-a-sealed-cookie"} {
			if _, err := s.w.svc.Redeem(s.w.ctx, token, badProof); !errors.Is(err, enroll.ErrEnrollmentProof) {
				t.Fatalf("holder redeem with proof %q = %v, want ErrEnrollmentProof", badProof, err)
			}
		}

		// Bob's own browser redeems and prepares the attestation.
		redeem, err := s.w.svc.Redeem(s.w.ctx, token, bobProof)
		if err != nil {
			t.Fatalf("bob redeem with proof: %v", err)
		}
		auth := newAuthenticator(t, false)
		input := s.finishInputFromRedeem(token, redeem, auth, "")
		before := countEvents(t, s.w.admin, s.w.ctx, testOrg, facts.TypeCredentialEnrolled)

		// The holder with the challenge and their own key but no proof is refused.
		if _, err := s.w.svc.FinishEnroll(s.w.ctx, input); !errors.Is(err, enroll.ErrEnrollmentProof) {
			t.Fatalf("holder FinishEnroll without proof = %v, want ErrEnrollmentProof", err)
		}
		// A proof bound to a different invite for the same person is also refused.
		keyProposal := s.keyEnroll(bobID)
		otherInviteURL, otherToken := s.mintInvite(keyProposal, bobID, "bob")
		_, otherProof, err := s.w.finishLinkToken(otherToken, "bob")
		if err != nil {
			t.Fatalf("second invite sign-in: %v", err)
		}
		_ = otherInviteURL
		if _, err := s.w.svc.Redeem(s.w.ctx, token, otherProof); !errors.Is(err, enroll.ErrEnrollmentProof) {
			t.Fatalf("redeem with other invite proof = %v, want ErrEnrollmentProof", err)
		}
		if _, err := s.w.svc.FinishEnroll(s.w.ctx, enroll.RegisterInput{
			InviteToken: input.InviteToken, ChallengeID: input.ChallengeID,
			CredentialID: input.CredentialID, ClientDataJSON: input.ClientDataJSON,
			AttestationObject: input.AttestationObject, ProofCookie: otherProof,
		}); !errors.Is(err, enroll.ErrEnrollmentProof) {
			t.Fatalf("FinishEnroll with other invite proof = %v, want ErrEnrollmentProof", err)
		}
		if got := countEvents(t, s.w.admin, s.w.ctx, testOrg, facts.TypeCredentialEnrolled); got != before {
			t.Fatalf("refused proof attempts enrolled %d credentials", got-before)
		}

		// Same-browser registration with the matching proof succeeds.
		input.ProofCookie = bobProof
		reg, err := s.w.svc.FinishEnroll(s.w.ctx, input)
		if err != nil {
			t.Fatalf("bob FinishEnroll with proof: %v", err)
		}
		if reg.Person.PersonId != bobID || reg.Credential.Status != apigen.Active {
			t.Errorf("registered = %+v", reg)
		}
		if got := countEvents(t, s.w.admin, s.w.ctx, testOrg, facts.TypeCredentialEnrolled); got != before+1 {
			t.Errorf("credential.enrolled events = %d, want %d", got, before+1)
		}
	})

	t.Run("tampered proof cookie refused", func(t *testing.T) {
		s := newS201World(t)
		proposalID, bobID := s.addPerson("bob")
		inviteURL, token := s.mintInvite(proposalID, bobID, "bob")
		if _, err := s.w.linkPerson(inviteURL, "bob"); err != nil {
			t.Fatalf("link bob: %v", err)
		}
		proof := s.w.proofForToken(t, token)
		tampered := []byte(proof)
		if tampered[0] == 'A' {
			tampered[0] = 'B'
		} else {
			tampered[0] = 'A'
		}
		if _, err := s.w.svc.Redeem(s.w.ctx, token, string(tampered)); !errors.Is(err, enroll.ErrEnrollmentProof) {
			t.Fatalf("redeem with tampered proof = %v, want ErrEnrollmentProof", err)
		}
	})

	t.Run("expired proof cookie refused while invite is still active", func(t *testing.T) {
		s := newS201World(t)
		proposalID, bobID := s.addPerson("bob")
		inviteURL, token := s.mintInvite(proposalID, bobID, "bob")
		if _, err := s.w.linkPerson(inviteURL, "bob"); err != nil {
			t.Fatalf("link bob: %v", err)
		}
		proof := s.w.proofForToken(t, token)
		// Proof TTL is 10m; invite TTL is 15m.
		s.w.clock.Advance(11 * time.Minute)
		if _, err := s.w.svc.Redeem(s.w.ctx, token, proof); !errors.Is(err, enroll.ErrEnrollmentProof) {
			t.Fatalf("redeem with expired proof = %v, want ErrEnrollmentProof", err)
		}
	})
}
