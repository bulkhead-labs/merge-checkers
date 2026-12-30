package signer

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/bulkhead-labs/merge-checkers/internal/changeclass"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/webauthn/webauthntest"
)

const (
	s57RP       = "gate.example.com"
	s57Origin   = "https://gate.example.com"
	s57Login    = "alice"
	s57GitHubID = int64(999)
	s57Verdict  = int64(100)
)

func s57PersonID(n int) string {
	return fmt.Sprintf("per_%032x", n)
}

func s57Time(unix int64) time.Time {
	return time.Unix(unix, 0).UTC()
}

func s57AuthOpts() webauthntest.Options {
	return webauthntest.Options{UP: true, UV: true, CounterStep: 1}
}

func s57Policy(approver string) engine.Policy {
	p := basePolicy()
	p.Release.Approvers = []string{approver}
	return p
}

type s57Base struct {
	t        *testing.T
	env      *testEnv
	policy   engine.Policy
	key      engine.Key
	id       string
	action   engine.ReleaseAction
	signedAt time.Time
	now      time.Time
}

func newS57Base(t *testing.T, p engine.Policy, prep func(*facts.PRSnapshot), signedAt, now time.Time, expires int64) *s57Base {
	t.Helper()
	env := newTestEnv(t, nil)
	env.seedPolicy(p)
	k, id := decisionFor(p, "app", 1, env.head, env.base)
	snap := defaultSnapshot("app", 1, env.head, env.base)
	if prep != nil {
		prep(&snap)
	}
	env.seedSnapshot(snap)
	env.seedVerdicts(id, makeVerdict(id, "review", engine.VerdictDeny, s57Verdict))
	env.service.verifier = WebAuthnVerifier{Now: func() time.Time { return now }}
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
		Nonce:      "nonce-release",
		Expires:    expires,
	}
	return &s57Base{t: t, env: env, policy: p, key: k, id: id, action: action, signedAt: signedAt, now: now}
}

func (b *s57Base) settle() (SettleResponse, *APIError) {
	b.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	resp, err := b.env.httpClient.Settle(ctx, settleReq(b.key, b.id, 1))
	if err == nil {
		return resp, nil
	}
	var apiErr *APIError
	if errors.As(err, &apiErr) {
		return resp, apiErr
	}
	b.t.Fatalf("settle transport error: %v", err)
	return resp, nil
}

func (b *s57Base) digest() [32]byte {
	b.t.Helper()
	d, err := b.action.Digest()
	if err != nil {
		b.t.Fatalf("action.Digest: %v", err)
	}
	return d
}

func (b *s57Base) verifyAndDecide() (engine.Decision, []engine.Release, error) {
	b.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	tx, err := b.env.signerPool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return engine.Decision{}, nil, err
	}
	defer tx.Rollback(context.Background())
	in, err := facts.LoadInput(ctx, tx, b.env.org, facts.Request{
		Org:        b.key.Org,
		Repo:       b.key.Repo,
		PR:         1,
		Head:       b.key.Head,
		Base:       b.key.Base,
		BaseRef:    b.key.BaseRef,
		PolicyHash: b.key.PolicyHash,
		DecisionID: b.id,
	})
	if err != nil {
		return engine.Decision{}, nil, err
	}
	v := WebAuthnVerifier{Now: func() time.Time { return b.now }}
	releases, err := v.VerifyReleases(ctx, tx, b.env.org, b.id, in.Releases)
	if err != nil {
		return engine.Decision{}, nil, err
	}
	class := changeclass.Classify(in.Policy, in.Snapshot)
	subject := facts.NewSubject(b.key, 1, class, in.Snapshot, []engine.Deny{})
	return engine.Decide(in.Policy, in.Verdicts, releases, subject), releases, nil
}

type s57Cred struct {
	Auth         *webauthntest.Authenticator
	PersonID     string
	CredentialID string
	AAGUID       string
	Enrolled     facts.CredentialEnrolled
}

func s57NewCred(t *testing.T, opts webauthntest.Options, personID string, usableAfter int64, rpID, origin string) s57Cred {
	t.Helper()
	if opts.Format == "" {
		opts.Format = webauthntest.FormatNone
	}
	auth, err := webauthntest.New(opts)
	if err != nil {
		t.Fatalf("webauthntest.New: %v", err)
	}
	reg, err := auth.MakeCredential(rpID, origin, []byte("0123456789abcdef0123456789abcdef"), []byte("user-"+personID))
	if err != nil {
		t.Fatalf("MakeCredential: %v", err)
	}
	enrolled := facts.CredentialEnrolled{
		CredentialID:   base64.RawURLEncoding.EncodeToString(reg.CredentialID),
		PersonID:       personID,
		Alg:            facts.AlgES256,
		PublicKey:      base64.RawURLEncoding.EncodeToString(reg.SPKI),
		AAGUID:         hex.EncodeToString(reg.AAGUID[:]),
		BackupEligible: opts.BackupEligible,
		UsableAfter:    usableAfter,
	}
	if err := facts.ValidateCredentialEnrolled(enrolled); err != nil {
		t.Fatalf("ValidateCredentialEnrolled: %v", err)
	}
	return s57Cred{
		Auth:         auth,
		PersonID:     personID,
		CredentialID: enrolled.CredentialID,
		AAGUID:       enrolled.AAGUID,
		Enrolled:     enrolled,
	}
}

func s57Sign(t *testing.T, c s57Cred, digest [32]byte, m webauthntest.Mutate) (webauthntest.Assertion, json.RawMessage) {
	t.Helper()
	a, err := c.Auth.GetAssertion(s57RP, s57Origin, digest[:], m)
	if err != nil {
		t.Fatalf("GetAssertion: %v", err)
	}
	raw, err := s57AssertionRaw(t, a)
	if err != nil {
		t.Fatalf("marshal assertion: %v", err)
	}
	return a, raw
}

func s57AssertionRaw(t *testing.T, a webauthntest.Assertion) (json.RawMessage, error) {
	t.Helper()
	b64 := base64.RawURLEncoding.EncodeToString
	obj := map[string]string{
		"credential_id":      b64(a.CredentialID),
		"authenticator_data": b64(a.AuthenticatorData),
		"client_data_json":   b64(a.ClientDataJSON),
		"signature":          b64(a.Signature),
	}
	if len(a.UserHandle) > 0 {
		obj["user_handle"] = b64(a.UserHandle)
	}
	raw, err := json.Marshal(obj)
	if err != nil {
		return nil, err
	}
	return raw, nil
}

func s57Count(a webauthntest.Assertion) int64 {
	return int64(binary.BigEndian.Uint32(a.AuthenticatorData[33:37]))
}

func s57DraftRP() events.Draft {
	return events.Draft{
		Type:    facts.TypeGateRPConfigured,
		Actor:   "init",
		Subject: s57RP,
		Payload: facts.GateRPConfigured{RPID: s57RP, Origin: s57Origin},
	}
}

func s57DraftPerson(personID string) events.Draft {
	return events.Draft{
		Type:    facts.TypePersonAdded,
		Actor:   "init",
		Subject: personID,
		Payload: facts.PersonAdded{PersonID: personID, Roles: []string{facts.RoleAdmin}},
	}
}

func s57DraftLink(personID, login string, githubID int64) events.Draft {
	return events.Draft{
		Type:    facts.TypePersonGitHubLinked,
		Actor:   "app",
		Subject: personID,
		Payload: facts.PersonGitHubLinked{PersonID: personID, GitHubLogin: login, GitHubID: githubID},
	}
}

func s57DraftEnroll(c s57Cred) events.Draft {
	return events.Draft{
		Type:    facts.TypeCredentialEnrolled,
		Actor:   "init",
		Subject: c.CredentialID,
		Payload: c.Enrolled,
	}
}

func s57DraftAsserted(credentialID, personID, nonce string, signCount int64, purpose, action string) events.Draft {
	return events.Draft{
		Type:    facts.TypeCredentialAsserted,
		Actor:   "app",
		Subject: credentialID,
		Payload: facts.CredentialAsserted{
			CredentialID: credentialID,
			PersonID:     personID,
			Nonce:        nonce,
			SignCount:    signCount,
			Purpose:      purpose,
			Action:       action,
		},
	}
}

func s57DraftRelease(decisionID string, action engine.ReleaseAction, at time.Time, raws ...json.RawMessage) events.Draft {
	if raws == nil {
		raws = []json.RawMessage{}
	}
	return events.Draft{
		Type:    facts.TypeReleaseRecorded,
		Actor:   "app",
		Subject: decisionID,
		Payload: facts.ReleaseRecord{Action: action, Assertions: raws},
		At:      at,
	}
}

func (b *s57Base) seedSingle(c s57Cred, a webauthntest.Assertion, raw json.RawMessage) {
	b.t.Helper()
	b.env.appendDrafts(
		s57DraftRP(),
		s57DraftPerson(c.PersonID),
		s57DraftLink(c.PersonID, s57Login, s57GitHubID),
		s57DraftEnroll(c),
		s57DraftAsserted(c.CredentialID, c.PersonID, b.action.Nonce, s57Count(a), facts.PurposeRelease, b.id),
		s57DraftRelease(b.id, b.action, b.signedAt, raw),
	)
}

func s57SeedSingle(t *testing.T, b *s57Base, opts webauthntest.Options, personID string, usableAfter int64, m webauthntest.Mutate) (s57Cred, webauthntest.Assertion, json.RawMessage) {
	t.Helper()
	c := s57NewCred(t, opts, personID, usableAfter, s57RP, s57Origin)
	a, raw := s57Sign(t, c, b.digest(), m)
	b.seedSingle(c, a, raw)
	return c, a, raw
}

func s57BoolPtr(v bool) *bool    { return &v }
func s57StrPtr(v string) *string { return &v }

func s57AssertFailClosed(t *testing.T, env *testEnv, _ SettleResponse, apiErr *APIError) {
	t.Helper()
	if apiErr == nil {
		t.Fatal("settle returned no API error, want recompute_error")
	}
	if apiErr.Status != 500 || apiErr.Code != "recompute_error" {
		t.Fatalf("settle error = %d %s, want 500 recompute_error", apiErr.Status, apiErr.Code)
	}
	env.assertNoSuccessEver(env.head)
	latest := env.latestRun(env.head)
	if latest.GetConclusion() != "failure" || !titleMatches(latest.GetOutput().GetTitle(), "Error") {
		t.Errorf("latest check = %q/%q, want failure/Error", latest.GetConclusion(), latest.GetOutput().GetTitle())
	}
}

func s57HasReleaseReason(d engine.Decision, code string) bool {
	for _, r := range d.Releases {
		for _, reason := range r.Reasons {
			if reason.Code == code {
				return true
			}
		}
	}
	return false
}

func s57TamperLastEvent(t *testing.T, env *testEnv, typ string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, err := env.adminPool.Exec(ctx, `ALTER TABLE public.events DISABLE TRIGGER ALL`); err != nil {
		t.Fatalf("disable triggers: %v", err)
	}
	var seq int64
	var body []byte
	if err := env.adminPool.QueryRow(ctx, `
		SELECT seq, body FROM public.events
		WHERE org_id = $1 AND type = $2
		ORDER BY seq DESC LIMIT 1`, env.org, typ).Scan(&seq, &body); err != nil {
		t.Fatalf("read %s row: %v", typ, err)
	}
	tampered := append([]byte(nil), body...)
	tampered[0] = '['
	if string(tampered) == string(body) {
		t.Fatal("tamper did not change body")
	}
	if _, err := env.adminPool.Exec(ctx, `UPDATE public.events SET body = $1 WHERE org_id = $2 AND seq = $3`, tampered, env.org, seq); err != nil {
		t.Fatalf("tamper %s row: %v", typ, err)
	}
}
