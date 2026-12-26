package api_test

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/bulkhead-labs/merge-checkers/internal/api"
	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
	"github.com/bulkhead-labs/merge-checkers/internal/api/apitest"
	"github.com/bulkhead-labs/merge-checkers/internal/checks"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/keys"
	"github.com/bulkhead-labs/merge-checkers/internal/proposals"
	"github.com/bulkhead-labs/merge-checkers/internal/webauthn/webauthntest"
)

func intPtrAPI(v int) *int { return &v }

type extraKeyOpts struct {
	Roles          []string
	Login          string
	GitHubID       int64
	CounterStep    uint32
	BackupEligible bool
	UsableAfter    int64
	AAGUID         [16]byte
}

func seedExtraAPIKeyPerson(t *testing.T, ctx context.Context, app *pgxpool.Pool, base keyWorld, opts extraKeyOpts) keyWorld {
	t.Helper()
	if len(opts.Roles) == 0 {
		opts.Roles = []string{facts.RoleAdmin}
	}
	if opts.CounterStep == 0 {
		opts.CounterStep = 1
	}
	auth, err := webauthntest.New(webauthntest.Options{
		UV: true, UP: true, CounterStep: opts.CounterStep,
		BackupEligible: opts.BackupEligible, AAGUID: opts.AAGUID,
	})
	if err != nil {
		t.Fatal(err)
	}
	reg, err := auth.MakeCredential(base.rpID, base.origin, []byte("registration-challenge-00000000000"), []byte("user-handle"))
	if err != nil {
		t.Fatal(err)
	}
	credID := base64.RawURLEncoding.EncodeToString(reg.CredentialID)
	personID, err := keys.NewPersonID()
	if err != nil {
		t.Fatal(err)
	}
	tx, err := app.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(context.Background())
	w := keys.NewWriter(nil)
	if _, err := w.AddPerson(ctx, tx, base.org, "init", personID, opts.Roles); err != nil {
		t.Fatal(err)
	}
	if opts.Login != "" {
		ghID := opts.GitHubID
		if ghID == 0 {
			ghID = 77
		}
		if _, err := w.LinkGitHub(ctx, tx, base.org, "init", personID, opts.Login, ghID); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := w.EnrollCredential(ctx, tx, base.org, "init", facts.CredentialEnrolled{
		CredentialID:   credID,
		PersonID:       personID,
		Alg:            facts.AlgES256,
		PublicKey:      base64.RawURLEncoding.EncodeToString(reg.SPKI),
		AAGUID:         hex.EncodeToString(reg.AAGUID[:]),
		BackupEligible: opts.BackupEligible,
		UsableAfter:    opts.UsableAfter,
	}); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	return keyWorld{
		org: base.org, rpID: base.rpID, origin: base.origin,
		personID: personID, credentialID: credID, auth: auth,
		spki: reg.SPKI, aaguid: reg.AAGUID, backup: opts.BackupEligible,
	}
}

func seedExtraCredentialForPerson(t *testing.T, ctx context.Context, app *pgxpool.Pool, base keyWorld, personID string) keyWorld {
	t.Helper()
	auth, err := webauthntest.New(webauthntest.Options{UV: true, UP: true, CounterStep: 1})
	if err != nil {
		t.Fatal(err)
	}
	reg, err := auth.MakeCredential(base.rpID, base.origin, []byte("registration-challenge-00000000000"), []byte("user-handle"))
	if err != nil {
		t.Fatal(err)
	}
	credID := base64.RawURLEncoding.EncodeToString(reg.CredentialID)
	tx, err := app.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(context.Background())
	if _, err := keys.NewWriter(nil).EnrollCredential(ctx, tx, base.org, "init", facts.CredentialEnrolled{
		CredentialID:   credID,
		PersonID:       personID,
		Alg:            facts.AlgES256,
		PublicKey:      base64.RawURLEncoding.EncodeToString(reg.SPKI),
		AAGUID:         hex.EncodeToString(reg.AAGUID[:]),
		BackupEligible: false,
		UsableAfter:    0,
	}); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	return keyWorld{
		org: base.org, rpID: base.rpID, origin: base.origin,
		personID: personID, credentialID: credID, auth: auth,
		spki: reg.SPKI, aaguid: reg.AAGUID,
	}
}

func s58Policy(approvers []string, mutate func(*engine.Policy)) engine.Policy {
	p := checks.M1Policy(approvers, []string{"acme/app"})
	if mutate != nil {
		mutate(&p)
	}
	return p
}

func s58SeedPolicy(t *testing.T, ctx context.Context, app *pgxpool.Pool, org string, p engine.Policy) string {
	t.Helper()
	if err := engine.ValidatePolicy(p); err != nil {
		t.Fatalf("policy invalid: %v", err)
	}
	hash := engine.HashPolicy(p)
	appendAPIApp(t, ctx, app, org, events.Draft{
		Type: facts.TypePolicyVersion, Actor: "init", Subject: hash, Payload: facts.PolicyVersion{Policy: p},
	})
	return hash
}

func s58SignWire(t *testing.T, w keyWorld, digest string, mutate webauthntest.Mutate) facts.ReleaseAssertion {
	t.Helper()
	challenge, err := base64.RawURLEncoding.DecodeString(digest)
	if err != nil || len(challenge) != 32 {
		t.Fatalf("digest %q invalid: %v", digest, err)
	}
	a, err := w.auth.GetAssertion(w.rpID, w.origin, challenge, mutate)
	if err != nil {
		t.Fatalf("GetAssertion: %v", err)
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
	return wire
}

type s58Env struct {
	t         *testing.T
	ctx       context.Context
	adminPool *pgxpool.Pool
	appPool   *pgxpool.Pool
	admin     keyWorld
	extras    []keyWorld
	policy    engine.Policy
	baseHash  string
	svc       *api.Service
	auth      *api.Authenticator
	signIn    *api.SignInService
	clock     *testClock
	readP     api.Principal
	proposeP  api.Principal
	sessionP  api.Principal
}

type s58Options struct {
	extra  []extraKeyOpts
	policy func(e *s58Env) engine.Policy
}

func newS58Env(t *testing.T, opts s58Options) *s58Env {
	t.Helper()
	_, admin, app, ctx := testDB(t)
	adminW := seedKeyWorld(t, ctx, app, "acme", keyWorldOpts{GitHubLogin: "alice", GitHubID: 42, CounterStep: 1})
	e := &s58Env{t: t, ctx: ctx, adminPool: admin, appPool: app, admin: adminW}
	approvers := []string{adminW.personID}
	for _, ex := range opts.extra {
		ew := seedExtraAPIKeyPerson(t, ctx, app, adminW, ex)
		e.extras = append(e.extras, ew)
		approvers = append(approvers, ew.personID)
	}
	var p engine.Policy
	if opts.policy != nil {
		p = opts.policy(e)
	} else {
		p = s58Policy(approvers, nil)
	}
	e.policy = p
	e.baseHash = s58SeedPolicy(t, ctx, app, "acme", p)
	clock := newTestClock(time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC))
	e.clock = clock
	e.svc = api.NewServiceWithClock(app, clock.Now)
	_, e.readP = issueLongAndAuth(t, ctx, app, "acme", api.ScopeRead)
	_, e.proposeP = issueLongAndAuth(t, ctx, app, "acme", api.ScopePropose)
	e.auth = api.NewAuthenticatorWithClock(app, clock.Now)
	e.signIn = api.NewSignInService(app, api.SignInOptions{Now: clock.Now, SessionTTL: 72 * time.Hour})
	res := beginAndSignIn(t, ctx, app, e.signIn, adminW)
	e.sessionP, _ = e.auth.AuthenticateSession(ctx, res.Token)
	return e
}

func issueLongAndAuth(t *testing.T, ctx context.Context, app *pgxpool.Pool, org string, scope api.Scope) (string, api.Principal) {
	t.Helper()
	token, err := apitest.IssueToken(ctx, app, org, scope, "tester", 30*24*time.Hour)
	if err != nil {
		t.Fatalf("IssueToken: %v", err)
	}
	p, err := api.NewAuthenticator(app).Authenticate(ctx, token)
	if err != nil {
		t.Fatalf("Authenticate: %v", err)
	}
	return token, p
}

func (e *s58Env) countEvents() int {
	e.t.Helper()
	var n int
	if err := e.adminPool.QueryRow(e.ctx, `SELECT count(*) FROM public.events WHERE org_id='acme'`).Scan(&n); err != nil {
		e.t.Fatal(err)
	}
	return n
}

func (e *s58Env) countEventsType(typ string) int {
	e.t.Helper()
	var n int
	if err := e.adminPool.QueryRow(e.ctx,
		`SELECT count(*) FROM public.events WHERE org_id='acme' AND type=$1`, typ).Scan(&n); err != nil {
		e.t.Fatal(err)
	}
	return n
}

func (e *s58Env) sessionFor(w keyWorld) api.Principal {
	e.t.Helper()
	res := beginAndSignIn(e.t, e.ctx, e.appPool, e.signIn, w)
	p, err := e.auth.AuthenticateSession(e.ctx, res.Token)
	if err != nil {
		e.t.Fatal(err)
	}
	return p
}

func proposalActionMap(t *testing.T, action apigen.ProposalAction) map[string]any {
	t.Helper()
	raw, err := json.Marshal(action)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

func assertProposalActionShape(t *testing.T, label, wantAction string, typeFields []string, action apigen.ProposalAction) map[string]any {
	t.Helper()
	m := proposalActionMap(t, action)
	want := append([]string{"action", "org", "base_policy_hash", "applies_at", "nonce", "expires"}, typeFields...)
	wantSet := make(map[string]bool, len(want))
	for _, field := range want {
		wantSet[field] = true
		if _, ok := m[field]; !ok {
			t.Errorf("%s action missing %q: %v", label, field, m)
		}
	}
	for field := range m {
		if !wantSet[field] {
			t.Errorf("%s action has unexpected field %q: %v", label, field, m)
		}
	}
	for _, forbidden := range []string{"type", "policy"} {
		if _, ok := m[forbidden]; ok {
			t.Errorf("%s action has forbidden field %q: %v", label, forbidden, m)
		}
	}
	if m["action"] != wantAction {
		t.Errorf("%s action discriminator = %v, want %q", label, m["action"], wantAction)
	}
	return m
}

func TestS_58_1_ServiceProposalResponseActionShape(t *testing.T) {
	env := newS58Env(t, s58Options{})
	newPolicy := env.policy
	newPolicy.Release.Approvers = []string{"alice", "bob"}
	cases := []struct {
		name       string
		action     string
		req        proposals.ActionRequest
		typeFields []string
	}{
		{
			name:       "policy.change",
			action:     "policy.change",
			req:        proposals.ActionRequest{Type: "policy.change", Policy: &newPolicy},
			typeFields: []string{"policy_hash"},
		},
		{
			name:       "person.add",
			action:     "person.add",
			req:        proposals.ActionRequest{Type: "person.add", GitHubLogin: "bob", Roles: []string{"member"}},
			typeFields: []string{"github_login", "roles"},
		},
		{
			name:       "key.enroll",
			action:     "key.enroll",
			req:        proposals.ActionRequest{Type: "key.enroll", PersonID: env.admin.personID},
			typeFields: []string{"person_id"},
		},
		{
			name:       "key.revoke",
			action:     "key.revoke",
			req:        proposals.ActionRequest{Type: "key.revoke", CredentialID: env.admin.credentialID},
			typeFields: []string{"credential_id"},
		},
	}
	for _, tc := range cases {
		view, created, err := env.svc.CreateProposal(env.ctx, env.proposeP, tc.req, "")
		if err != nil || !created {
			t.Fatalf("create %s = %+v created=%v err=%v", tc.name, view, created, err)
		}
		assertProposalActionShape(t, "create "+tc.name, tc.action, tc.typeFields, view.Action)
		got, err := env.svc.GetProposal(env.ctx, env.readP, view.ProposalId)
		if err != nil {
			t.Fatalf("get %s: %v", tc.name, err)
		}
		assertProposalActionShape(t, "get "+tc.name, tc.action, tc.typeFields, got.Action)
	}
	page, err := env.svc.ListProposals(env.ctx, env.readP, api.ListProposalsParams{Limit: 10})
	if err != nil {
		t.Fatalf("list proposals: %v", err)
	}
	if len(page.Items) != len(cases) {
		t.Fatalf("list items = %d, want %d", len(page.Items), len(cases))
	}
	typeFieldsByAction := make(map[string][]string, len(cases))
	for _, tc := range cases {
		typeFieldsByAction[tc.action] = tc.typeFields
	}
	for _, item := range page.Items {
		wantAction, err := item.Action.Discriminator()
		if err != nil {
			t.Fatalf("list item discriminator: %v", err)
		}
		fields, ok := typeFieldsByAction[wantAction]
		if !ok {
			t.Fatalf("list item action = %q, want a proposal action type", wantAction)
		}
		assertProposalActionShape(t, "list "+wantAction, wantAction, fields, item.Action)
	}
}

func TestS_58_1_ServiceCreateListGetAndPolicyClock(t *testing.T) {
	env := newS58Env(t, s58Options{
		policy: func(e *s58Env) engine.Policy {
			return s58Policy([]string{e.admin.personID}, func(p *engine.Policy) {
				p.Governance = &engine.Governance{
					Admins:             []string{e.admin.personID},
					AdminQuorum:        intPtrAPI(1),
					ChangeDelaySeconds: intPtrAPI(600),
				}
			})
		},
	})
	// Authorization.
	if _, _, err := env.svc.CreateProposal(env.ctx, api.Principal{}, proposals.ActionRequest{Type: "key.enroll", PersonID: env.admin.personID}, ""); !errors.Is(err, api.ErrUnauthenticated) {
		t.Errorf("zero CreateProposal = %v, want ErrUnauthenticated", err)
	}
	if _, _, err := env.svc.CreateProposal(env.ctx, env.readP, proposals.ActionRequest{Type: "key.enroll", PersonID: env.admin.personID}, ""); !errors.Is(err, api.ErrInsufficientScope) {
		t.Errorf("read bearer CreateProposal = %v, want ErrInsufficientScope", err)
	}
	if _, _, err := env.svc.CreateProposal(env.ctx, env.proposeP, proposals.ActionRequest{Type: "bogus"}, ""); !errors.Is(err, api.ErrInvalidParameter) {
		t.Errorf("bad action CreateProposal = %v, want ErrInvalidParameter", err)
	}
	// Policy clock: applies_at = created + change_delay_seconds, expires =
	// created + 24h; same policy is invalid state.
	if _, _, err := env.svc.CreateProposal(env.ctx, env.proposeP, proposals.ActionRequest{Type: "policy.change", Policy: &env.policy}, ""); !errors.Is(err, api.ErrInvalidState) {
		t.Errorf("same policy CreateProposal = %v, want ErrInvalidState", err)
	}
	if _, _, err := env.svc.CreateProposal(env.ctx, env.proposeP, proposals.ActionRequest{Type: "key.enroll", PersonID: "per_" + strings.Repeat("0", 32)}, ""); !errors.Is(err, api.ErrNotFound) {
		t.Errorf("missing key.enroll person = %v, want ErrNotFound", err)
	}
	if _, _, err := env.svc.CreateProposal(env.ctx, env.proposeP, proposals.ActionRequest{Type: "key.revoke", CredentialID: "AQID"}, ""); !errors.Is(err, api.ErrNotFound) {
		t.Errorf("missing key.revoke credential = %v, want ErrNotFound", err)
	}
	if _, _, err := env.svc.CreateProposal(env.ctx, env.proposeP, proposals.ActionRequest{Type: "person.add", GitHubLogin: "alice", Roles: []string{"member"}}, ""); !errors.Is(err, api.ErrConflict) {
		t.Errorf("duplicate linked login = %v, want ErrConflict", err)
	}

	view, created, err := env.svc.CreateProposal(env.ctx, env.proposeP, proposals.ActionRequest{Type: "key.enroll", PersonID: env.admin.personID}, "idem-1")
	if err != nil || !created {
		t.Fatalf("CreateProposal key.enroll = %+v created=%v err=%v", view, created, err)
	}
	if !strings.HasPrefix(view.ProposalId, "prp_") || len(view.ProposalId) != 36 {
		t.Errorf("proposal id = %q", view.ProposalId)
	}
	now := env.clock.Now().UTC()
	if !view.CreatedAt.Equal(now) || !view.AppliesAt.Equal(now.Add(600*time.Second)) || !view.ExpiresAt.Equal(now.Add(24*time.Hour)) {
		t.Errorf("times created=%v applies=%v expires=%v", view.CreatedAt, view.AppliesAt, view.ExpiresAt)
	}
	if view.Status != apigen.ProposalStatusPending || view.BasePolicyHash != env.baseHash ||
		view.ApproveUrl != "/proposals/"+view.ProposalId ||
		view.Quorum != (apigen.QuorumState{RequiredPeople: 1, ApprovedPeople: 0, Satisfied: false}) {
		t.Errorf("view = %+v", view)
	}
	if view.Approvals == nil || len(view.Approvals) != 0 {
		t.Errorf("approvals = %+v, want empty array", view.Approvals)
	}
	if view.Display != proposals.Display(engine.ProposalAction{
		Action: "key.enroll", Org: "acme", BasePolicyHash: env.baseHash,
		AppliesAt: view.AppliesAt.Unix(), Nonce: proposalActionMap(t, view.Action)["nonce"].(string),
		Expires: view.ExpiresAt.Unix(), PersonID: env.admin.personID,
	}) {
		t.Errorf("display = %q", view.Display)
	}
	m := proposalActionMap(t, view.Action)
	if m["action"] != "key.enroll" || m["org"] != "acme" || m["base_policy_hash"] != env.baseHash ||
		m["person_id"] != env.admin.personID || m["nonce"] == "" || int64(m["applies_at"].(float64)) != view.AppliesAt.Unix() ||
		int64(m["expires"].(float64)) != view.ExpiresAt.Unix() {
		t.Errorf("action map = %v", m)
	}
	if _, ok := m["policy"]; ok {
		t.Errorf("action response leaked a policy field: %v", m)
	}
	action := engine.ProposalAction{
		Action: "key.enroll", Org: "acme", BasePolicyHash: env.baseHash,
		AppliesAt: view.AppliesAt.Unix(), Nonce: m["nonce"].(string),
		Expires: view.ExpiresAt.Unix(), PersonID: env.admin.personID,
	}
	if want, _ := proposals.Digest(action); view.Digest != want || len(view.Digest) != 43 {
		t.Errorf("digest = %q, want %q", view.Digest, want)
	}

	// Open duplicate returns the existing 200 with no new event.
	before := env.countEvents()
	dup, created, err := env.svc.CreateProposal(env.ctx, env.sessionP, proposals.ActionRequest{Type: "key.enroll", PersonID: env.admin.personID}, "")
	if err != nil || created || dup.ProposalId != view.ProposalId {
		t.Errorf("duplicate CreateProposal = %+v created=%v err=%v", dup, created, err)
	}
	// Idempotency replay returns existing; same key different action conflicts.
	replay, created, err := env.svc.CreateProposal(env.ctx, env.proposeP, proposals.ActionRequest{Type: "key.enroll", PersonID: env.admin.personID}, "idem-1")
	if err != nil || created || replay.ProposalId != view.ProposalId {
		t.Errorf("idempotent replay = %+v created=%v err=%v", replay, created, err)
	}
	if _, _, err := env.svc.CreateProposal(env.ctx, env.proposeP, proposals.ActionRequest{Type: "person.add", GitHubLogin: "bob", Roles: []string{"member"}}, "idem-1"); !errors.Is(err, api.ErrConflict) {
		t.Errorf("idempotency conflict = %v, want ErrConflict", err)
	}
	if got := env.countEvents(); got != before {
		t.Errorf("duplicate/idempotent replay appended events: %d -> %d", before, got)
	}

	// person.add, policy.change with full new policy, list ordering/cursor.
	newPolicy := env.policy
	newPolicy.Release.Approvers = []string{"alice", "bob"}
	newHash := engine.HashPolicy(newPolicy)
	pc, created, err := env.svc.CreateProposal(env.ctx, env.proposeP, proposals.ActionRequest{Type: "policy.change", Policy: &newPolicy}, "idem-policy")
	if err != nil || !created {
		t.Fatalf("CreateProposal policy.change = %+v created=%v err=%v", pc, created, err)
	}
	pm := proposalActionMap(t, pc.Action)
	if pm["action"] != "policy.change" || pm["policy_hash"] != newHash {
		t.Errorf("policy.change action = %v", pm)
	}
	if _, ok := pm["policy"]; ok {
		t.Errorf("policy.change action response leaked full policy: %v", pm)
	}
	pa, created, err := env.svc.CreateProposal(env.ctx, env.proposeP, proposals.ActionRequest{Type: "person.add", GitHubLogin: "bob", Roles: []string{"member", "admin"}}, "")
	if err != nil || !created {
		t.Fatalf("CreateProposal person.add = %+v created=%v err=%v", pa, created, err)
	}
	roles := proposalActionMap(t, pa.Action)["roles"].([]any)
	if len(roles) != 2 || roles[0] != "admin" || roles[1] != "member" {
		t.Errorf("person.add roles = %v", roles)
	}

	got, err := env.svc.GetProposal(env.ctx, env.readP, view.ProposalId)
	if err != nil || got.ProposalId != view.ProposalId || got.Digest != view.Digest {
		t.Errorf("GetProposal = %+v err=%v", got, err)
	}
	if _, err := env.svc.GetProposal(env.ctx, env.readP, "prp_"+strings.Repeat("0", 32)); !errors.Is(err, api.ErrNotFound) {
		t.Errorf("GetProposal unknown = %v, want ErrNotFound", err)
	}
	if _, err := env.svc.GetProposal(env.ctx, env.readP, "bad"); !errors.Is(err, api.ErrInvalidParameter) {
		t.Errorf("GetProposal bad id = %v, want ErrInvalidParameter", err)
	}
	page1, err := env.svc.ListProposals(env.ctx, env.proposeP, api.ListProposalsParams{Limit: 2})
	if err != nil || len(page1.Items) != 2 || page1.NextCursor == nil {
		t.Fatalf("ListProposals page1 = %+v err=%v", page1, err)
	}
	if page1.Items[0].ProposalId != pa.ProposalId || page1.Items[1].ProposalId != pc.ProposalId {
		t.Errorf("list order = %v, %v", page1.Items[0].ProposalId, page1.Items[1].ProposalId)
	}
	page2, err := env.svc.ListProposals(env.ctx, env.readP, api.ListProposalsParams{Limit: 2, Cursor: *page1.NextCursor})
	if err != nil || len(page2.Items) != 1 || page2.NextCursor != nil || page2.Items[0].ProposalId != view.ProposalId {
		t.Errorf("ListProposals page2 = %+v err=%v", page2, err)
	}
	pending, err := env.svc.ListProposals(env.ctx, env.readP, api.ListProposalsParams{Limit: 10, Status: "pending"})
	if err != nil || len(pending.Items) != 3 {
		t.Errorf("ListProposals pending = %+v err=%v", pending, err)
	}
	if _, err := env.svc.ListProposals(env.ctx, env.readP, api.ListProposalsParams{Limit: 10, Cursor: "bad"}); !errors.Is(err, api.ErrInvalidCursor) {
		t.Errorf("bad cursor = %v, want ErrInvalidCursor", err)
	}
	if _, err := env.svc.ListProposals(env.ctx, env.readP, api.ListProposalsParams{Limit: 0}); !errors.Is(err, api.ErrInvalidParameter) {
		t.Errorf("bad limit = %v, want ErrInvalidParameter", err)
	}
	if _, err := env.svc.ListProposals(env.ctx, env.readP, api.ListProposalsParams{Limit: 10, Status: "nope"}); !errors.Is(err, api.ErrInvalidParameter) {
		t.Errorf("bad status = %v, want ErrInvalidParameter", err)
	}

	// Lifetime uses the injected policy clock; equal to expires is still open,
	// one second later is expired and a fresh create gets a new id/nonce.
	env.clock.Advance(24 * time.Hour)
	atExpiry, err := env.svc.GetProposal(env.ctx, env.readP, view.ProposalId)
	if err != nil || atExpiry.Status != apigen.ProposalStatusPending {
		t.Errorf("status at expires = %+v err=%v", atExpiry, err)
	}
	env.clock.Advance(time.Second)
	expired, err := env.svc.GetProposal(env.ctx, env.readP, view.ProposalId)
	if err != nil || expired.Status != apigen.ProposalStatusExpired {
		t.Errorf("status after expires = %+v err=%v", expired, err)
	}
	fresh, created, err := env.svc.CreateProposal(env.ctx, env.proposeP, proposals.ActionRequest{Type: "key.enroll", PersonID: env.admin.personID}, "")
	if err != nil || !created || fresh.ProposalId == view.ProposalId ||
		proposalActionMap(t, fresh.Action)["nonce"] == m["nonce"] {
		t.Errorf("fresh proposal after expiry = %+v created=%v err=%v", fresh, created, err)
	}
}

func TestS_58_1_ServiceRejectsPolicyReuseAndNonAdminGovernance(t *testing.T) {
	env := newS58Env(t, s58Options{
		policy: func(e *s58Env) engine.Policy {
			return s58Policy([]string{e.admin.personID}, func(p *engine.Policy) {
				p.Governance = &engine.Governance{Admins: []string{e.admin.personID}, AdminQuorum: intPtrAPI(1)}
			})
		},
	})
	// New policy governance admins must resolve to existing verified admin
	// people at create so a policy cannot lock out the proposal API.
	invalidGov := env.policy
	invalidGov.Governance = &engine.Governance{
		Admins:      []string{"per_" + strings.Repeat("0", 32)},
		AdminQuorum: intPtrAPI(1),
	}
	if _, _, err := env.svc.CreateProposal(env.ctx, env.proposeP, proposals.ActionRequest{Type: "policy.change", Policy: &invalidGov}, ""); !errors.Is(err, api.ErrInvalidState) {
		t.Errorf("non-admin governance create = %v, want ErrInvalidState", err)
	}
	policyB := env.policy
	policyB.Release.Approvers = []string{"alice", "bob"}
	hashB := s58SeedPolicy(t, env.ctx, env.appPool, "acme", policyB)
	// Re-proposing the current policy stays a no-op refusal.
	beforeCurrent := env.countEvents()
	if _, _, err := env.svc.CreateProposal(env.ctx, env.proposeP, proposals.ActionRequest{Type: "policy.change", Policy: &policyB}, ""); !errors.Is(err, api.ErrInvalidState) {
		t.Errorf("current policy reuse create = %v, want ErrInvalidState", err)
	}
	if got := env.countEvents(); got != beforeCurrent {
		t.Errorf("rejected current policy reuse appended %d events", got-beforeCurrent)
	}
	// Re-proposing a historical policy hash (A -> B -> A) is allowed: the
	// reinstall appends a new policy.version event with the same hash.
	before := env.countEvents()
	historical, created, err := env.svc.CreateProposal(env.ctx, env.proposeP, proposals.ActionRequest{Type: "policy.change", Policy: &env.policy}, "")
	if err != nil || !created {
		t.Fatalf("historical policy reuse create = %+v created=%v err=%v", historical, created, err)
	}
	if historical.BasePolicyHash != hashB || historical.Status != apigen.ProposalStatusPending ||
		proposalActionMap(t, historical.Action)["policy_hash"] != env.baseHash {
		t.Errorf("historical policy proposal = %+v action=%v", historical, proposalActionMap(t, historical.Action))
	}
	if got := env.countEvents(); got != before+1 {
		t.Errorf("historical policy proposal appended %d events, want 1", got-before)
	}
}

func TestS_58_2_ServiceApproveFreshAssertionAndStaleBase(t *testing.T) {
	env := newS58Env(t, s58Options{
		policy: func(e *s58Env) engine.Policy {
			return s58Policy([]string{e.admin.personID}, func(p *engine.Policy) {
				p.Governance = &engine.Governance{Admins: []string{e.admin.personID}, AdminQuorum: intPtrAPI(1)}
			})
		},
	})
	newPolicy := env.policy
	newPolicy.Release.Approvers = []string{"alice", "bob"}
	newHash := engine.HashPolicy(newPolicy)
	change, created, err := env.svc.CreateProposal(env.ctx, env.proposeP, proposals.ActionRequest{Type: "policy.change", Policy: &newPolicy}, "")
	if err != nil || !created {
		t.Fatalf("create policy.change: %v", err)
	}
	other, _, err := env.svc.CreateProposal(env.ctx, env.proposeP, proposals.ActionRequest{Type: "key.enroll", PersonID: env.admin.personID}, "")
	if err != nil {
		t.Fatalf("create other: %v", err)
	}
	if _, err := env.svc.ApproveProposal(env.ctx, env.proposeP, change.ProposalId, facts.ReleaseAssertion{}, ""); !errors.Is(err, api.ErrInsufficientScope) {
		t.Errorf("bearer approve = %v, want ErrInsufficientScope", err)
	}
	if _, err := env.svc.ApproveProposal(env.ctx, env.sessionP, change.ProposalId, facts.ReleaseAssertion{}, ""); !errors.Is(err, api.ErrInvalidParameter) {
		t.Errorf("empty assertion = %v, want ErrInvalidParameter", err)
	}
	wire := s58SignWire(t, env.admin, change.Digest, webauthntest.Mutate{})
	before := env.countEvents()
	approved, err := env.svc.ApproveProposal(env.ctx, env.sessionP, change.ProposalId, wire, "")
	if err != nil {
		t.Fatalf("ApproveProposal: %v", err)
	}
	if approved.Status != apigen.ProposalStatusApplied || len(approved.Approvals) != 1 ||
		!approved.Quorum.Satisfied || approved.Quorum.ApprovedPeople != 1 {
		t.Errorf("approved = %+v", approved)
	}
	if got := env.countEvents(); got != before+5 {
		t.Errorf("approval appended %d events, want 5", got-before)
	}
	if n := env.countEventsType(facts.TypeProposalApplied); n != 1 {
		t.Errorf("proposal.applied events = %d, want 1", n)
	}
	if n := env.countEventsType(facts.TypePolicyVersion); n != 2 {
		t.Errorf("policy.version events = %d, want 2", n)
	}
	var latestHash string
	tx, err := env.appPool.BeginTx(env.ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		t.Fatal(err)
	}
	_, latestHash, err = facts.LatestPolicy(env.ctx, tx, "acme")
	_ = tx.Rollback(context.Background())
	if err != nil || latestHash != newHash {
		t.Errorf("latest policy = %s err=%v, want %s", latestHash, err, newHash)
	}
	otherAfter, err := env.svc.GetProposal(env.ctx, env.readP, other.ProposalId)
	if err != nil || otherAfter.Status != apigen.ProposalStatusSuperseded {
		t.Errorf("other proposal after policy apply = %+v err=%v", otherAfter, err)
	}
	// Replaying the same assertion is 409 conflict before verification.
	beforeReplay := env.countEvents()
	if _, err := env.svc.ApproveProposal(env.ctx, env.sessionP, change.ProposalId, wire, ""); !errors.Is(err, api.ErrConflict) {
		t.Errorf("replay approve = %v, want ErrConflict", err)
	}
	if got := env.countEvents(); got != beforeReplay {
		t.Errorf("replay appended events: %d -> %d", beforeReplay, got)
	}

	// Stale base: a new policy.version makes the signed base stale; approval
	// is refused 409 invalid_state with no events.
	env2 := newS58Env(t, s58Options{
		policy: func(e *s58Env) engine.Policy {
			return s58Policy([]string{e.admin.personID}, func(p *engine.Policy) {
				p.Governance = &engine.Governance{Admins: []string{e.admin.personID}, AdminQuorum: intPtrAPI(1)}
			})
		},
	})
	prop, created, err := env2.svc.CreateProposal(env2.ctx, env2.proposeP, proposals.ActionRequest{Type: "key.enroll", PersonID: env2.admin.personID}, "")
	if err != nil || !created {
		t.Fatalf("create stale-base proposal: %v", err)
	}
	newer := env2.policy
	newer.Release.Approvers = []string{"alice", "bob"}
	env2.baseHash = s58SeedPolicy(t, env2.ctx, env2.appPool, "acme", newer)
	wire2 := s58SignWire(t, env2.admin, prop.Digest, webauthntest.Mutate{})
	beforeStale := env2.countEvents()
	if _, err := env2.svc.ApproveProposal(env2.ctx, env2.sessionP, prop.ProposalId, wire2, ""); !errors.Is(err, api.ErrInvalidState) {
		t.Errorf("stale base approve = %v, want ErrInvalidState", err)
	}
	if got := env2.countEvents(); got != beforeStale {
		t.Errorf("stale-base refusal appended events: %d -> %d", beforeStale, got)
	}
	staleView, err := env2.svc.GetProposal(env2.ctx, env2.readP, prop.ProposalId)
	if err != nil || staleView.Status != apigen.ProposalStatusSuperseded {
		t.Errorf("stale-base view = %+v err=%v", staleView, err)
	}

	// Counter regression is recorded and refused without changing the
	// counter, inserting a nonce or writing an approval.
	t.Run("counter regression", func(t *testing.T) {
		e := newS58Env(t, s58Options{
			policy: func(e *s58Env) engine.Policy {
				return s58Policy([]string{e.admin.personID}, func(p *engine.Policy) {
					p.Governance = &engine.Governance{Admins: []string{e.admin.personID}, AdminQuorum: intPtrAPI(1)}
				})
			},
		})
		pr, _, err := e.svc.CreateProposal(e.ctx, e.proposeP, proposals.ActionRequest{Type: "key.enroll", PersonID: e.admin.personID}, "")
		if err != nil {
			t.Fatal(err)
		}
		var stored int64
		if err := e.adminPool.QueryRow(e.ctx, `SELECT sign_count FROM public.credentials WHERE org_id='acme' AND credential_id=$1`, e.admin.credentialID).Scan(&stored); err != nil {
			t.Fatal(err)
		}
		regWire := s58SignWire(t, e.admin, pr.Digest, webauthntest.Mutate{Counter: uint32PtrAPI(uint32(stored))})
		beforeReg := e.countEvents()
		if _, err := e.svc.ApproveProposal(e.ctx, e.sessionP, pr.ProposalId, regWire, ""); !errors.Is(err, api.ErrForbidden) {
			t.Errorf("counter regression = %v, want ErrForbidden", err)
		}
		if got := e.countEvents(); got != beforeReg+1 {
			t.Errorf("counter regression appended %d events, want 1", got-beforeReg)
		}
		var after int64
		if err := e.adminPool.QueryRow(e.ctx, `SELECT sign_count FROM public.credentials WHERE org_id='acme' AND credential_id=$1`, e.admin.credentialID).Scan(&after); err != nil {
			t.Fatal(err)
		}
		if after != stored {
			t.Errorf("sign_count changed: %d -> %d", stored, after)
		}
		raw, _ := json.Marshal(pr.Action)
		var m map[string]any
		_ = json.Unmarshal(raw, &m)
		actionNonce, _ := m["nonce"].(string)
		var used bool
		if err := e.adminPool.QueryRow(e.ctx, `SELECT EXISTS (SELECT 1 FROM public.nonce_uses WHERE org_id='acme' AND credential_id=$1 AND nonce=$2)`, e.admin.credentialID, actionNonce).Scan(&used); err != nil {
			t.Fatal(err)
		}
		if used {
			t.Error("proposal nonce inserted after counter regression")
		}
		if n := e.countEventsType(facts.TypeProposalApproved); n != 0 {
			t.Errorf("proposal.approved after regression = %d, want 0", n)
		}
	})
}

func uint32PtrAPI(v uint32) *uint32 { return &v }

func TestS_58_3_ServiceQuorumAndPolicyRefusals(t *testing.T) {
	// 1-of-2 stays pending; two keys of one person count once; another person
	// applies the proposal.
	env := newS58Env(t, s58Options{
		extra: []extraKeyOpts{{Roles: []string{facts.RoleAdmin}, Login: "bob", GitHubID: 43}},
		policy: func(e *s58Env) engine.Policy {
			admins := []string{e.admin.personID, e.extras[0].personID}
			sort.Strings(admins)
			return s58Policy([]string{e.admin.personID, e.extras[0].personID}, func(p *engine.Policy) {
				p.Governance = &engine.Governance{Admins: admins, AdminQuorum: intPtrAPI(2)}
			})
		},
	})
	prop, _, err := env.svc.CreateProposal(env.ctx, env.proposeP, proposals.ActionRequest{Type: "key.enroll", PersonID: env.admin.personID}, "")
	if err != nil {
		t.Fatal(err)
	}
	bob := env.extras[0]
	alice2 := seedExtraCredentialForPerson(t, env.ctx, env.appPool, env.admin, env.admin.personID)
	alice2Session := env.sessionFor(alice2)
	bobSession := env.sessionFor(bob)
	w1 := s58SignWire(t, env.admin, prop.Digest, webauthntest.Mutate{})
	after1, err := env.svc.ApproveProposal(env.ctx, env.sessionP, prop.ProposalId, w1, "")
	if err != nil || after1.Status != apigen.ProposalStatusPending ||
		after1.Quorum != (apigen.QuorumState{RequiredPeople: 2, ApprovedPeople: 1, Satisfied: false}) {
		t.Fatalf("after first approval = %+v err=%v", after1, err)
	}
	w2 := s58SignWire(t, alice2, prop.Digest, webauthntest.Mutate{})
	after2, err := env.svc.ApproveProposal(env.ctx, alice2Session, prop.ProposalId, w2, "")
	if err != nil || after2.Status != apigen.ProposalStatusPending || len(after2.Approvals) != 2 ||
		after2.Quorum != (apigen.QuorumState{RequiredPeople: 2, ApprovedPeople: 1, Satisfied: false}) {
		t.Fatalf("two keys one person = %+v err=%v", after2, err)
	}
	w3 := s58SignWire(t, bob, prop.Digest, webauthntest.Mutate{})
	after3, err := env.svc.ApproveProposal(env.ctx, bobSession, prop.ProposalId, w3, "")
	if err != nil || after3.Status != apigen.ProposalStatusApplied ||
		after3.Quorum != (apigen.QuorumState{RequiredPeople: 2, ApprovedPeople: 2, Satisfied: true}) {
		t.Fatalf("after bob approval = %+v err=%v", after3, err)
	}

	// Non-admin refused.
	envNonAdmin := newS58Env(t, s58Options{
		extra: []extraKeyOpts{{Roles: []string{facts.RoleMember}, Login: "bob", GitHubID: 43}},
		policy: func(e *s58Env) engine.Policy {
			return s58Policy([]string{e.admin.personID}, func(p *engine.Policy) {
				p.Governance = &engine.Governance{Admins: []string{e.admin.personID}, AdminQuorum: intPtrAPI(1)}
			})
		},
	})
	pr, _, _ := envNonAdmin.svc.CreateProposal(envNonAdmin.ctx, envNonAdmin.proposeP, proposals.ActionRequest{Type: "key.enroll", PersonID: envNonAdmin.admin.personID}, "")
	bobNon := envNonAdmin.extras[0]
	bobNonSession := envNonAdmin.sessionFor(bobNon)
	if _, err := envNonAdmin.svc.ApproveProposal(envNonAdmin.ctx, bobNonSession, pr.ProposalId, s58SignWire(t, bobNon, pr.Digest, webauthntest.Mutate{}), ""); !errors.Is(err, api.ErrForbidden) {
		t.Errorf("non-admin approve = %v, want ErrForbidden", err)
	}

	// Initiator refused by default, allowed with allow_initiators.
	envInitiator := newS58Env(t, s58Options{
		policy: func(e *s58Env) engine.Policy {
			return s58Policy([]string{e.admin.personID}, func(p *engine.Policy) {
				p.Governance = &engine.Governance{Admins: []string{e.admin.personID}, AdminQuorum: intPtrAPI(1)}
			})
		},
	})
	prI, _, err := envInitiator.svc.CreateProposal(envInitiator.ctx, envInitiator.sessionP, proposals.ActionRequest{Type: "key.enroll", PersonID: envInitiator.admin.personID}, "")
	if err != nil {
		t.Fatal(err)
	}
	beforeI := envInitiator.countEvents()
	if _, err := envInitiator.svc.ApproveProposal(envInitiator.ctx, envInitiator.sessionP, prI.ProposalId, s58SignWire(t, envInitiator.admin, prI.Digest, webauthntest.Mutate{}), ""); !errors.Is(err, api.ErrForbidden) {
		t.Errorf("initiator approve = %v, want ErrForbidden", err)
	}
	if got := envInitiator.countEvents(); got != beforeI {
		t.Errorf("initiator refusal appended events: %d -> %d", beforeI, got)
	}
	envInitAllow := newS58Env(t, s58Options{
		policy: func(e *s58Env) engine.Policy {
			return s58Policy([]string{e.admin.personID}, func(p *engine.Policy) {
				p.Release.AllowInitiators = true
				p.Governance = &engine.Governance{Admins: []string{e.admin.personID}, AdminQuorum: intPtrAPI(1)}
			})
		},
	})
	prIA, _, err := envInitAllow.svc.CreateProposal(envInitAllow.ctx, envInitAllow.sessionP, proposals.ActionRequest{Type: "key.enroll", PersonID: envInitAllow.admin.personID}, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := envInitAllow.svc.ApproveProposal(envInitAllow.ctx, envInitAllow.sessionP, prIA.ProposalId, s58SignWire(t, envInitAllow.admin, prIA.Digest, webauthntest.Mutate{}), ""); err != nil {
		t.Errorf("allow_initiators approve = %v", err)
	}

	// Synced passkey refused unless the base policy allows synced passkeys.
	envSync := newS58Env(t, s58Options{
		extra: []extraKeyOpts{{Roles: []string{facts.RoleAdmin}, Login: "synced", GitHubID: 55, BackupEligible: true}},
		policy: func(e *s58Env) engine.Policy {
			return s58Policy([]string{e.admin.personID}, func(p *engine.Policy) {
				p.Governance = &engine.Governance{Admins: []string{e.extras[0].personID}, AdminQuorum: intPtrAPI(1)}
			})
		},
	})
	syncPerson := envSync.extras[0]
	syncSession := envSync.sessionFor(syncPerson)
	prS, _, err := envSync.svc.CreateProposal(envSync.ctx, envSync.proposeP, proposals.ActionRequest{Type: "key.enroll", PersonID: envSync.admin.personID}, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := envSync.svc.ApproveProposal(envSync.ctx, syncSession, prS.ProposalId, s58SignWire(t, syncPerson, prS.Digest, webauthntest.Mutate{}), ""); !errors.Is(err, api.ErrForbidden) {
		t.Errorf("synced passkey approve = %v, want ErrForbidden", err)
	}
	envSyncAllow := newS58Env(t, s58Options{
		extra: []extraKeyOpts{{Roles: []string{facts.RoleAdmin}, Login: "synced", GitHubID: 55, BackupEligible: true}},
		policy: func(e *s58Env) engine.Policy {
			return s58Policy([]string{e.admin.personID}, func(p *engine.Policy) {
				p.Release.AllowSyncedPasskeys = true
				p.Governance = &engine.Governance{Admins: []string{e.extras[0].personID}, AdminQuorum: intPtrAPI(1)}
			})
		},
	})
	syncPerson2 := envSyncAllow.extras[0]
	prS2, _, _ := envSyncAllow.svc.CreateProposal(envSyncAllow.ctx, envSyncAllow.proposeP, proposals.ActionRequest{Type: "key.enroll", PersonID: envSyncAllow.admin.personID}, "")
	if _, err := envSyncAllow.svc.ApproveProposal(envSyncAllow.ctx, envSyncAllow.sessionFor(syncPerson2), prS2.ProposalId, s58SignWire(t, syncPerson2, prS2.Digest, webauthntest.Mutate{}), ""); err != nil {
		t.Errorf("allow_synced_passkeys approve = %v", err)
	}

	// AAGUID allowlist: unlisted refused, listed succeeds.
	aaguid := [16]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}
	listedHex := hex.EncodeToString(aaguid[:])
	envAAGUID := newS58Env(t, s58Options{
		extra: []extraKeyOpts{{Roles: []string{facts.RoleAdmin}, Login: "bob", GitHubID: 56, AAGUID: aaguid}},
		policy: func(e *s58Env) engine.Policy {
			return s58Policy([]string{e.admin.personID}, func(p *engine.Policy) {
				p.Release.AAGUIDs = []string{strings.Repeat("0", 32)}
				p.Governance = &engine.Governance{Admins: []string{e.extras[0].personID}, AdminQuorum: intPtrAPI(1)}
			})
		},
	})
	bobA := envAAGUID.extras[0]
	prA, _, _ := envAAGUID.svc.CreateProposal(envAAGUID.ctx, envAAGUID.proposeP, proposals.ActionRequest{Type: "key.enroll", PersonID: envAAGUID.admin.personID}, "")
	if _, err := envAAGUID.svc.ApproveProposal(envAAGUID.ctx, envAAGUID.sessionFor(bobA), prA.ProposalId, s58SignWire(t, bobA, prA.Digest, webauthntest.Mutate{}), ""); !errors.Is(err, api.ErrForbidden) {
		t.Errorf("unlisted AAGUID approve = %v, want ErrForbidden", err)
	}
	envAAGUID2 := newS58Env(t, s58Options{
		extra: []extraKeyOpts{{Roles: []string{facts.RoleAdmin}, Login: "bob", GitHubID: 56, AAGUID: aaguid}},
		policy: func(e *s58Env) engine.Policy {
			return s58Policy([]string{e.admin.personID}, func(p *engine.Policy) {
				p.Release.AAGUIDs = []string{listedHex}
				p.Governance = &engine.Governance{Admins: []string{e.extras[0].personID}, AdminQuorum: intPtrAPI(1)}
			})
		},
	})
	bobA2 := envAAGUID2.extras[0]
	prA2, _, _ := envAAGUID2.svc.CreateProposal(envAAGUID2.ctx, envAAGUID2.proposeP, proposals.ActionRequest{Type: "key.enroll", PersonID: envAAGUID2.admin.personID}, "")
	if _, err := envAAGUID2.svc.ApproveProposal(envAAGUID2.ctx, envAAGUID2.sessionFor(bobA2), prA2.ProposalId, s58SignWire(t, bobA2, prA2.Digest, webauthntest.Mutate{}), ""); err != nil {
		t.Errorf("listed AAGUID approve = %v", err)
	}

	// Not-yet-usable credential refused until its enrollment delay passes.
	future := env.clock.Now().Add(time.Hour).Unix()
	envUsable := newS58Env(t, s58Options{
		extra: []extraKeyOpts{{Roles: []string{facts.RoleAdmin}, Login: "bob", GitHubID: 57, UsableAfter: future}},
		policy: func(e *s58Env) engine.Policy {
			return s58Policy([]string{e.admin.personID}, func(p *engine.Policy) {
				p.Governance = &engine.Governance{Admins: []string{e.extras[0].personID}, AdminQuorum: intPtrAPI(1)}
			})
		},
	})
	bobU := envUsable.extras[0]
	bobUSession := envUsable.sessionFor(bobU)
	prU, _, _ := envUsable.svc.CreateProposal(envUsable.ctx, envUsable.proposeP, proposals.ActionRequest{Type: "key.enroll", PersonID: envUsable.admin.personID}, "")
	if _, err := envUsable.svc.ApproveProposal(envUsable.ctx, bobUSession, prU.ProposalId, s58SignWire(t, bobU, prU.Digest, webauthntest.Mutate{}), ""); !errors.Is(err, api.ErrForbidden) {
		t.Errorf("not-yet-usable approve = %v, want ErrForbidden", err)
	}
	envUsable.clock.Advance(2 * time.Hour)
	if _, err := envUsable.svc.ApproveProposal(envUsable.ctx, bobUSession, prU.ProposalId, s58SignWire(t, bobU, prU.Digest, webauthntest.Mutate{}), ""); err != nil {
		t.Errorf("usable approve = %v", err)
	}

	// Expired proposal refused; revoked credential session is unauthenticated.
	envExpired := newS58Env(t, s58Options{
		policy: func(e *s58Env) engine.Policy {
			return s58Policy([]string{e.admin.personID}, func(p *engine.Policy) {
				p.Governance = &engine.Governance{Admins: []string{e.admin.personID}, AdminQuorum: intPtrAPI(1)}
			})
		},
	})
	prE, _, _ := envExpired.svc.CreateProposal(envExpired.ctx, envExpired.proposeP, proposals.ActionRequest{Type: "key.enroll", PersonID: envExpired.admin.personID}, "")
	envExpired.clock.Advance(25 * time.Hour)
	wireE := s58SignWire(t, envExpired.admin, prE.Digest, webauthntest.Mutate{})
	beforeE := envExpired.countEvents()
	if _, err := envExpired.svc.ApproveProposal(envExpired.ctx, envExpired.sessionP, prE.ProposalId, wireE, ""); !errors.Is(err, api.ErrInvalidState) {
		t.Errorf("expired approve = %v, want ErrInvalidState", err)
	}
	if got := envExpired.countEvents(); got != beforeE {
		t.Errorf("expired refusal appended events: %d -> %d", beforeE, got)
	}
	txRev, err := envExpired.appPool.Begin(envExpired.ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := keys.NewWriter(nil).RevokeCredential(envExpired.ctx, txRev, "acme", "app", envExpired.admin.credentialID); err != nil {
		_ = txRev.Rollback(context.Background())
		t.Fatal(err)
	}
	if err := txRev.Commit(envExpired.ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := envExpired.svc.ApproveProposal(envExpired.ctx, envExpired.sessionP, prE.ProposalId, wireE, ""); !errors.Is(err, api.ErrUnauthenticated) {
		t.Errorf("revoked credential approve = %v, want ErrUnauthenticated", err)
	}

	// Another org's proposal is not found.
	_, otherP := issueLongAndAuth(t, envExpired.ctx, envExpired.appPool, "other", api.ScopeRead)
	if _, err := envExpired.svc.GetProposal(envExpired.ctx, otherP, prE.ProposalId); !errors.Is(err, api.ErrNotFound) {
		t.Errorf("other org GetProposal = %v, want ErrNotFound", err)
	}
}
