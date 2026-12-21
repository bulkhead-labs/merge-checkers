package facts_test

import (
	"context"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/jcs"
	"github.com/bulkhead-labs/merge-checkers/internal/pgtest"
	"github.com/bulkhead-labs/merge-checkers/internal/store"
)

func testProposalNonce() string {
	return base64.RawURLEncoding.EncodeToString(make([]byte, 32))
}

func validProposalAction(typ, baseHash string, at time.Time) engine.ProposalAction {
	a := engine.ProposalAction{
		Action: typ, Org: org, BasePolicyHash: baseHash,
		AppliesAt: at.Unix(), Nonce: testProposalNonce(), Expires: at.Unix() + 3600,
	}
	switch typ {
	case "policy.change":
		a.PolicyHash = strings.Repeat("a", 64)
	case "person.add":
		a.GitHubLogin = "bob"
		a.Roles = []string{"admin", "member"}
	case "key.enroll":
		a.PersonID = "per_" + strings.Repeat("c", 32)
	case "key.revoke":
		a.CredentialID = "AQID"
	}
	return a
}

func TestS_58_1_ProposalFactStrictValidation(t *testing.T) {
	base := strings.Repeat("b", 64)
	at := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	valid := map[string]engine.ProposalAction{
		"policy.change": validProposalAction("policy.change", base, at),
		"person.add":    validProposalAction("person.add", base, at),
		"key.enroll":    validProposalAction("key.enroll", base, at),
		"key.revoke":    validProposalAction("key.revoke", base, at),
	}
	for name, a := range valid {
		if err := facts.ValidateProposalAction(a); err != nil {
			t.Errorf("valid %s refused: %v", name, err)
		}
	}
	badActions := map[string]func(*engine.ProposalAction){
		"unknown action":        func(a *engine.ProposalAction) { a.Action = "other" },
		"empty org":             func(a *engine.ProposalAction) { a.Org = "" },
		"bad base hash":         func(a *engine.ProposalAction) { a.BasePolicyHash = "abc" },
		"short nonce":           func(a *engine.ProposalAction) { a.Nonce = "abc" },
		"non-canonical nonce":   func(a *engine.ProposalAction) { a.Nonce = strings.Repeat("A", 42) + "B" },
		"expires out of range":  func(a *engine.ProposalAction) { a.Expires = (1 << 53) + 1 },
		"policy hash missing":   func(a *engine.ProposalAction) { a.PolicyHash = "" },
		"policy hash bad":       func(a *engine.ProposalAction) { a.PolicyHash = "x" },
		"policy extra field":    func(a *engine.ProposalAction) { a.GitHubLogin = "bob" },
		"person login bad":      func(a *engine.ProposalAction) { a.GitHubLogin = "-bob" },
		"person roles unsorted": func(a *engine.ProposalAction) { a.Roles = []string{"member", "admin"} },
		"person roles duplicate": func(a *engine.ProposalAction) {
			a.Roles = []string{"admin", "admin"}
		},
		"person roles empty":    func(a *engine.ProposalAction) { a.Roles = nil },
		"person roles unknown":  func(a *engine.ProposalAction) { a.Roles = []string{"owner"} },
		"person extra field":    func(a *engine.ProposalAction) { a.CredentialID = "AQID" },
		"enroll person bad":     func(a *engine.ProposalAction) { a.PersonID = "alice" },
		"enroll extra field":    func(a *engine.ProposalAction) { a.PolicyHash = strings.Repeat("a", 64) },
		"revoke credential bad": func(a *engine.ProposalAction) { a.CredentialID = "!" },
		"revoke extra field":    func(a *engine.ProposalAction) { a.PersonID = "per_" + strings.Repeat("c", 32) },
	}
	baseByType := map[string]string{
		"unknown action": "policy.change", "empty org": "policy.change", "bad base hash": "policy.change",
		"short nonce": "policy.change", "non-canonical nonce": "policy.change",
		"expires out of range": "policy.change",
		"policy hash missing":  "policy.change", "policy hash bad": "policy.change",
		"policy extra field": "policy.change",
		"person login bad":   "person.add", "person roles unsorted": "person.add",
		"person roles duplicate": "person.add", "person roles empty": "person.add",
		"person roles unknown": "person.add", "person extra field": "person.add",
		"enroll person bad": "key.enroll", "enroll extra field": "key.enroll",
		"revoke credential bad": "key.revoke", "revoke extra field": "key.revoke",
	}
	for name, mutate := range badActions {
		t.Run(name, func(t *testing.T) {
			a := valid[baseByType[name]]
			mutate(&a)
			if err := facts.ValidateProposalAction(a); err == nil {
				t.Errorf("ValidateProposalAction accepted %s", name)
			}
		})
	}

	// proposal.created: full new policy only for policy.change and its hash
	// must bind action.policy_hash; clock bounds follow the event time.
	p := testPolicy()
	ph := engine.HashPolicy(p)
	pc := validProposalAction("policy.change", base, at)
	pc.PolicyHash = ph
	okPayload := facts.ProposalCreated{ProposalID: "prp_" + strings.Repeat("d", 32), Action: pc, Policy: &p, ProposerPersonID: "per_" + strings.Repeat("e", 32), IdempotencyKey: "key-1"}
	if err := facts.ValidateProposalCreated(okPayload, org, at); err != nil {
		t.Fatalf("valid policy.created refused: %v", err)
	}
	badPayloads := map[string]func(*facts.ProposalCreated){
		"bad proposal id": func(c *facts.ProposalCreated) { c.ProposalID = "prp_short" },
		"org mismatch":    func(c *facts.ProposalCreated) { c.Action.Org = "other" },
		"missing policy":  func(c *facts.ProposalCreated) { c.Policy = nil },
		"policy hash mismatch": func(c *facts.ProposalCreated) {
			other := p
			other.Release.Approvers = []string{"bob"}
			c.Policy = &other
		},
		"policy on key.enroll": func(c *facts.ProposalCreated) {
			c.Action = validProposalAction("key.enroll", base, at)
		},
		"expires at event": func(c *facts.ProposalCreated) { c.Action.Expires = at.Unix() },
		"applies before":   func(c *facts.ProposalCreated) { c.Action.AppliesAt = at.Unix() - 1 },
		"bad proposer":     func(c *facts.ProposalCreated) { c.ProposerPersonID = "alice" },
		"bad idempotency":  func(c *facts.ProposalCreated) { c.IdempotencyKey = "bad\nkey" },
	}
	for name, mutate := range badPayloads {
		t.Run("created "+name, func(t *testing.T) {
			c := okPayload
			mutate(&c)
			if err := facts.ValidateProposalCreated(c, org, at); err == nil {
				t.Errorf("ValidateProposalCreated accepted %s", name)
			}
		})
	}

	// Strict decode rejects extra, null and missing payload fields.
	env := events.Envelope{
		V: events.Version, Org: org, Seq: 1, At: at.Format(events.AtLayout),
		Type: facts.TypeProposalCreated, Actor: "app", Subject: okPayload.ProposalID,
		Writer: facts.WriterApp,
		Payload: map[string]any{
			"proposal_id": okPayload.ProposalID, "action": okPayload.Action,
			"policy": p, "proposer_person_id": "", "extra": 1,
		},
	}
	body, err := events.CanonicalBody(env)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := facts.DecodeProposalCreated(body); err == nil {
		t.Error("DecodeProposalCreated accepted an unknown field")
	}
	env.Payload = map[string]any{
		"proposal_id": nil, "action": okPayload.Action, "policy": p, "proposer_person_id": "",
	}
	body, err = events.CanonicalBody(env)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := facts.DecodeProposalCreated(body); err == nil {
		t.Error("DecodeProposalCreated accepted a null field")
	}
	// Valid key.enroll proposal.created has no policy field and decodes.
	ea := validProposalAction("key.enroll", base, at)
	env.Payload = map[string]any{
		"proposal_id": "prp_" + strings.Repeat("f", 32), "action": ea, "proposer_person_id": "",
	}
	body, err = events.CanonicalBody(env)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := facts.DecodeProposalCreated(body); err != nil {
		t.Errorf("DecodeProposalCreated rejected valid key.enroll: %v", err)
	}
	rawAction, _ := jcs.Marshal(ea)
	if !strings.Contains(string(rawAction), `"action":"key.enroll"`) {
		t.Errorf("action bytes = %s", rawAction)
	}
}

func TestS_58_1_ProposalLoadsFailClosed(t *testing.T) {
	db := pgtest.NewDB(t)
	appPool := db.PoolAs(t, store.RoleApp)
	adminPool := db.Pool(t)
	p := testPolicy()
	ph := engine.HashPolicy(p)
	at := time.Now().UTC().Truncate(time.Microsecond)
	action := engine.ProposalAction{
		Action: "policy.change", Org: org, BasePolicyHash: ph,
		AppliesAt: at.Unix(), Nonce: testProposalNonce(),
		Expires: at.Unix() + facts.DefaultProposalLifetime, PolicyHash: ph,
	}
	// A missing base policy fails closed when loading proposal.created.
	badID := "prp_" + strings.Repeat("a", 32)
	appendApp(t, appPool, events.Draft{
		Type: facts.TypeProposalCreated, Actor: "app", Subject: badID, At: at,
		Payload: facts.ProposalCreated{ProposalID: badID, Action: action, Policy: &p},
	})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	tx, err := appPool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(context.Background())
	if _, _, err := facts.LoadProposalCreated(ctx, tx, org, badID, 1); !errors.Is(err, facts.ErrInvalid) {
		t.Errorf("missing base policy error = %v, want ErrInvalid", err)
	}
	tx.Rollback(context.Background())

	// Valid base + event loads; tampering the body fails closed.
	newPolicy := p
	newPolicy.Release.Approvers = []string{"bob"}
	newHash := engine.HashPolicy(newPolicy)
	goodAction := action
	goodAction.PolicyHash = newHash
	goodID := "prp_" + strings.Repeat("b", 32)
	appendApp(t, appPool, policyDraft(p), events.Draft{
		Type: facts.TypeProposalCreated, Actor: "app", Subject: goodID, At: at,
		Payload: facts.ProposalCreated{ProposalID: goodID, Action: goodAction, Policy: &newPolicy},
	})
	tx2, err := appPool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		t.Fatal(err)
	}
	defer tx2.Rollback(context.Background())
	if _, eventAt, err := facts.LoadProposalCreated(ctx, tx2, org, goodID, 3); err != nil || !eventAt.Equal(at) {
		t.Fatalf("LoadProposalCreated = at %v err %v", eventAt, err)
	}
	if _, err := adminPool.Exec(ctx, `ALTER TABLE public.events DISABLE TRIGGER ALL`); err != nil {
		t.Fatal(err)
	}
	var body []byte
	if err := adminPool.QueryRow(ctx, `SELECT body FROM public.events WHERE org_id=$1 AND type=$2 AND subject=$3`, org, facts.TypeProposalCreated, goodID).Scan(&body); err != nil {
		t.Fatal(err)
	}
	if _, err := adminPool.Exec(ctx, `UPDATE public.events SET body=$1 WHERE org_id=$2 AND type=$3 AND subject=$4`, append(append([]byte(nil), body...), ' '), org, facts.TypeProposalCreated, goodID); err != nil {
		t.Fatal(err)
	}
	if _, err := adminPool.Exec(ctx, `ALTER TABLE public.events ENABLE TRIGGER ALL`); err != nil {
		t.Fatal(err)
	}
	tx3, err := appPool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		t.Fatal(err)
	}
	defer tx3.Rollback(context.Background())
	if _, _, err := facts.LoadProposalCreated(ctx, tx3, org, goodID, 3); !errors.Is(err, facts.ErrInvalid) {
		t.Errorf("tampered proposal.created error = %v, want ErrInvalid", err)
	}
}

func TestS_58_1_ProposalClockMustMatchBasePolicy(t *testing.T) {
	db := pgtest.NewDB(t)
	appPool := db.PoolAs(t, store.RoleApp)
	basePolicy := testPolicy()
	baseHash := engine.HashPolicy(basePolicy)
	newPolicy := basePolicy
	newPolicy.Release.Approvers = []string{"bob"}
	newHash := engine.HashPolicy(newPolicy)
	at := time.Now().UTC().Truncate(time.Microsecond)
	badID := "prp_" + strings.Repeat("c", 32)
	action := engine.ProposalAction{
		Action: "policy.change", Org: org, BasePolicyHash: baseHash,
		AppliesAt: at.Unix(), Nonce: testProposalNonce(),
		Expires: at.Unix() + 3600, PolicyHash: newHash,
	}
	appendApp(t, appPool, policyDraft(basePolicy), events.Draft{
		Type: facts.TypeProposalCreated, Actor: "app", Subject: badID, At: at,
		Payload: facts.ProposalCreated{ProposalID: badID, Action: action, Policy: &newPolicy},
	})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	tx, err := appPool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(context.Background())
	if _, _, err := facts.LoadProposalCreated(ctx, tx, org, badID, 2); !errors.Is(err, facts.ErrInvalid) {
		t.Errorf("clock mismatch proposal.created error = %v, want ErrInvalid", err)
	}
}
