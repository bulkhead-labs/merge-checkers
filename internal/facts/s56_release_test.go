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
	"github.com/bulkhead-labs/merge-checkers/internal/pgtest"
	"github.com/bulkhead-labs/merge-checkers/internal/store"
)

func TestS_56_1_FactsReleaseRequestedAndPolicyByHash(t *testing.T) {
	db := pgtest.NewDB(t)
	appPool := db.PoolAs(t, store.RoleApp)
	signerPool := db.PoolAs(t, store.RoleSigner)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	p := testPolicy()
	ph := engine.HashPolicy(p)
	s := testSnapshot()
	key := engine.Key{Org: org, Repo: s.Repo, Head: s.Head, Base: s.Base, BaseRef: s.BaseRef, PolicyHash: ph}
	decisionID := engine.DecisionID(key)
	expires := time.Now().Add(time.Hour).Unix()
	action := engine.ReleaseAction{
		Action: "release", Org: org, Repo: repo, PR: 1, Head: head, Base: base, BaseRef: "main",
		Decision: decisionID, PolicyHash: ph,
		Nonce: base64.RawURLEncoding.EncodeToString(make([]byte, 32)), Expires: expires,
	}
	reqID := "rrq_" + strings.Repeat("a", 32)
	payload := facts.ReleaseRequested{ReleaseRequestID: reqID, Action: action}
	at := time.Now().UTC().Truncate(time.Microsecond)
	if err := facts.ValidateReleaseRequested(payload, org, at); err != nil {
		t.Fatalf("ValidateReleaseRequested valid = %v", err)
	}
	appendApp(t, appPool, policyDraft(p), events.Draft{
		Type: facts.TypeReleaseRequested, Actor: "app", Subject: reqID, Payload: payload, At: at,
	})
	badAction := action
	badAction.Decision = strings.Repeat("b", 64)
	bad := facts.ReleaseRequested{ReleaseRequestID: reqID, Action: badAction}
	if err := facts.ValidateReleaseRequested(bad, org, at); err == nil {
		t.Error("ValidateReleaseRequested accepted decision mismatch")
	}
	badAction = action
	badAction.Expires = at.Unix()
	bad = facts.ReleaseRequested{ReleaseRequestID: reqID, Action: badAction}
	if err := facts.ValidateReleaseRequested(bad, org, at); err == nil {
		t.Error("ValidateReleaseRequested accepted expires at event time")
	}
	badAction = action
	badAction.Nonce = "short"
	bad = facts.ReleaseRequested{ReleaseRequestID: reqID, Action: badAction}
	if err := facts.ValidateReleaseRequested(bad, org, at); err == nil {
		t.Error("ValidateReleaseRequested accepted short nonce")
	}

	_ = signerPool
	tx, err := appPool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(context.Background())
	gotPolicy, err := facts.PolicyByHash(ctx, tx, org, ph)
	if err != nil {
		t.Fatalf("PolicyByHash: %v", err)
	}
	if engine.HashPolicy(gotPolicy) != ph {
		t.Error("PolicyByHash returned wrong policy")
	}
	if _, err := facts.PolicyByHash(ctx, tx, org, strings.Repeat("c", 64)); !errors.Is(err, facts.ErrNotFound) {
		t.Errorf("PolicyByHash unknown = %v, want ErrNotFound", err)
	}
}
