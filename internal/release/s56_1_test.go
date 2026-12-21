package release_test

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/release"
)

func TestS_56_1_ReleaseRequestedFactProjectionAndClock(t *testing.T) {
	e := newTestEnv(t)
	decisionID := testDecisionID()
	if decisionID == "" {
		t.Fatal("decision id empty")
	}
	nonce, err := release.NewNonce()
	if err != nil {
		t.Fatal(err)
	}
	if raw, err := facts.DecodeCanonicalBase64URL(nonce, 32, 32); err != nil || len(raw) != 32 {
		t.Fatalf("nonce %q is not canonical 32-byte base64url: %v", nonce, err)
	}
	requestID, err := release.NewReleaseRequestID()
	if err != nil {
		t.Fatal(err)
	}
	if err := facts.ValidateReleaseRequestID(requestID); err != nil {
		t.Fatalf("request id %q invalid: %v", requestID, err)
	}
	at := releaseBaseTime.Add(5 * time.Second).Truncate(time.Microsecond)
	p := engine.DefaultPolicy([]engine.Check{{ID: "review", Mode: engine.ModeRequired}})
	p.Release.Approvers = []string{"alice"}
	if got := release.RequestTTL(p); got != 3600 {
		t.Errorf("default request TTL = %d, want 3600", got)
	}
	p.Release.RequestTTLSeconds = 60
	if got := release.RequestTTL(p); got != 60 {
		t.Errorf("custom request TTL = %d, want 60", got)
	}
	if got := release.ExpiresAt(p, at); got != at.Unix()+60 {
		t.Errorf("ExpiresAt = %d, want %d", got, at.Unix()+60)
	}
	action := testAction(decisionID, nonce, release.ExpiresAt(p, at))
	payload := facts.ReleaseRequested{ReleaseRequestID: requestID, Action: action}

	// Digest, defensive display and approve URL are deterministic.
	digest, err := release.Digest(action)
	if err != nil {
		t.Fatal(err)
	}
	rawDigest, err := action.Digest()
	if err != nil {
		t.Fatal(err)
	}
	if want := base64.RawURLEncoding.EncodeToString(rawDigest[:]); digest != want || len(digest) != 43 {
		t.Errorf("digest = %q, want %q", digest, want)
	}
	display := release.Display(action)
	for _, want := range []string{
		"A new push, moved base or new policy holds again",
		`action: "release"`,
		`org: "acme"`,
		`repo: "app"`,
		"pr: 1",
		fmt.Sprintf(`head: %q`, testHead),
		fmt.Sprintf(`decision: %q`, decisionID),
		fmt.Sprintf(`nonce: %q`, nonce),
		fmt.Sprintf("expires: %s", time.Unix(action.Expires, 0).UTC().Format(time.RFC3339)),
	} {
		if !strings.Contains(display, want) {
			t.Errorf("display missing %q:\n%s", want, display)
		}
	}
	hostile := action
	hostile.Repo = "app\nevil line"
	if got := release.Display(hostile); strings.Contains(got, "\nevil line") || !strings.Contains(got, `repo: "app\nevil line"`) {
		t.Errorf("hostile repo text not quoted defensively:\n%s", got)
	}
	if got := release.ApproveURL(requestID); got != "/release-requests/"+requestID {
		t.Errorf("approve URL = %q", got)
	}

	// Writer + projector insert the projection row; the verified loader reads
	// the event and the row matches byte for byte.
	var evSeq int64
	e.tx(func(ctx context.Context, tx pgx.Tx) error {
		ev, err := e.pubWriter.AppendReleaseRequested(ctx, tx, e.org, "app", payload, at)
		if err != nil {
			return err
		}
		evSeq = ev.Seq
		return nil
	})
	var got facts.ReleaseRequested
	var createdSeq int64
	var createdAt time.Time
	if err := e.ownerPool.QueryRow(e.ctx, `
		SELECT release_request_id, decision_id, repo, pr, head_sha, base_sha, policy_hash, nonce, expires, created_seq, created_at
		FROM public.release_requests WHERE org_id=$1 AND release_request_id=$2`, e.org, requestID).
		Scan(&got.ReleaseRequestID, &got.Action.Decision, &got.Action.Repo, &got.Action.PR,
			&got.Action.Head, &got.Action.Base, &got.Action.PolicyHash, &got.Action.Nonce, &got.Action.Expires,
			&createdSeq, &createdAt); err != nil {
		t.Fatalf("load release_requests row: %v", err)
	}
	if got.ReleaseRequestID != requestID || got.Action.Decision != action.Decision || got.Action.Repo != action.Repo ||
		got.Action.PR != action.PR || got.Action.Head != action.Head || got.Action.Base != action.Base ||
		got.Action.PolicyHash != action.PolicyHash || got.Action.Nonce != action.Nonce ||
		got.Action.Expires != action.Expires || createdSeq != evSeq || !createdAt.Equal(at) {
		t.Errorf("projection row mismatch: payload=%+v seq=%d at=%v", got, createdSeq, createdAt)
	}
	e.readTx(func(ctx context.Context, tx pgx.Tx) error {
		loaded, eventAt, err := facts.LoadReleaseRequested(ctx, tx, e.org, requestID, evSeq)
		if err != nil {
			return err
		}
		if loaded.ReleaseRequestID != payload.ReleaseRequestID || loaded.Action != payload.Action || !eventAt.Equal(at) {
			t.Errorf("loaded release.requested = %+v at %v, want %+v at %v", loaded, eventAt, payload, at)
		}
		return nil
	})

	// Replay rebuilds release_requests from the log.
	if _, err := e.ownerPool.Exec(e.ctx, `TRUNCATE public.release_requests`); err != nil {
		t.Fatalf("truncate projection: %v", err)
	}
	tx, err := e.ownerPool.Begin(e.ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := events.Replay(e.ctx, tx, e.org, release.Projectors()...); err != nil {
		_ = tx.Rollback(e.ctx)
		t.Fatalf("Replay: %v", err)
	}
	if err := tx.Commit(e.ctx); err != nil {
		t.Fatal(err)
	}
	var replayedID, replayedDecision string
	var replayedExpires, replayedSeq int64
	if err := e.ownerPool.QueryRow(e.ctx, `
		SELECT release_request_id, decision_id, expires, created_seq
		FROM public.release_requests WHERE org_id=$1`, e.org).
		Scan(&replayedID, &replayedDecision, &replayedExpires, &replayedSeq); err != nil {
		t.Fatalf("load replayed row: %v", err)
	}
	if replayedID != requestID || replayedDecision != decisionID || replayedExpires != action.Expires || replayedSeq != evSeq {
		t.Errorf("replayed row = %s %s %d %d", replayedID, replayedDecision, replayedExpires, replayedSeq)
	}

	// Tampering the stored event body fails the verified loader closed.
	e.tamperEvent(facts.TypeReleaseRequested, evSeq, func(body []byte) []byte {
		return append(append([]byte(nil), body...), ' ')
	})
	e.readTx(func(ctx context.Context, tx pgx.Tx) error {
		if _, _, err := facts.LoadReleaseRequested(ctx, tx, e.org, requestID, evSeq); !errors.Is(err, facts.ErrInvalid) {
			t.Errorf("tampered release.requested error = %v, want ErrInvalid", err)
		}
		return nil
	})

	// Strict validation refuses malformed payloads before appending anything.
	badCases := map[string]func(*facts.ReleaseRequested){
		"bad request id":      func(p *facts.ReleaseRequested) { p.ReleaseRequestID = "rrq_short" },
		"wrong action":        func(p *facts.ReleaseRequested) { p.Action.Action = "other" },
		"org mismatch":        func(p *facts.ReleaseRequested) { p.Action.Org = "other" },
		"decision mismatch":   func(p *facts.ReleaseRequested) { p.Action.Decision = strings.Repeat("b", 64) },
		"non-canonical nonce": func(p *facts.ReleaseRequested) { p.Action.Nonce = "abc" },
		"short nonce": func(p *facts.ReleaseRequested) {
			p.Action.Nonce = base64.RawURLEncoding.EncodeToString([]byte("too-short"))
		},
		"expired at creation": func(p *facts.ReleaseRequested) { p.Action.Expires = at.Unix() },
		"invalid utf8 repo":   func(p *facts.ReleaseRequested) { p.Action.Repo = "app\xff" },
	}
	for name, mutate := range badCases {
		t.Run("refuse "+name, func(t *testing.T) {
			bad := payload
			mutate(&bad)
			tx, err := e.appPool.Begin(e.ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback(context.Background())
			if _, err := e.pubWriter.AppendReleaseRequested(e.ctx, tx, e.org, "app", bad, at); err == nil {
				t.Errorf("AppendReleaseRequested accepted %s", name)
			}
		})
	}
}
