package release_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/release"
	"github.com/bulkhead-labs/merge-checkers/internal/webauthn/webauthntest"
)

func testNonce(b byte) string {
	var raw [32]byte
	for i := range raw {
		raw[i] = b
	}
	return base64.RawURLEncoding.EncodeToString(raw[:])
}

func TestS_56_2_SharedVerifierChecksMergesAndApprovals(t *testing.T) {
	e := newTestEnv(t)
	creds := e.seedWorld(
		[2]interface{}{"alice", int64(42)},
		[2]interface{}{"bob", int64(43)},
	)
	decisionID := testDecisionID()
	nonce1 := testNonce(1)
	action := testAction(decisionID, nonce1, releaseBaseTime.Add(time.Hour).Unix())
	signedAt := releaseBaseTime.Add(time.Minute)

	// One record yields one release, one verified signature and one approval
	// with the event's seq and signed_at.
	s1 := signForAction(t, creds[0], action, webauthntest.Mutate{})
	e.recordApproval(creds[0], action, s1, signedAt)
	e.readTx(func(ctx context.Context, tx pgx.Tx) error {
		records, err := facts.ReleaseRecordsForDecision(ctx, tx, e.org, decisionID)
		if err != nil {
			return err
		}
		verified, err := release.Verify(ctx, tx, e.org, decisionID, records, releaseBaseTime.Add(2*time.Minute))
		if err != nil {
			return err
		}
		if len(verified.Releases) != 1 || len(verified.Releases[0].Signatures) != 1 {
			t.Fatalf("verified releases = %+v", verified.Releases)
		}
		sig := verified.Releases[0].Signatures[0]
		if sig.Person != creds[0].PersonID || sig.GitHubID != 42 || sig.Credential != creds[0].CredentialID ||
			sig.Digest != s1.digest || !sig.UserVerified || sig.BackupEligible || sig.SignedAt != signedAt.Unix() {
			t.Errorf("verified signature = %+v", sig)
		}
		if len(verified.Approvals) != 1 {
			t.Fatalf("approvals = %+v", verified.Approvals)
		}
		a := verified.Approvals[0]
		if a.PersonID != creds[0].PersonID || a.CredentialID != creds[0].CredentialID ||
			!a.SignedAt.Equal(signedAt) || a.Seq != records[0].Seq || a.Action != action {
			t.Errorf("approval = %+v", a)
		}
		return nil
	})

	// Identical actions merge into one release with both signatures.
	s2 := signForAction(t, creds[1], action, webauthntest.Mutate{})
	e.recordApproval(creds[1], action, s2, signedAt.Add(time.Second))
	e.readTx(func(ctx context.Context, tx pgx.Tx) error {
		records, err := facts.ReleaseRecordsForDecision(ctx, tx, e.org, decisionID)
		if err != nil {
			return err
		}
		verified, err := release.Verify(ctx, tx, e.org, decisionID, records, releaseBaseTime.Add(2*time.Minute))
		if err != nil {
			return err
		}
		if len(verified.Releases) != 1 || len(verified.Releases[0].Signatures) != 2 {
			t.Fatalf("identical actions did not merge: %+v", verified.Releases)
		}
		if len(verified.Approvals) != 2 {
			t.Fatalf("approvals = %d, want 2", len(verified.Approvals))
		}
		return nil
	})

	// Different actions stay separate and never merge.
	action2 := testAction(decisionID, testNonce(2), action.Expires)
	s3 := signForAction(t, creds[0], action2, webauthntest.Mutate{})
	e.recordApproval(creds[0], action2, s3, signedAt.Add(2*time.Second))
	e.readTx(func(ctx context.Context, tx pgx.Tx) error {
		records, err := facts.ReleaseRecordsForDecision(ctx, tx, e.org, decisionID)
		if err != nil {
			return err
		}
		verified, err := release.Verify(ctx, tx, e.org, decisionID, records, releaseBaseTime.Add(2*time.Minute))
		if err != nil {
			return err
		}
		if len(verified.Releases) != 2 {
			t.Fatalf("different actions merged: %+v", verified.Releases)
		}
		if verified.Releases[0].Action != action || len(verified.Releases[0].Signatures) != 2 ||
			verified.Releases[1].Action != action2 || len(verified.Releases[1].Signatures) != 1 {
			t.Errorf("verified releases = %+v", verified.Releases)
		}
		return nil
	})
}

func TestS_56_2_SharedVerifierFailsClosed(t *testing.T) {
	type checkFn func(t *testing.T, e *testEnv, creds []testCred)
	run := func(t *testing.T, setup checkFn) {
		t.Helper()
		e := newTestEnv(t)
		creds := e.seedWorld([2]interface{}{"alice", int64(42)})
		setup(t, e, creds)
	}

	t.Run("expiry on caller clock", func(t *testing.T) {
		run(t, func(t *testing.T, e *testEnv, creds []testCred) {
			decisionID := testDecisionID()
			action := testAction(decisionID, testNonce(3), releaseBaseTime.Add(100*time.Second).Unix())
			s := signForAction(t, creds[0], action, webauthntest.Mutate{})
			e.recordApproval(creds[0], action, s, releaseBaseTime.Add(50*time.Second))
			e.readTx(func(ctx context.Context, tx pgx.Tx) error {
				records, err := facts.ReleaseRecordsForDecision(ctx, tx, e.org, decisionID)
				if err != nil {
					return err
				}
				atExpiry, err := release.Verify(ctx, tx, e.org, decisionID, records, time.Unix(action.Expires, 0))
				if err != nil {
					t.Errorf("equal expiry failed: %v", err)
				} else if len(atExpiry.Releases) != 1 || len(atExpiry.Releases[0].Signatures) != 1 {
					t.Errorf("release at expiry = %+v", atExpiry.Releases)
				}
				expired, err := release.Verify(ctx, tx, e.org, decisionID, records, time.Unix(action.Expires+1, 0))
				if err != nil {
					t.Errorf("expired action poisoned Verify: %v", err)
				} else if len(expired.Releases) != 0 {
					t.Errorf("Verify counted an expired action: %+v", expired.Releases)
				}
				return nil
			})
		})
	})

	t.Run("expired action does not poison a fresh action", func(t *testing.T) {
		run(t, func(t *testing.T, e *testEnv, creds []testCred) {
			decisionID := testDecisionID()
			oldAction := testAction(decisionID, testNonce(10), releaseBaseTime.Add(100*time.Second).Unix())
			oldSig := signForAction(t, creds[0], oldAction, webauthntest.Mutate{})
			e.recordApproval(creds[0], oldAction, oldSig, releaseBaseTime.Add(50*time.Second))
			freshAction := testAction(decisionID, testNonce(11), releaseBaseTime.Add(time.Hour).Unix())
			freshSig := signForAction(t, creds[0], freshAction, webauthntest.Mutate{})
			e.recordApproval(creds[0], freshAction, freshSig, releaseBaseTime.Add(30*time.Minute))
			e.readTx(func(ctx context.Context, tx pgx.Tx) error {
				records, err := facts.ReleaseRecordsForDecision(ctx, tx, e.org, decisionID)
				if err != nil {
					return err
				}
				verified, err := release.Verify(ctx, tx, e.org, decisionID, records, releaseBaseTime.Add(2*time.Minute))
				if err != nil {
					t.Fatalf("Verify with expired and fresh actions: %v", err)
				}
				if len(verified.Releases) != 1 || verified.Releases[0].Action != freshAction ||
					len(verified.Releases[0].Signatures) != 1 {
					t.Errorf("verified releases = %+v, want only fresh action", verified.Releases)
				}
				return nil
			})
		})
	})

	t.Run("tampered expired action still fails closed", func(t *testing.T) {
		run(t, func(t *testing.T, e *testEnv, creds []testCred) {
			decisionID := testDecisionID()
			action := testAction(decisionID, testNonce(12), releaseBaseTime.Add(100*time.Second).Unix())
			s := signForAction(t, creds[0], action, webauthntest.Mutate{})
			e.recordApproval(creds[0], action, s, releaseBaseTime.Add(50*time.Second))
			e.tx(func(ctx context.Context, tx pgx.Tx) error {
				_, err := e.keysWriter.RevokeCredential(ctx, tx, e.org, "app", creds[0].CredentialID)
				return err
			})
			e.readTx(func(ctx context.Context, tx pgx.Tx) error {
				records, err := facts.ReleaseRecordsForDecision(ctx, tx, e.org, decisionID)
				if err != nil {
					return err
				}
				if _, err := release.Verify(ctx, tx, e.org, decisionID, records, releaseBaseTime.Add(2*time.Minute)); err == nil {
					t.Error("Verify accepted an expired action with a revoked credential")
				}
				return nil
			})
		})
	})

	t.Run("revoked credential", func(t *testing.T) {
		run(t, func(t *testing.T, e *testEnv, creds []testCred) {
			decisionID := testDecisionID()
			action := testAction(decisionID, testNonce(4), releaseBaseTime.Add(time.Hour).Unix())
			s := signForAction(t, creds[0], action, webauthntest.Mutate{})
			e.recordApproval(creds[0], action, s, releaseBaseTime.Add(time.Minute))
			e.tx(func(ctx context.Context, tx pgx.Tx) error {
				_, err := e.keysWriter.RevokeCredential(ctx, tx, e.org, "app", creds[0].CredentialID)
				return err
			})
			e.readTx(func(ctx context.Context, tx pgx.Tx) error {
				records, err := facts.ReleaseRecordsForDecision(ctx, tx, e.org, decisionID)
				if err != nil {
					return err
				}
				if _, err := release.Verify(ctx, tx, e.org, decisionID, records, releaseBaseTime.Add(2*time.Minute)); err == nil {
					t.Error("Verify accepted a revoked credential")
				}
				return nil
			})
		})
	})

	t.Run("missing matching asserted entry", func(t *testing.T) {
		run(t, func(t *testing.T, e *testEnv, creds []testCred) {
			decisionID := testDecisionID()
			action := testAction(decisionID, testNonce(2), releaseBaseTime.Add(time.Hour).Unix())
			s := signForAction(t, creds[0], action, webauthntest.Mutate{})
			e.recordReleaseRecord(action, s.wire, releaseBaseTime.Add(time.Minute))
			e.readTx(func(ctx context.Context, tx pgx.Tx) error {
				records, err := facts.ReleaseRecordsForDecision(ctx, tx, e.org, decisionID)
				if err != nil {
					return err
				}
				if _, err := release.Verify(ctx, tx, e.org, decisionID, records, releaseBaseTime.Add(2*time.Minute)); err == nil {
					t.Error("Verify accepted a record with no matching credential.asserted")
				}
				return nil
			})
		})
	})

	t.Run("wrong counter baseline", func(t *testing.T) {
		run(t, func(t *testing.T, e *testEnv, creds []testCred) {
			decisionID := testDecisionID()
			action := testAction(decisionID, testNonce(5), releaseBaseTime.Add(time.Hour).Unix())
			var presented uint32 = 5
			s := signForAction(t, creds[0], action, webauthntest.Mutate{Counter: &presented})
			e.tx(func(ctx context.Context, tx pgx.Tx) error {
				if _, err := e.keysWriter.RecordAssertion(ctx, tx, e.org, "app", facts.CredentialAsserted{
					CredentialID: creds[0].CredentialID,
					PersonID:     creds[0].PersonID,
					Nonce:        action.Nonce,
					SignCount:    4,
					Purpose:      facts.PurposeRelease,
					Action:       action.Decision,
				}); err != nil {
					return err
				}
				_, err := e.pubWriter.AppendReleaseRecorded(ctx, tx, e.org, "app", action.Decision, action, s.wire, releaseBaseTime.Add(time.Minute))
				return err
			})
			e.readTx(func(ctx context.Context, tx pgx.Tx) error {
				records, err := facts.ReleaseRecordsForDecision(ctx, tx, e.org, decisionID)
				if err != nil {
					return err
				}
				if _, err := release.Verify(ctx, tx, e.org, decisionID, records, releaseBaseTime.Add(2*time.Minute)); err == nil {
					t.Error("Verify accepted a sign_count mismatch")
				}
				return nil
			})
		})
	})

	t.Run("malformed assertion", func(t *testing.T) {
		run(t, func(t *testing.T, e *testEnv, creds []testCred) {
			decisionID := testDecisionID()
			action := testAction(decisionID, testNonce(6), releaseBaseTime.Add(time.Hour).Unix())
			tx, err := e.appPool.Begin(e.ctx)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := events.NewLog().Append(e.ctx, tx, e.org, events.Draft{
				Type: facts.TypeReleaseRecorded, Actor: "app", Subject: decisionID,
				Payload: facts.ReleaseRecorded{Action: action, Assertions: []json.RawMessage{json.RawMessage(`{"opaque":true}`)}},
			}); err != nil {
				_ = tx.Rollback(context.Background())
				t.Fatal(err)
			}
			if err := tx.Commit(e.ctx); err != nil {
				t.Fatal(err)
			}
			e.readTx(func(ctx context.Context, tx pgx.Tx) error {
				records, err := facts.ReleaseRecordsForDecision(ctx, tx, e.org, decisionID)
				if err != nil {
					return err
				}
				if _, err := release.Verify(ctx, tx, e.org, decisionID, records, releaseBaseTime.Add(2*time.Minute)); err == nil {
					t.Error("Verify accepted a malformed assertion")
				}
				return nil
			})
		})
	})

	t.Run("tampered credential fact", func(t *testing.T) {
		run(t, func(t *testing.T, e *testEnv, creds []testCred) {
			decisionID := testDecisionID()
			action := testAction(decisionID, testNonce(7), releaseBaseTime.Add(time.Hour).Unix())
			s := signForAction(t, creds[0], action, webauthntest.Mutate{})
			e.recordApproval(creds[0], action, s, releaseBaseTime.Add(time.Minute))
			var seq int64
			if err := e.ownerPool.QueryRow(e.ctx, `
				SELECT seq FROM public.events
				WHERE org_id=$1 AND type=$2 AND subject=$3 ORDER BY seq DESC LIMIT 1`,
				e.org, facts.TypeCredentialEnrolled, creds[0].CredentialID).Scan(&seq); err != nil {
				t.Fatal(err)
			}
			e.tamperEvent(facts.TypeCredentialEnrolled, seq, func(body []byte) []byte {
				return append(append([]byte(nil), body...), ' ')
			})
			e.readTx(func(ctx context.Context, tx pgx.Tx) error {
				records, err := facts.ReleaseRecordsForDecision(ctx, tx, e.org, decisionID)
				if err != nil {
					return err
				}
				_, err = release.Verify(ctx, tx, e.org, decisionID, records, releaseBaseTime.Add(2*time.Minute))
				if err == nil {
					t.Error("Verify accepted a tampered credential fact")
				} else if !errors.Is(err, facts.ErrInvalid) {
					t.Errorf("Verify tampered error = %v, want ErrInvalid", err)
				}
				return nil
			})
		})
	})
}
