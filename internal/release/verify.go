package release

import (
	"context"
	"errors"
	"fmt"
	"math"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/webauthn"
)

// ErrKeyRevoked says that a release was signed with a key that has been revoked, so
// it can't count any more. The release itself is not damaged.
var ErrKeyRevoked = errors.New("credential was revoked before settle")

// Approval is one verified signature from a release.recorded event: the
// person and credential from the matching credential.asserted entry, the
// record's signed_at (event at) and seq, and the exact action it signed.
type Approval struct {
	PersonID     string
	CredentialID string
	SignedAt     time.Time
	Seq          int64
	Action       engine.ReleaseAction
}

// Verified is the result of verifying release.recorded facts: engine releases
// (records with equal actions merged into one release) and per-signature
// approvals for request views.
type Verified struct {
	Releases  []engine.Release
	Approvals []Approval
}

type releaseGroup struct {
	action engine.ReleaseAction
	sigs   []engine.Signature
	keep   bool
}

// Verify turns release.recorded facts into engine releases with verified
// signatures. It loads verified key facts through tx, refuses missing,
// tampered or revoked facts, takes signed_at from each record's event at,
// matches the single credential.asserted timeline entry for the
// counter baseline, verifies each assertion over the action digest with
// internal/webauthn and merges records with identical actions into one
// engine.Release. Actions whose expires is before now are verified the same
// way (tampered, malformed or revoked facts still fail closed) but are
// omitted from Releases so an expired action can never be counted and never
// poisons other actions for the same decision. Every verifier or fact error
// fails closed.
func Verify(ctx context.Context, tx pgx.Tx, org, decisionID string, records []facts.ReleaseRecord, now time.Time) (Verified, error) {
	return verifyReleases(ctx, tx, org, decisionID, records, now, 0)
}

// VerifyCounted is Verify for a decision that is recorded as passing at passSeq
// (0 means it is not). Releases recorded before that are judged as they stood
// then, because that pass already counted them: an action that expired, a key
// that was revoked or a GitHub account that was linked again since does not undo
// them. Every other release is judged as of now, so a key revoked before the
// pass was recorded never helps a decision to pass.
func VerifyCounted(ctx context.Context, tx pgx.Tx, org, decisionID string, records []facts.ReleaseRecord, now time.Time, passSeq int64) (Verified, error) {
	return verifyReleases(ctx, tx, org, decisionID, records, now, passSeq)
}

func verifyReleases(ctx context.Context, tx pgx.Tx, org, decisionID string, records []facts.ReleaseRecord, now time.Time, passSeq int64) (Verified, error) {
	if len(records) == 0 {
		return Verified{Releases: []engine.Release{}, Approvals: []Approval{}}, nil
	}
	rp, err := facts.LatestRP(ctx, tx, org)
	if err != nil {
		return Verified{}, fmt.Errorf("verify releases: load gate.rp_configured: %w", err)
	}

	groups := make([]*releaseGroup, 0, len(records))
	index := make(map[engine.ReleaseAction]int, len(records))
	approvals := make([]Approval, 0, len(records))
	for _, rec := range records {
		action := rec.Action
		digest, err := action.Digest()
		if err != nil {
			return Verified{}, fmt.Errorf("verify releases: action digest: %w", err)
		}
		if rec.At.IsZero() {
			return Verified{}, fmt.Errorf("verify releases: release.recorded seq %d has no event time", rec.Seq)
		}
		gi, ok := index[action]
		if !ok {
			gi = len(groups)
			index[action] = gi
			groups = append(groups, &releaseGroup{action: action})
		}
		var countedAt int64
		if rec.Seq < passSeq {
			countedAt = passSeq
		}
		keep := countedAt != 0 || now.Unix() <= action.Expires
		groups[gi].keep = groups[gi].keep || keep
		for i, raw := range rec.Assertions {
			decoded, err := facts.DecodeReleaseAssertion(raw)
			if err != nil {
				return Verified{}, fmt.Errorf("verify releases: seq %d assertion %d: %w", rec.Seq, i, err)
			}
			sig, err := verifyAssertion(ctx, tx, org, rp, signedAssertion{
				assertion: decoded, purpose: facts.PurposeRelease, action: decisionID,
				nonce: action.Nonce, digest: digest, signedAt: rec.At, countedAt: countedAt,
			})
			if err != nil {
				return Verified{}, fmt.Errorf("verify releases: seq %d assertion %d: %w", rec.Seq, i, err)
			}
			if keep {
				groups[gi].sigs = append(groups[gi].sigs, sig)
			}
			approvals = append(approvals, Approval{
				PersonID:     sig.Person,
				CredentialID: sig.Credential,
				SignedAt:     rec.At.UTC(),
				Seq:          rec.Seq,
				Action:       action,
			})
		}
	}
	out := make([]engine.Release, 0, len(groups))
	for _, g := range groups {
		if !g.keep {
			continue
		}
		out = append(out, engine.Release{Action: g.action, Signatures: g.sigs})
	}
	return Verified{Releases: out, Approvals: approvals}, nil
}

// signedAssertion is one stored assertion and what it must have signed.
// purpose, action and nonce name its single credential.asserted entry. seq is
// set only for a deny: it is the deny.recorded event, and the key and person
// facts are then judged as they were at that event. countedAt is set only for a
// release that a recorded pass already counted: it is the seq of that pass, and
// the key and GitHub link are judged as they were then.
type signedAssertion struct {
	assertion facts.ReleaseAssertion
	purpose   string
	action    string
	nonce     string
	digest    [32]byte
	signedAt  time.Time
	seq       int64
	countedAt int64
}

func verifyAssertion(ctx context.Context, tx pgx.Tx, org string, rp facts.GateRPConfigured, in signedAssertion) (engine.Signature, error) {
	state, err := facts.LoadCredentialState(ctx, tx, org, in.assertion.CredentialID)
	if err != nil {
		return engine.Signature{}, fmt.Errorf("load credential state: %w", err)
	}
	return verifyAssertionWith(ctx, tx, org, rp, state, in)
}

// verifyAssertionWith is verifyAssertion with the state of the assertion's
// credential already loaded in tx.
func verifyAssertionWith(ctx context.Context, tx pgx.Tx, org string, rp facts.GateRPConfigured, state facts.CredentialState, in signedAssertion) (engine.Signature, error) {
	decoded := in.assertion
	credID, err := facts.DecodeCanonicalBase64URL(decoded.CredentialID, 1, 1023)
	if err != nil {
		return engine.Signature{}, fmt.Errorf("credential_id %w", err)
	}
	if state.Enrolled.CredentialID != decoded.CredentialID {
		return engine.Signature{}, errors.New("credential state is for another credential")
	}
	if in.seq == 0 && state.Revoked && (in.countedAt == 0 || state.RevokedSeq < in.countedAt) {
		return engine.Signature{}, ErrKeyRevoked
	}
	if in.seq != 0 && state.Revoked && state.RevokedSeq <= in.seq {
		return engine.Signature{}, fmt.Errorf("credential was revoked before signing")
	}
	enrolled := state.Enrolled
	if _, err := facts.LatestPersonAdded(ctx, tx, org, enrolled.PersonID); err != nil {
		return engine.Signature{}, fmt.Errorf("load person: %w", err)
	}
	// The GitHub link feeds the initiator rule, which a deny does not have.
	var link facts.PersonGitHubLinked
	if in.seq == 0 {
		before := int64(math.MaxInt64)
		if in.countedAt != 0 {
			before = in.countedAt
		}
		if link, err = facts.PersonLinkBefore(ctx, tx, org, enrolled.PersonID, before); err != nil {
			return engine.Signature{}, fmt.Errorf("load person link: %w", err)
		}
	} else {
		removed, err := facts.PersonRemovedBefore(ctx, tx, org, enrolled.PersonID, in.seq)
		if err != nil {
			return engine.Signature{}, err
		}
		if removed {
			return engine.Signature{}, fmt.Errorf("person was removed before signing")
		}
	}
	publicKey, err := facts.DecodeCanonicalBase64URL(enrolled.PublicKey, 1, 1024)
	if err != nil {
		return engine.Signature{}, fmt.Errorf("public_key %w", err)
	}

	// Find the single credential.asserted timeline entry for this action and
	// credential. The counter baseline is the last accepted counter before that
	// entry; regressions are not in state.Assertions and never change it.
	var matches int
	var baseline uint32
	var match facts.CredentialAssertedEvent
	prev := uint32(0)
	for _, entry := range state.Assertions {
		p := entry.Payload
		if p.Nonce == in.nonce && p.Purpose == in.purpose && p.Action == in.action {
			matches++
			if matches == 1 {
				baseline = prev
				match = entry
			}
		}
		prev = uint32(p.SignCount)
	}
	if matches == 0 {
		return engine.Signature{}, fmt.Errorf("no matching credential.asserted entry for nonce and action")
	}
	if matches > 1 {
		return engine.Signature{}, fmt.Errorf("more than one credential.asserted entry matches nonce and action")
	}
	if in.seq != 0 && match.Seq >= in.seq {
		return engine.Signature{}, fmt.Errorf("credential.asserted entry is not before the event it belongs to")
	}

	authData, err := facts.DecodeCanonicalBase64URL(decoded.AuthenticatorData, 1, 4096)
	if err != nil {
		return engine.Signature{}, fmt.Errorf("authenticator_data %w", err)
	}
	clientData, err := facts.DecodeCanonicalBase64URL(decoded.ClientDataJSON, 1, 8192)
	if err != nil {
		return engine.Signature{}, fmt.Errorf("client_data_json %w", err)
	}
	signatureBytes, err := facts.DecodeCanonicalBase64URL(decoded.Signature, 1, 1024)
	if err != nil {
		return engine.Signature{}, fmt.Errorf("signature %w", err)
	}
	var userHandle []byte
	if decoded.UserHandle != "" {
		userHandle, err = facts.DecodeCanonicalBase64URL(decoded.UserHandle, 1, 1024)
		if err != nil {
			return engine.Signature{}, fmt.Errorf("user_handle %w", err)
		}
	}

	cred := webauthn.Credential{
		ID:             credID,
		Alg:            webauthn.ES256,
		PublicKey:      publicKey,
		BackupEligible: enrolled.BackupEligible,
		SignCount:      baseline,
	}
	expect := webauthn.Expect{
		RPID:      rp.RPID,
		Origin:    rp.Origin,
		Challenge: in.digest,
	}
	assertion := webauthn.Assertion{
		CredentialID:      credID,
		AuthenticatorData: authData,
		ClientDataJSON:    clientData,
		Signature:         signatureBytes,
		UserHandle:        userHandle,
	}
	res, err := webauthn.VerifyAssertion(cred, expect, assertion)
	if err != nil {
		return engine.Signature{}, fmt.Errorf("assertion verification: %w", err)
	}
	if int64(res.SignCount) != match.Payload.SignCount {
		return engine.Signature{}, fmt.Errorf("assertion sign_count %d does not match credential.asserted sign_count %d", res.SignCount, match.Payload.SignCount)
	}
	if match.Payload.PersonID != enrolled.PersonID {
		return engine.Signature{}, fmt.Errorf("credential.asserted person does not match enrollment")
	}

	return engine.Signature{
		Person:         enrolled.PersonID,
		GitHubID:       link.GitHubID,
		Credential:     enrolled.CredentialID,
		Digest:         in.digest,
		UserVerified:   res.UserVerified,
		BackupEligible: res.BackupEligible,
		AAGUID:         enrolled.AAGUID,
		UsableAfter:    enrolled.UsableAfter,
		SignedAt:       in.signedAt.Unix(),
	}, nil
}
