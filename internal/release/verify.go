package release

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/webauthn"
)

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
		for i, raw := range rec.Assertions {
			sig, err := verifyAssertion(ctx, tx, org, decisionID, rp, action, digest, rec.At, raw)
			if err != nil {
				return Verified{}, fmt.Errorf("verify releases: seq %d assertion %d: %w", rec.Seq, i, err)
			}
			groups[gi].sigs = append(groups[gi].sigs, sig)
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
	nowUnix := now.Unix()
	for _, g := range groups {
		if nowUnix > g.action.Expires {
			continue
		}
		out = append(out, engine.Release{Action: g.action, Signatures: g.sigs})
	}
	return Verified{Releases: out, Approvals: approvals}, nil
}

func verifyAssertion(ctx context.Context, tx pgx.Tx, org, decisionID string, rp facts.GateRPConfigured, action engine.ReleaseAction, digest [32]byte, signedAt time.Time, raw []byte) (engine.Signature, error) {
	decoded, err := facts.DecodeReleaseAssertion(raw)
	if err != nil {
		return engine.Signature{}, err
	}
	credID, err := facts.DecodeCanonicalBase64URL(decoded.CredentialID, 1, 1023)
	if err != nil {
		return engine.Signature{}, fmt.Errorf("credential_id %w", err)
	}
	state, err := facts.LoadCredentialState(ctx, tx, org, decoded.CredentialID)
	if err != nil {
		return engine.Signature{}, fmt.Errorf("load credential state: %w", err)
	}
	if state.Revoked {
		return engine.Signature{}, fmt.Errorf("credential was revoked before settle")
	}
	enrolled := state.Enrolled
	if _, err := facts.LatestPersonAdded(ctx, tx, org, enrolled.PersonID); err != nil {
		return engine.Signature{}, fmt.Errorf("load person: %w", err)
	}
	link, err := facts.LatestPersonLink(ctx, tx, org, enrolled.PersonID)
	if err != nil {
		return engine.Signature{}, fmt.Errorf("load person link: %w", err)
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
		if p.Nonce == action.Nonce && p.Purpose == facts.PurposeRelease && p.Action == decisionID {
			matches++
			if matches == 1 {
				baseline = prev
				match = entry
			}
		}
		prev = uint32(p.SignCount)
	}
	if matches == 0 {
		return engine.Signature{}, fmt.Errorf("no matching credential.asserted entry for nonce and decision")
	}
	if matches > 1 {
		return engine.Signature{}, fmt.Errorf("more than one credential.asserted entry matches nonce and decision")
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
		Challenge: digest,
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
		Digest:         digest,
		UserVerified:   res.UserVerified,
		BackupEligible: res.BackupEligible,
		AAGUID:         enrolled.AAGUID,
		UsableAfter:    enrolled.UsableAfter,
		SignedAt:       signedAt.Unix(),
	}, nil
}
