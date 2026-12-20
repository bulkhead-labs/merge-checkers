package signer

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/webauthn"
)

// ReleaseVerifier turns release.recorded facts into engine releases with
// verified signatures. It reads credentials, people, RP configuration and
// assertion timelines from the event log through tx and verifies each
// assertion with internal/webauthn. The signer never reads an engine.Signature
// from an event or a request itself.
type ReleaseVerifier interface {
	VerifyReleases(ctx context.Context, tx pgx.Tx, org, decisionID string, records []facts.ReleaseRecord) ([]engine.Release, error)
}

// WebAuthnVerifier is the signer's ReleaseVerifier: it loads verified key
// facts, refuses revoked, missing, malformed or expired release facts, and
// verifies each WebAuthn assertion over the action digest. Now is the verifier
// clock; nil means time.Now.
type WebAuthnVerifier struct {
	Now func() time.Time
}

func (v WebAuthnVerifier) clock() time.Time {
	if v.Now != nil {
		return v.Now()
	}
	return time.Now()
}

type releaseGroup struct {
	action engine.ReleaseAction
	sigs   []engine.Signature
}

// VerifyReleases verifies every assertion in records inside tx and returns
// one engine.Release per distinct action, in first-seen order. Records with
// equal actions merge into one release so distinct people's approvals combine
// and signatures from different actions never add up. Every verifier or fact
// error fails closed.
func (v WebAuthnVerifier) VerifyReleases(ctx context.Context, tx pgx.Tx, org, decisionID string, records []facts.ReleaseRecord) ([]engine.Release, error) {
	if len(records) == 0 {
		return []engine.Release{}, nil
	}
	rp, err := facts.LatestRP(ctx, tx, org)
	if err != nil {
		return nil, fmt.Errorf("verify releases: load gate.rp_configured: %w", err)
	}

	groups := make([]*releaseGroup, 0, len(records))
	index := make(map[engine.ReleaseAction]int, len(records))
	for _, rec := range records {
		action := rec.Action
		digest, err := action.Digest()
		if err != nil {
			return nil, fmt.Errorf("verify releases: action digest: %w", err)
		}
		if rec.At.IsZero() {
			return nil, fmt.Errorf("verify releases: release.recorded seq %d has no event time", rec.Seq)
		}
		now := v.clock().Unix()
		if now > action.Expires {
			return nil, fmt.Errorf("verify releases: release action expired at %d (now %d)", action.Expires, now)
		}
		gi, ok := index[action]
		if !ok {
			gi = len(groups)
			index[action] = gi
			groups = append(groups, &releaseGroup{action: action})
		}
		for i, raw := range rec.Assertions {
			sig, err := v.verifyAssertion(ctx, tx, org, decisionID, rp, action, digest, rec.At, raw)
			if err != nil {
				return nil, fmt.Errorf("verify releases: seq %d assertion %d: %w", rec.Seq, i, err)
			}
			groups[gi].sigs = append(groups[gi].sigs, sig)
		}
	}
	out := make([]engine.Release, len(groups))
	for i, g := range groups {
		out[i] = engine.Release{Action: g.action, Signatures: g.sigs}
	}
	return out, nil
}

func (v WebAuthnVerifier) verifyAssertion(ctx context.Context, tx pgx.Tx, org, decisionID string, rp facts.GateRPConfigured, action engine.ReleaseAction, digest [32]byte, signedAt time.Time, raw []byte) (engine.Signature, error) {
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
