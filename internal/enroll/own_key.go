package enroll

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
	"github.com/bulkhead-labs/merge-checkers/internal/proposals"
	"github.com/bulkhead-labs/merge-checkers/internal/store/queries"
)

// KeyAddAction is what a person signs with a key they already have to confirm
// that one new key may be added to their own account, from this session, under
// one applied key.enroll proposal. Its digest is sha256(JCS(action)).
type KeyAddAction struct {
	Action     string `json:"action"`
	Org        string `json:"org"`
	PersonID   string `json:"person_id"`
	ProposalID string `json:"proposal_id"`
	SessionID  string `json:"session_id"`
	Nonce      string `json:"nonce"`
	Expires    int64  `json:"expires"`
}

// Digest returns sha256(JCS(a)), or an error when a field is missing.
func (a KeyAddAction) Digest() ([32]byte, error) {
	if a.Action != "key.add" || a.Org == "" || a.PersonID == "" || a.ProposalID == "" ||
		a.SessionID == "" || a.Nonce == "" || a.Expires <= 0 {
		return [32]byte{}, errors.New("enroll: invalid key.add action")
	}
	return digestJCS(a)
}

// Display renders the plain confirmation text for the action.
func (a KeyAddAction) Display() string {
	var b strings.Builder
	b.WriteString("Add one new key to your own account.\n\n")
	fmt.Fprintf(&b, "action: %s\n", proposals.QuoteDisplay(a.Action))
	fmt.Fprintf(&b, "org: %s\n", proposals.QuoteDisplay(a.Org))
	fmt.Fprintf(&b, "person_id: %s\n", proposals.QuoteDisplay(a.PersonID))
	fmt.Fprintf(&b, "proposal_id: %s\n", proposals.QuoteDisplay(a.ProposalID))
	fmt.Fprintf(&b, "session_id: %s\n", proposals.QuoteDisplay(a.SessionID))
	fmt.Fprintf(&b, "expires: %s\n", time.Unix(a.Expires, 0).UTC().Format(time.RFC3339))
	fmt.Fprintf(&b, "nonce: %s\n", proposals.QuoteDisplay(a.Nonce))
	return b.String()
}

// OwnKeyOptions returns the creation options for a linked person's next key and
// the fresh registration challenge inside them. It writes nothing: the caller
// keeps the challenge and never logs it.
func OwnKeyOptions(ctx context.Context, tx pgx.Tx, org, personID string) (apigen.WebAuthnCreationOptions, []byte, error) {
	_, link, err := loadPersonFacts(ctx, tx, org, personID)
	if err != nil {
		return apigen.WebAuthnCreationOptions{}, nil, err
	}
	if link == nil {
		return apigen.WebAuthnCreationOptions{}, nil, fmt.Errorf("%w: person has not linked GitHub", ErrForbidden)
	}
	rp, err := loadRP(ctx, tx, org)
	if err != nil {
		return apigen.WebAuthnCreationOptions{}, nil, err
	}
	attestation, err := creationAttestation(ctx, tx, org)
	if err != nil {
		return apigen.WebAuthnCreationOptions{}, nil, err
	}
	challenge, err := newChallenge()
	if err != nil {
		return apigen.WebAuthnCreationOptions{}, nil, err
	}
	options, err := creationOptions(ctx, tx, org, personID, link, rp, attestation, challenge)
	if err != nil {
		return apigen.WebAuthnCreationOptions{}, nil, err
	}
	return options, challenge, nil
}

// OwnKeyRegistration is one registration by a signed-in person for themself.
type OwnKeyRegistration struct {
	Org        string
	PersonID   string
	ProposalID string
	Challenge  []byte
	At         time.Time
	// Input is the browser's answer. Its invite token, challenge id and proof
	// cookie are not used here.
	Input RegisterInput
}

// RegisterOwnKeyTx verifies the registration against req.Challenge, uses up
// the approval in req.ProposalID and enrolls the key under the current rules,
// all inside the caller's transaction. A used approval is ErrInvalidState.
//
// The caller must hold the org head lock in tx and must have proven after
// taking it that the session is still valid, that the person confirmed with a
// key they have, and that the applied key.enroll proposal names them. It
// commits on success and rolls back on error.
func (s *Service) RegisterOwnKeyTx(ctx context.Context, tx pgx.Tx, req OwnKeyRegistration) (apigen.EnrollRegisterResponse, error) {
	if req.ProposalID == "" || len(req.Challenge) != 32 {
		return apigen.EnrollRegisterResponse{}, ErrInternal
	}
	credID, err := registrationCredentialID(req.Input)
	if err != nil {
		return apigen.EnrollRegisterResponse{}, err
	}
	added, link, err := loadPersonFacts(ctx, tx, req.Org, req.PersonID)
	if err != nil {
		return apigen.EnrollRegisterResponse{}, err
	}
	if link == nil {
		return apigen.EnrollRegisterResponse{}, fmt.Errorf("%w: person has not linked GitHub", ErrForbidden)
	}
	rp, err := loadRP(ctx, tx, req.Org)
	if err != nil {
		return apigen.EnrollRegisterResponse{}, err
	}
	verified, err := verifyRegistration(rp, req.PersonID, link.GitHubLogin, req.Challenge, credID, req.Input)
	if err != nil {
		return apigen.EnrollRegisterResponse{}, err
	}
	// One approval gives one key or one link. A consumed invite row marks the
	// approval as used, so the same unique index guards both; its token is
	// dropped here and was never shown to anyone.
	mark, err := MintInviteTx(ctx, tx, MintInviteRequest{
		Org:                 req.Org,
		PersonID:            req.PersonID,
		ApprovedGitHubLogin: link.GitHubLogin,
		ProposalID:          req.ProposalID,
		Actor:               req.PersonID,
		Now:                 req.At,
	})
	if err != nil {
		return apigen.EnrollRegisterResponse{}, err
	}
	used, err := queries.New(tx).ConsumeEnrollInvite(ctx, queries.ConsumeEnrollInviteParams{
		OrgID:      req.Org,
		InviteID:   mark.InviteID,
		ConsumedAt: pgtype.Timestamptz{Time: req.At, Valid: true},
	})
	if err != nil {
		return apigen.EnrollRegisterResponse{}, fmt.Errorf("enroll: use up approval: %w", err)
	}
	if used != 1 {
		return apigen.EnrollRegisterResponse{}, fmt.Errorf("%w: approval was not used up", ErrInternal)
	}
	usableAfter, first, err := s.enrollKeyTx(ctx, tx, newFullLog(req.At), req.At, req.Org, req.PersonID, req.Input.CredentialID, verified)
	if err != nil {
		return apigen.EnrollRegisterResponse{}, err
	}
	if first {
		// The person confirmed with a key, so the org has one. The first key's
		// rules (no wait, policy seeding) must never apply here.
		return apigen.EnrollRegisterResponse{}, fmt.Errorf("%w: a first key can't be added this way", ErrInternal)
	}
	return registerResponse(req.PersonID, added, link, req.Input.CredentialID, verified, req.At, usableAfter), nil
}
