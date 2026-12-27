package enroll

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/bulkhead-labs/merge-checkers/internal/store/queries"
)

// InviteInspection is the public result of inspectEnrollInvite. It never
// carries the expected GitHub login, token hash, invite id or person id.
type InviteInspection struct {
	Kind      string
	Org       string
	ExpiresAt time.Time
}

// SetupRequired reports whether the installation still needs its first key.
// It is true before the first run and while no credential exists, and false
// once any credential has ever been enrolled (even if later revoked). It
// reveals no org name and nothing about whether a setup code is open.
func (s *Service) SetupRequired(ctx context.Context) (bool, error) {
	if s == nil || s.pool == nil {
		return false, ErrInternal
	}
	anyCredential, err := queries.New(s.pool).AnyCredentialExists(ctx)
	if err != nil {
		return false, fmt.Errorf("enroll: check setup status: %w", err)
	}
	return !anyCredential, nil
}

// InspectInvite returns the kind, org and expiry for an active enrollment
// invite or setup code without consuming it and without revealing the
// expected GitHub login. Unknown, malformed, used and expired values all
// return ErrInviteUnavailable. A tampered proposal-bound invite fails closed
// with ErrChainInvalid.
func (s *Service) InspectInvite(ctx context.Context, inviteToken string) (InviteInspection, error) {
	if s == nil || s.pool == nil {
		return InviteInspection{}, ErrInternal
	}
	if !validInviteToken(inviteToken) {
		return InviteInspection{}, ErrInviteUnavailable
	}
	at := s.clock()
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return InviteInspection{}, fmt.Errorf("enroll: begin inspect: %w", err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	inv, err := lookupActiveInvite(ctx, tx, inviteToken, at)
	if err != nil {
		return InviteInspection{}, err
	}
	if _, _, err := verifyInviteProposal(ctx, tx, inv); err != nil {
		return InviteInspection{}, err
	}
	if _, _, err := loadPersonFacts(ctx, tx, inv.OrgID, inv.PersonID); err != nil {
		if errors.Is(err, ErrUnauthenticated) || errors.Is(err, ErrChainInvalid) {
			return InviteInspection{}, fmt.Errorf("%w: invite person facts missing or invalid", ErrChainInvalid)
		}
		return InviteInspection{}, err
	}
	kind := ""
	switch inv.Kind {
	case "bootstrap":
		kind = "create_organization"
	case "enroll":
		kind = "join"
	default:
		return InviteInspection{}, fmt.Errorf("%w: unknown invite kind", ErrChainInvalid)
	}
	return InviteInspection{
		Kind:      kind,
		Org:       inv.OrgID,
		ExpiresAt: inv.ExpiresAt.UTC(),
	}, nil
}
