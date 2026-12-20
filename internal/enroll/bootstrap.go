package enroll

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/keys"
	"github.com/bulkhead-labs/merge-checkers/internal/store/queries"
)

// BootstrapOptions configures first-key bootstrap. mc init keys and mc dev
// both call Bootstrap with the same core behavior; mc dev sets
// AllowInitialized so a fully initialized stack is a no-op on restart.
type BootstrapOptions struct {
	Org              string
	Actor            string
	GitHubLogin      string
	RPID             string
	Origin           string
	Now              func() time.Time
	InviteTTL        time.Duration
	AllowInitialized bool
}

// BootstrapResult is the one-time bootstrap invite. The token appears only in
// InviteURL (fragment), never in fields or errors.
type BootstrapResult struct {
	InviteURL string
	InviteID  string
	PersonID  string
	ExpiresAt time.Time
}

// Bootstrap records gate.rp_configured once, adds the first admin person and
// issues a one-time bootstrap invite. It refuses a different RP config, an
// existing person/credential (unless AllowInitialized sees a complete dev
// stack), and any partial state.
func Bootstrap(ctx context.Context, pool *pgxpool.Pool, opts BootstrapOptions) (BootstrapResult, error) {
	if pool == nil {
		return BootstrapResult{}, errors.New("enroll: database pool is required")
	}
	if !validOrg(opts.Org) {
		return BootstrapResult{}, fmt.Errorf("%w: org is required", ErrInvalidParameter)
	}
	if opts.Actor == "" {
		opts.Actor = "init"
	}
	if err := facts.ValidateGitHubLogin(opts.GitHubLogin); err != nil {
		return BootstrapResult{}, fmt.Errorf("%w: github_login: %v", ErrInvalidParameter, err)
	}
	if err := facts.ValidateOrigin(opts.RPID, opts.Origin); err != nil {
		return BootstrapResult{}, fmt.Errorf("%w: relying party: %v", ErrInvalidParameter, err)
	}
	now := time.Now
	if opts.Now != nil {
		now = opts.Now
	}
	ttl := opts.InviteTTL
	if ttl <= 0 {
		ttl = DefaultInviteTTL
	}
	at := now().UTC().Truncate(time.Microsecond)
	expiresAt := at.Add(ttl)

	tx, err := pool.Begin(ctx)
	if err != nil {
		return BootstrapResult{}, fmt.Errorf("enroll: begin bootstrap: %w", err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()

	var headSeq int64
	var headHash []byte
	var writer string
	if err := tx.QueryRow(ctx, `SELECT seq, hash, writer FROM public.mc_lock_head($1::text)`, opts.Org).
		Scan(&headSeq, &headHash, &writer); err != nil {
		return BootstrapResult{}, fmt.Errorf("enroll: lock head: %w", err)
	}
	q := queries.New(tx)
	hasPeopleOrCreds, err := q.OrgHasPeopleOrCredentials(ctx, opts.Org)
	if err != nil {
		return BootstrapResult{}, fmt.Errorf("enroll: check existing people: %w", err)
	}
	personCount, err := q.CountPersonsForOrg(ctx, opts.Org)
	if err != nil {
		return BootstrapResult{}, fmt.Errorf("enroll: count persons: %w", err)
	}
	inviteCount, err := q.CountEnrollInvitesForOrg(ctx, opts.Org)
	if err != nil {
		return BootstrapResult{}, fmt.Errorf("enroll: count invites: %w", err)
	}
	credCount, err := q.CountCredentialsForOrg(ctx, opts.Org)
	if err != nil {
		return BootstrapResult{}, fmt.Errorf("enroll: count credentials: %w", err)
	}

	needRP := true
	rp, err := q.GetGateRP(ctx, opts.Org)
	switch {
	case err == nil:
		if rp.RpID != opts.RPID || rp.Origin != opts.Origin {
			return BootstrapResult{}, ErrBootstrapConflict
		}
		needRP = false
		if hasPeopleOrCreds {
			if !opts.AllowInitialized {
				return BootstrapResult{}, ErrBootstrapConflict
			}
			if personCount < 1 || (inviteCount == 0 && credCount == 0) {
				return BootstrapResult{}, ErrBootstrapPartial
			}
			return BootstrapResult{}, nil
		}
		if inviteCount > 0 {
			return BootstrapResult{}, ErrBootstrapPartial
		}
	case errors.Is(err, pgx.ErrNoRows):
		if hasPeopleOrCreds || inviteCount > 0 {
			if opts.AllowInitialized {
				return BootstrapResult{}, ErrBootstrapPartial
			}
			return BootstrapResult{}, ErrBootstrapConflict
		}
	default:
		return BootstrapResult{}, fmt.Errorf("enroll: check gate.rp_configured: %w", err)
	}

	writerLog := newFullLog(at)
	kw := keys.NewWriter(writerLog)
	if needRP {
		if _, err := kw.ConfigureRP(ctx, tx, opts.Org, opts.Actor, opts.RPID, opts.Origin); err != nil {
			return BootstrapResult{}, fmt.Errorf("enroll: configure RP: %w", err)
		}
	}
	personID, err := keys.NewPersonID()
	if err != nil {
		return BootstrapResult{}, err
	}
	if _, err := kw.AddPerson(ctx, tx, opts.Org, opts.Actor, personID, []string{facts.RoleAdmin}); err != nil {
		return BootstrapResult{}, fmt.Errorf("enroll: add bootstrap person: %w", err)
	}
	token, err := newInviteToken()
	if err != nil {
		return BootstrapResult{}, err
	}
	inviteID, err := newInviteID()
	if err != nil {
		return BootstrapResult{}, err
	}
	hash := hashInviteToken(token)
	if err := q.InsertEnrollInvite(ctx, queries.InsertEnrollInviteParams{
		OrgID:               opts.Org,
		InviteID:            inviteID,
		TokenHash:           hash[:],
		Kind:                "bootstrap",
		PersonID:            personID,
		ApprovedGithubLogin: opts.GitHubLogin,
		ExpiresAt:           expiresAt,
		CreatedAt:           at,
		CreatedBy:           opts.Actor,
	}); err != nil {
		return BootstrapResult{}, fmt.Errorf("enroll: insert bootstrap invite: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return BootstrapResult{}, fmt.Errorf("enroll: commit bootstrap: %w", err)
	}
	return BootstrapResult{
		InviteURL: inviteURL(opts.Origin, token),
		InviteID:  inviteID,
		PersonID:  personID,
		ExpiresAt: expiresAt.UTC(),
	}, nil
}
