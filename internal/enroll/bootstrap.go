package enroll

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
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

// BootstrapResult is the one-time setup code and link. The code appears only
// in Code and the link fragment (InviteURL), never in errors or stack files.
type BootstrapResult struct {
	Code      string
	InviteURL string
	InviteID  string
	PersonID  string
	ExpiresAt time.Time
}

// Bootstrap records gate.rp_configured once, adds the first admin person and
// issues a one-time 20-character setup code stored only as its SHA-256 hash.
// Before any key exists, rerunning it closes earlier open setup codes and
// issues a new code for the same first admin (changing the GitHub login until
// the person has linked). Once any key has ever been enrolled, a non-dev
// bootstrap refuses and a dev stack with AllowInitialized is a no-op.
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

	// One gate covers one org. Serialize bootstrap attempts across all orgs
	// before checking configured relying parties so two first runs with
	// different orgs cannot both observe an empty gate and write two orgs
	// (which would break sign-in for everyone). mc_lock_head is per org.
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('mc_gate_bootstrap', 0))`); err != nil {
		return BootstrapResult{}, fmt.Errorf("enroll: lock gate bootstrap: %w", err)
	}
	q := queries.New(tx)
	configuredOrgs, err := q.ListGateRPOrgs(ctx)
	if err != nil {
		return BootstrapResult{}, fmt.Errorf("enroll: list configured orgs: %w", err)
	}
	// Reject an org with surrounding spaces on the first run only: existing
	// proofs keep opening with the shared validOrg check, while a gate that is
	// already configured rejects whitespace variants in checkConfiguredOrg.
	if len(configuredOrgs) == 0 && strings.TrimSpace(opts.Org) != opts.Org {
		return BootstrapResult{}, fmt.Errorf("%w: org must not have surrounding spaces", ErrInvalidParameter)
	}
	if err := checkConfiguredOrg(configuredOrgs, opts.Org); err != nil {
		return BootstrapResult{}, err
	}

	var headSeq int64
	var headHash []byte
	var writer string
	if err := tx.QueryRow(ctx, `SELECT seq, hash, writer FROM public.mc_lock_head($1::text)`, opts.Org).
		Scan(&headSeq, &headHash, &writer); err != nil {
		return BootstrapResult{}, fmt.Errorf("enroll: lock head: %w", err)
	}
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

	// Once any credential has ever been enrolled (even a revoked one) the
	// setup code path is closed. A fully initialized dev stack is a no-op.
	if credCount > 0 {
		if !opts.AllowInitialized {
			return BootstrapResult{}, ErrBootstrapConflict
		}
		if personCount < 1 {
			return BootstrapResult{}, ErrBootstrapPartial
		}
		return BootstrapResult{}, nil
	}

	var personID string
	approvedLogin := opts.GitHubLogin
	if needRP {
		// Fresh install: record RP config and the first admin person below.
	} else if personCount == 0 {
		// A prior run recorded the RP but stopped before adding the first
		// person; resume as long as no invite or person exists.
		if hasPeopleOrCreds || inviteCount > 0 {
			return BootstrapResult{}, ErrBootstrapPartial
		}
	} else {
		if personCount != 1 {
			return BootstrapResult{}, ErrBootstrapPartial
		}
		persons, lerr := q.ListPersonsForOrg(ctx, opts.Org)
		if lerr != nil {
			return BootstrapResult{}, fmt.Errorf("enroll: list persons: %w", lerr)
		}
		if len(persons) != 1 {
			return BootstrapResult{}, ErrBootstrapPartial
		}
		personID = persons[0].PersonID
		record, ferr := facts.LoadPersonRecord(ctx, tx, opts.Org, personID)
		if ferr != nil {
			if errors.Is(ferr, facts.ErrNotFound) {
				return BootstrapResult{}, ErrBootstrapPartial
			}
			return BootstrapResult{}, fmt.Errorf("%w: verify bootstrap person: %v", ErrChainInvalid, ferr)
		}
		if !hasRole(record.Added.Roles, facts.RoleAdmin) {
			return BootstrapResult{}, ErrBootstrapPartial
		}
		if record.Link != nil {
			if !equalLoginFold(record.Link.GitHubLogin, opts.GitHubLogin) {
				return BootstrapResult{}, fmt.Errorf("%w: github_login does not match the linked GitHub account", ErrBootstrapConflict)
			}
			approvedLogin = record.Link.GitHubLogin
		}
	}

	// A fresh or RP-only install adds the first admin person.
	if personID == "" {
		writerLog := newFullLog(at)
		kw := keys.NewWriter(writerLog)
		if needRP {
			if _, err := kw.ConfigureRP(ctx, tx, opts.Org, opts.Actor, opts.RPID, opts.Origin); err != nil {
				return BootstrapResult{}, fmt.Errorf("enroll: configure RP: %w", err)
			}
		}
		pid, err := keys.NewPersonID()
		if err != nil {
			return BootstrapResult{}, err
		}
		if _, err := kw.AddPerson(ctx, tx, opts.Org, opts.Actor, pid, []string{facts.RoleAdmin}); err != nil {
			return BootstrapResult{}, fmt.Errorf("enroll: add bootstrap person: %w", err)
		}
		personID = pid
	}

	// Close any earlier open setup code for this org before issuing a new
	// one. No event is written when issuing a replacement setup code.
	if err := q.CloseOpenBootstrapInvites(ctx, queries.CloseOpenBootstrapInvitesParams{
		OrgID:      opts.Org,
		ConsumedAt: pgtype.Timestamptz{Time: at, Valid: true},
	}); err != nil {
		return BootstrapResult{}, fmt.Errorf("enroll: close open setup codes: %w", err)
	}

	code, err := GenerateSetupCode()
	if err != nil {
		return BootstrapResult{}, err
	}
	inviteID, err := newInviteID()
	if err != nil {
		return BootstrapResult{}, err
	}
	hash := hashInviteToken(code)
	if err := q.InsertEnrollInvite(ctx, queries.InsertEnrollInviteParams{
		OrgID:               opts.Org,
		InviteID:            inviteID,
		TokenHash:           hash[:],
		Kind:                "bootstrap",
		PersonID:            personID,
		ApprovedGithubLogin: approvedLogin,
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
		Code:      FormatSetupCode(code),
		InviteURL: SetupCodeURL(opts.Origin, code),
		InviteID:  inviteID,
		PersonID:  personID,
		ExpiresAt: expiresAt.UTC(),
	}, nil
}

// normalizeOrgSlug normalizes an org id for case/whitespace comparison. Org
// ids are URLs and GitHub logins, so a case-only variant is never a distinct
// gate; bootstrap refuses it instead of writing a second configured org.
func normalizeOrgSlug(org string) string {
	return strings.ToLower(strings.TrimSpace(org))
}

// checkConfiguredOrg refuses a bootstrap for any org other than the one
// already configured for this gate. Before the first run configuredOrgs is
// empty and any org may claim the gate. A case or whitespace variant of the
// configured org is refused too: accepting it as a new org id would create a
// second gate.rp row and break sign-in.
func checkConfiguredOrg(configuredOrgs []string, requested string) error {
	for _, org := range configuredOrgs {
		if org != requested {
			if normalizeOrgSlug(org) == normalizeOrgSlug(requested) {
				return fmt.Errorf("%w: gate is configured for org %q, which differs from --org %q only by case or surrounding spaces", ErrBootstrapConflict, org, requested)
			}
			return fmt.Errorf("%w: gate is configured for org %q, not %q", ErrBootstrapConflict, org, requested)
		}
	}
	return nil
}
