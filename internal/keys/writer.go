package keys

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/store/queries"
)

// Writer builds and appends key events with their preconditions checked under
// the org head lock. Projectors enforce the same invariants again in the same
// transaction.
type Writer struct {
	Log *events.Log
}

// NewWriter returns a Writer appending through log. A nil log gets keys.NewLog.
func NewWriter(log *events.Log) *Writer {
	if log == nil {
		log = NewLog()
	}
	return &Writer{Log: log}
}

func (w *Writer) eventLog() *events.Log {
	if w == nil || w.Log == nil {
		return NewLog()
	}
	return w.Log
}

func (w *Writer) now() time.Time {
	l := w.eventLog()
	if l.Clock != nil {
		return l.Clock().UTC().Truncate(time.Microsecond)
	}
	return time.Now().UTC().Truncate(time.Microsecond)
}

// lockHead locks the org's event head row for the rest of tx so the
// precondition reads serialize with other appenders.
func lockHead(ctx context.Context, tx pgx.Tx, org string) error {
	var seq int64
	var hash []byte
	var writer string
	if err := tx.QueryRow(ctx,
		`SELECT seq, hash, writer FROM public.mc_lock_head($1::text)`, org,
	).Scan(&seq, &hash, &writer); err != nil {
		return fmt.Errorf("keys: lock head for org: %w", err)
	}
	return nil
}

func (w *Writer) appendOne(ctx context.Context, tx pgx.Tx, org string, draft events.Draft) (events.Event, error) {
	evs, err := w.eventLog().Append(ctx, tx, org, draft)
	if err != nil {
		return events.Event{}, err
	}
	if len(evs) != 1 {
		return events.Event{}, fmt.Errorf("keys: appended %d events, want 1", len(evs))
	}
	return evs[0], nil
}

// ConfigureRP appends gate.rp_configured once per org, before any person or
// credential exists.
func (w *Writer) ConfigureRP(ctx context.Context, tx pgx.Tx, org, actor, rpID, origin string) (events.Event, error) {
	draft, err := DraftGateRPConfigured(actor, rpID, origin)
	if err != nil {
		return events.Event{}, err
	}
	if err := lockHead(ctx, tx, org); err != nil {
		return events.Event{}, err
	}
	q := queries.New(tx)
	has, err := q.OrgHasPeopleOrCredentials(ctx, org)
	if err != nil {
		return events.Event{}, fmt.Errorf("keys: check existing people: %w", err)
	}
	if has {
		return events.Event{}, errors.New("keys: gate.rp_configured refused: a person or credential already exists for the org")
	}
	if _, err := q.GetGateRP(ctx, org); err == nil {
		return events.Event{}, errors.New("keys: gate.rp_configured already exists for the org")
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return events.Event{}, fmt.Errorf("keys: check existing gate.rp_configured: %w", err)
	}
	draft.At = w.now()
	return w.appendOne(ctx, tx, org, draft)
}

// AddPerson appends person.added for a fresh person id.
func (w *Writer) AddPerson(ctx context.Context, tx pgx.Tx, org, actor, personID string, roles []string) (events.Event, error) {
	draft, err := DraftPersonAdded(actor, personID, roles)
	if err != nil {
		return events.Event{}, err
	}
	if err := lockHead(ctx, tx, org); err != nil {
		return events.Event{}, err
	}
	q := queries.New(tx)
	if _, err := q.GetPerson(ctx, queries.GetPersonParams{OrgID: org, PersonID: personID}); err == nil {
		return events.Event{}, errors.New("keys: person.added refused: person already exists")
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return events.Event{}, fmt.Errorf("keys: check existing person: %w", err)
	}
	draft.At = w.now()
	return w.appendOne(ctx, tx, org, draft)
}

// LinkGitHub appends person.github_linked for an existing, unlinked person.
func (w *Writer) LinkGitHub(ctx context.Context, tx pgx.Tx, org, actor, personID, login string, githubID int64) (events.Event, error) {
	draft, err := DraftPersonGitHubLinked(actor, personID, login, githubID)
	if err != nil {
		return events.Event{}, err
	}
	if err := lockHead(ctx, tx, org); err != nil {
		return events.Event{}, err
	}
	q := queries.New(tx)
	person, err := q.GetPerson(ctx, queries.GetPersonParams{OrgID: org, PersonID: personID})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return events.Event{}, errors.New("keys: person.github_linked refused: person does not exist")
		}
		return events.Event{}, fmt.Errorf("keys: load person: %w", err)
	}
	if person.LinkedSeq.Valid {
		return events.Event{}, errors.New("keys: person.github_linked refused: person is already linked")
	}
	if err := checkLinkUnique(ctx, tx, org, login, githubID); err != nil {
		return events.Event{}, err
	}
	draft.At = w.now()
	return w.appendOne(ctx, tx, org, draft)
}

func checkLinkUnique(ctx context.Context, tx pgx.Tx, org, login string, githubID int64) error {
	var loginUsed, idUsed bool
	if err := tx.QueryRow(ctx,
		`SELECT EXISTS (SELECT 1 FROM public.persons WHERE org_id = $1 AND lower(github_login) = lower($2) AND removed_seq IS NULL)`,
		org, login,
	).Scan(&loginUsed); err != nil {
		return fmt.Errorf("keys: check github_login: %w", err)
	}
	if loginUsed {
		return errors.New("keys: person.github_linked refused: github_login already linked")
	}
	if err := tx.QueryRow(ctx,
		`SELECT EXISTS (SELECT 1 FROM public.persons WHERE org_id = $1 AND github_id = $2 AND removed_seq IS NULL)`,
		org, githubID,
	).Scan(&idUsed); err != nil {
		return fmt.Errorf("keys: check github_id: %w", err)
	}
	if idUsed {
		return errors.New("keys: person.github_linked refused: github_id already linked")
	}
	return nil
}

// EnrollCredential appends credential.enrolled for an existing person after
// gate.rp_configured and with a fresh credential id.
func (w *Writer) EnrollCredential(ctx context.Context, tx pgx.Tx, org, actor string, p facts.CredentialEnrolled) (events.Event, error) {
	draft, err := DraftCredentialEnrolled(actor, p)
	if err != nil {
		return events.Event{}, err
	}
	if err := lockHead(ctx, tx, org); err != nil {
		return events.Event{}, err
	}
	q := queries.New(tx)
	if _, err := q.GetGateRP(ctx, org); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return events.Event{}, errors.New("keys: credential.enrolled refused: gate.rp_configured is missing for the org")
		}
		return events.Event{}, fmt.Errorf("keys: load gate.rp_configured: %w", err)
	}
	if _, err := q.GetPerson(ctx, queries.GetPersonParams{OrgID: org, PersonID: p.PersonID}); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return events.Event{}, errors.New("keys: credential.enrolled refused: person does not exist")
		}
		return events.Event{}, fmt.Errorf("keys: load person: %w", err)
	}
	if _, err := q.GetCredential(ctx, queries.GetCredentialParams{OrgID: org, CredentialID: p.CredentialID}); err == nil {
		return events.Event{}, errors.New("keys: credential.enrolled refused: credential already exists")
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return events.Event{}, fmt.Errorf("keys: check existing credential: %w", err)
	}
	draft.At = w.now()
	return w.appendOne(ctx, tx, org, draft)
}

// RevokeCredential appends credential.revoked for an existing, not-yet-revoked
// credential.
func (w *Writer) RevokeCredential(ctx context.Context, tx pgx.Tx, org, actor, credentialID string) (events.Event, error) {
	draft, err := DraftCredentialRevoked(actor, credentialID)
	if err != nil {
		return events.Event{}, err
	}
	if err := lockHead(ctx, tx, org); err != nil {
		return events.Event{}, err
	}
	cred, err := queries.New(tx).GetCredential(ctx, queries.GetCredentialParams{OrgID: org, CredentialID: credentialID})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return events.Event{}, errors.New("keys: credential.revoked refused: credential does not exist")
		}
		return events.Event{}, fmt.Errorf("keys: load credential: %w", err)
	}
	if cred.RevokedAt.Valid || cred.RevokedSeq.Valid {
		return events.Event{}, errors.New("keys: credential.revoked refused: credential is already revoked")
	}
	draft.At = w.now()
	return w.appendOne(ctx, tx, org, draft)
}

// RecordAssertion appends credential.asserted once for an accepted assertion
// on an existing, non-revoked credential whose person matches, nonce is fresh
// for the credential and sign_count satisfies the counter rule.
func (w *Writer) RecordAssertion(ctx context.Context, tx pgx.Tx, org, actor string, p facts.CredentialAsserted) (events.Event, error) {
	draft, err := DraftCredentialAsserted(actor, p)
	if err != nil {
		return events.Event{}, err
	}
	if err := lockHead(ctx, tx, org); err != nil {
		return events.Event{}, err
	}
	q := queries.New(tx)
	cred, err := q.GetCredential(ctx, queries.GetCredentialParams{OrgID: org, CredentialID: p.CredentialID})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return events.Event{}, errors.New("keys: credential.asserted refused: credential does not exist")
		}
		return events.Event{}, fmt.Errorf("keys: load credential: %w", err)
	}
	if cred.RevokedAt.Valid || cred.RevokedSeq.Valid {
		return events.Event{}, errors.New("keys: credential.asserted refused: credential is revoked")
	}
	if cred.PersonID != p.PersonID {
		return events.Event{}, errors.New("keys: credential.asserted refused: person_id does not match the credential")
	}
	if !facts.CounterAccepted(uint32(cred.SignCount), uint32(p.SignCount)) {
		return events.Event{}, errors.New("keys: credential.asserted refused: sign_count does not satisfy the counter rule")
	}
	used, err := q.NonceUseExists(ctx, queries.NonceUseExistsParams{OrgID: org, CredentialID: p.CredentialID, Nonce: p.Nonce})
	if err != nil {
		return events.Event{}, fmt.Errorf("keys: check nonce: %w", err)
	}
	if used {
		return events.Event{}, errors.New("keys: credential.asserted refused: nonce already used for this credential")
	}
	draft.At = w.now()
	return w.appendOne(ctx, tx, org, draft)
}

// RecordCounterRegression appends credential.counter_regression for an
// existing credential whose person matches and whose stored sign counter is
// the projected value. It never changes the sign counter or nonce uses.
func (w *Writer) RecordCounterRegression(ctx context.Context, tx pgx.Tx, org, actor string, p facts.CredentialCounterRegression) (events.Event, error) {
	draft, err := DraftCredentialCounterRegression(actor, p)
	if err != nil {
		return events.Event{}, err
	}
	if err := lockHead(ctx, tx, org); err != nil {
		return events.Event{}, err
	}
	cred, err := queries.New(tx).GetCredential(ctx, queries.GetCredentialParams{OrgID: org, CredentialID: p.CredentialID})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return events.Event{}, errors.New("keys: credential.counter_regression refused: credential does not exist")
		}
		return events.Event{}, fmt.Errorf("keys: load credential: %w", err)
	}
	if cred.PersonID != p.PersonID {
		return events.Event{}, errors.New("keys: credential.counter_regression refused: person_id does not match the credential")
	}
	if p.StoredSignCount != cred.SignCount {
		return events.Event{}, errors.New("keys: credential.counter_regression refused: stored_sign_count does not match the projected sign_count")
	}
	draft.At = w.now()
	return w.appendOne(ctx, tx, org, draft)
}

// StartSession appends session.started for an existing person and
// non-revoked credential belonging to that person, with an unexpired expiry and
// a fresh token hash and session id.
func (w *Writer) StartSession(ctx context.Context, tx pgx.Tx, org, actor string, p facts.SessionStarted) (events.Event, error) {
	draft, err := DraftSessionStarted(actor, p)
	if err != nil {
		return events.Event{}, err
	}
	if err := lockHead(ctx, tx, org); err != nil {
		return events.Event{}, err
	}
	q := queries.New(tx)
	at := w.now()
	if !time.Unix(p.ExpiresAt, 0).After(at) {
		return events.Event{}, errors.New("keys: session.started refused: expires_at must be after the event time")
	}
	if _, err := q.GetPerson(ctx, queries.GetPersonParams{OrgID: org, PersonID: p.PersonID}); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return events.Event{}, errors.New("keys: session.started refused: person does not exist")
		}
		return events.Event{}, fmt.Errorf("keys: load person: %w", err)
	}
	cred, err := q.GetCredential(ctx, queries.GetCredentialParams{OrgID: org, CredentialID: p.CredentialID})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return events.Event{}, errors.New("keys: session.started refused: credential does not exist")
		}
		return events.Event{}, fmt.Errorf("keys: load credential: %w", err)
	}
	if cred.RevokedAt.Valid || cred.RevokedSeq.Valid {
		return events.Event{}, errors.New("keys: session.started refused: credential is revoked")
	}
	if cred.PersonID != p.PersonID {
		return events.Event{}, errors.New("keys: session.started refused: credential does not belong to the person")
	}
	tokenHash, err := facts.DecodeTokenHash(p.TokenHash)
	if err != nil {
		return events.Event{}, fmt.Errorf("keys: session.started token_hash: %w", err)
	}
	if _, err := q.GetSession(ctx, queries.GetSessionParams{OrgID: org, SessionID: p.SessionID}); err == nil {
		return events.Event{}, errors.New("keys: session.started refused: session already exists")
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return events.Event{}, fmt.Errorf("keys: check existing session: %w", err)
	}
	if _, err := q.GetSessionByTokenHash(ctx, queries.GetSessionByTokenHashParams{OrgID: org, TokenHash: tokenHash}); err == nil {
		return events.Event{}, errors.New("keys: session.started refused: token_hash already used")
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return events.Event{}, fmt.Errorf("keys: check token_hash: %w", err)
	}
	draft.At = at
	return w.appendOne(ctx, tx, org, draft)
}

// EndSession appends session.ended for an existing, active session.
func (w *Writer) EndSession(ctx context.Context, tx pgx.Tx, org, actor, sessionID string) (events.Event, error) {
	draft, err := DraftSessionEnded(actor, sessionID)
	if err != nil {
		return events.Event{}, err
	}
	if err := lockHead(ctx, tx, org); err != nil {
		return events.Event{}, err
	}
	sess, err := queries.New(tx).GetSession(ctx, queries.GetSessionParams{OrgID: org, SessionID: sessionID})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return events.Event{}, errors.New("keys: session.ended refused: session does not exist")
		}
		return events.Event{}, fmt.Errorf("keys: load session: %w", err)
	}
	if sess.EndedSeq.Valid {
		return events.Event{}, errors.New("keys: session.ended refused: session already ended")
	}
	draft.At = w.now()
	return w.appendOne(ctx, tx, org, draft)
}
