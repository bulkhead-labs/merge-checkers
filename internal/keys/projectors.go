// Package keys implements the people, credential, session and relying-party
// event drafts, preconditions, writers and projections. All key events are
// written by mc_app and specified in docs/spec/key-events.md.
package keys

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/store/queries"
)

// Projectors returns the projections of all key events. Register them on the
// live event log and use the same set for Replay.
func Projectors() []events.Projector {
	return []events.Projector{
		gateRPProjector{},
		personAddedProjector{},
		personRolesSetProjector{},
		personRemovedProjector{},
		repoIdentifiedProjector{},
		personGitHubLinkedProjector{},
		credentialEnrolledProjector{},
		credentialRevokedProjector{},
		credentialAssertedProjector{},
		credentialCounterRegressionProjector{},
		sessionStartedProjector{},
		sessionEndedProjector{},
	}
}

// NewLog returns an event log with all key projectors registered.
func NewLog() *events.Log {
	return events.NewLog(Projectors()...)
}

func checkAppWriter(ev events.Event) error {
	if ev.Writer != facts.WriterApp {
		return fmt.Errorf("keys: %s event writer %q is not %s", ev.Type, ev.Writer, facts.WriterApp)
	}
	return nil
}

func eventAt(ev events.Event) (time.Time, error) {
	t, err := time.Parse(events.AtLayout, ev.At)
	if err != nil {
		return time.Time{}, fmt.Errorf("keys: %s event time: %w", ev.Type, err)
	}
	return t.UTC(), nil
}

type gateRPProjector struct{}

func (gateRPProjector) Types() []string { return []string{facts.TypeGateRPConfigured} }

func (gateRPProjector) Apply(ctx context.Context, tx pgx.Tx, ev events.Event) error {
	if err := checkAppWriter(ev); err != nil {
		return err
	}
	p, err := facts.DecodeGateRPConfigured(ev.Body)
	if err != nil {
		return fmt.Errorf("gate.rp_configured payload: %w", err)
	}
	if ev.Subject != p.RPID {
		return errors.New("gate.rp_configured subject does not match rp_id")
	}
	at, err := eventAt(ev)
	if err != nil {
		return err
	}
	q := queries.New(tx)
	has, err := q.OrgHasPeopleOrCredentials(ctx, ev.Org)
	if err != nil {
		return fmt.Errorf("gate.rp_configured check existing people: %w", err)
	}
	if has {
		return errors.New("gate.rp_configured refused: a person or credential already exists for the org")
	}
	if _, err := q.GetGateRP(ctx, ev.Org); err == nil {
		return errors.New("gate.rp_configured already exists for the org")
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return fmt.Errorf("gate.rp_configured check existing config: %w", err)
	}
	if err := q.InsertGateRP(ctx, queries.InsertGateRPParams{
		OrgID:  ev.Org,
		RpID:   p.RPID,
		Origin: p.Origin,
		Seq:    ev.Seq,
		At:     at,
	}); err != nil {
		return fmt.Errorf("gate.rp_configured insert: %w", err)
	}
	return nil
}

type personAddedProjector struct{}

func (personAddedProjector) Types() []string { return []string{facts.TypePersonAdded} }

func (personAddedProjector) Apply(ctx context.Context, tx pgx.Tx, ev events.Event) error {
	if err := checkAppWriter(ev); err != nil {
		return err
	}
	p, err := facts.DecodePersonAdded(ev.Body)
	if err != nil {
		return fmt.Errorf("person.added payload: %w", err)
	}
	if ev.Subject != p.PersonID {
		return errors.New("person.added subject does not match person_id")
	}
	at, err := eventAt(ev)
	if err != nil {
		return err
	}
	q := queries.New(tx)
	if _, err := q.GetPerson(ctx, queries.GetPersonParams{OrgID: ev.Org, PersonID: p.PersonID}); err == nil {
		return errors.New("person.added person already exists")
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return fmt.Errorf("person.added check existing: %w", err)
	}
	roles := []string{}
	if p.AccessVersion != 2 {
		roles = append([]string{}, p.Roles...)
	}
	if err := q.InsertPerson(ctx, queries.InsertPersonParams{
		OrgID:    ev.Org,
		PersonID: p.PersonID,
		Roles:    roles,
		AddedSeq: ev.Seq,
		AddedAt:  at,
	}); err != nil {
		return fmt.Errorf("person.added insert: %w", err)
	}
	return nil
}

// Finalize enforces that a v2 person.added (no legacy roles) is followed by a
// person.roles_set row in the same append or replay transaction. It only
// touches persons/person_access when this batch (or a whole-log replay) can
// contain a v2 person.added, so worker/signer appends of run/verdict events
// never need grants on those tables.
func (personAddedProjector) Finalize(ctx context.Context, tx pgx.Tx, org string, batch []events.Event) error {
	if batch != nil {
		hasV2 := false
		for _, ev := range batch {
			if ev.Type != facts.TypePersonAdded {
				continue
			}
			p, err := facts.DecodePersonAdded(ev.Body)
			if err == nil && p.AccessVersion == 2 {
				hasV2 = true
				break
			}
		}
		if !hasV2 {
			return nil
		}
	}
	var missing int64
	if err := tx.QueryRow(ctx, `
		SELECT count(*)
		FROM public.persons p
		WHERE p.org_id = $1 AND cardinality(p.roles) = 0
		  AND NOT EXISTS (
			SELECT 1 FROM public.person_access a
			WHERE a.org_id = p.org_id AND a.person_id = p.person_id
		  )`, org).Scan(&missing); err != nil {
		return fmt.Errorf("v2 person.added finalize: %w", err)
	}
	if missing > 0 {
		return errors.New("v2 person.added must be followed by person.roles_set in the same transaction")
	}
	return nil
}

func latestPersonAccessSeq(ctx context.Context, tx pgx.Tx, org, personID string) (int64, error) {
	var seq int64
	if err := tx.QueryRow(ctx, `
		SELECT COALESCE(MAX(seq), 0)
		FROM public.person_access
		WHERE org_id = $1 AND person_id = $2`, org, personID).Scan(&seq); err != nil {
		return 0, err
	}
	return seq, nil
}

func expectedPreviousAccessSeq(ctx context.Context, tx pgx.Tx, org string, person queries.Person) (int64, error) {
	seq, err := latestPersonAccessSeq(ctx, tx, org, person.PersonID)
	if err != nil {
		return 0, err
	}
	if seq > 0 {
		return seq, nil
	}
	if len(person.Roles) > 0 {
		return person.AddedSeq, nil
	}
	return 0, nil
}

type personRolesSetProjector struct{}

func (personRolesSetProjector) Types() []string { return []string{facts.TypePersonRolesSet} }

func (personRolesSetProjector) Apply(ctx context.Context, tx pgx.Tx, ev events.Event) error {
	if err := checkAppWriter(ev); err != nil {
		return err
	}
	p, err := facts.DecodePersonRolesSet(ev.Body)
	if err != nil {
		return fmt.Errorf("person.roles_set payload: %w", err)
	}
	if ev.Subject != p.PersonID {
		return errors.New("person.roles_set subject does not match person_id")
	}
	at, err := eventAt(ev)
	if err != nil {
		return err
	}
	q := queries.New(tx)
	person, err := q.GetPerson(ctx, queries.GetPersonParams{OrgID: ev.Org, PersonID: p.PersonID})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return errors.New("person.roles_set person does not exist")
		}
		return fmt.Errorf("person.roles_set load person: %w", err)
	}
	if person.RemovedSeq.Valid {
		return errors.New("person.roles_set refused: person is removed")
	}
	expected, err := expectedPreviousAccessSeq(ctx, tx, ev.Org, person)
	if err != nil {
		return fmt.Errorf("person.roles_set previous access seq: %w", err)
	}
	if p.PreviousSeq != expected {
		return fmt.Errorf("person.roles_set previous_seq %d does not match latest access seq %d", p.PreviousSeq, expected)
	}
	access, err := facts.CanonicalAccessBytes(p.Access)
	if err != nil {
		return fmt.Errorf("person.roles_set access bytes: %w", err)
	}
	if err := q.InsertPersonAccess(ctx, queries.InsertPersonAccessParams{
		OrgID:               ev.Org,
		PersonID:            p.PersonID,
		Seq:                 ev.Seq,
		PreviousSeq:         p.PreviousSeq,
		ProposalID:          p.ProposalID,
		AuthorityPermission: p.Authority.Permission,
		AuthoritySeq:        p.Authority.Seq,
		Access:              access,
		At:                  at,
	}); err != nil {
		return fmt.Errorf("person.roles_set insert: %w", err)
	}
	return nil
}

type personRemovedProjector struct{}

func (personRemovedProjector) Types() []string { return []string{facts.TypePersonRemoved} }

func (personRemovedProjector) Apply(ctx context.Context, tx pgx.Tx, ev events.Event) error {
	if err := checkAppWriter(ev); err != nil {
		return err
	}
	p, err := facts.DecodePersonRemoved(ev.Body)
	if err != nil {
		return fmt.Errorf("person.removed payload: %w", err)
	}
	if ev.Subject != p.PersonID {
		return errors.New("person.removed subject does not match person_id")
	}
	at, err := eventAt(ev)
	if err != nil {
		return err
	}
	q := queries.New(tx)
	person, err := q.GetPerson(ctx, queries.GetPersonParams{OrgID: ev.Org, PersonID: p.PersonID})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return errors.New("person.removed person does not exist")
		}
		return fmt.Errorf("person.removed load person: %w", err)
	}
	if person.RemovedSeq.Valid {
		return errors.New("person.removed refused: person is already removed")
	}
	expected, err := expectedPreviousAccessSeq(ctx, tx, ev.Org, person)
	if err != nil {
		return fmt.Errorf("person.removed previous access seq: %w", err)
	}
	if expected < 1 || p.PreviousSeq != expected {
		return fmt.Errorf("person.removed previous_seq %d does not match latest access seq %d", p.PreviousSeq, expected)
	}
	n, err := q.MarkPersonRemoved(ctx, queries.MarkPersonRemovedParams{
		OrgID:      ev.Org,
		PersonID:   p.PersonID,
		RemovedSeq: pgtype.Int8{Int64: ev.Seq, Valid: true},
		RemovedAt:  pgtype.Timestamptz{Time: at, Valid: true},
	})
	if err != nil {
		return fmt.Errorf("person.removed mark removed: %w", err)
	}
	if n != 1 {
		return errors.New("person.removed person is missing or already removed")
	}
	return nil
}

type repoIdentifiedProjector struct{}

func (repoIdentifiedProjector) Types() []string { return []string{facts.TypeRepoIdentified} }

func (repoIdentifiedProjector) Apply(ctx context.Context, tx pgx.Tx, ev events.Event) error {
	if err := checkAppWriter(ev); err != nil {
		return err
	}
	p, err := facts.DecodeRepoIdentified(ev.Body)
	if err != nil {
		return fmt.Errorf("repo.identified payload: %w", err)
	}
	if ev.Subject != p.Name {
		return errors.New("repo.identified subject does not match name")
	}
	at, err := eventAt(ev)
	if err != nil {
		return err
	}
	if err := queries.New(tx).InsertRepoIdentity(ctx, queries.InsertRepoIdentityParams{
		OrgID:  ev.Org,
		RepoID: p.ID,
		Name:   p.Name,
		Seq:    ev.Seq,
		At:     at,
	}); err != nil {
		return fmt.Errorf("repo.identified insert: %w", err)
	}
	return nil
}

type personGitHubLinkedProjector struct{}

func (personGitHubLinkedProjector) Types() []string { return []string{facts.TypePersonGitHubLinked} }

func (personGitHubLinkedProjector) Apply(ctx context.Context, tx pgx.Tx, ev events.Event) error {
	if err := checkAppWriter(ev); err != nil {
		return err
	}
	p, err := facts.DecodePersonGitHubLinked(ev.Body)
	if err != nil {
		return fmt.Errorf("person.github_linked payload: %w", err)
	}
	if ev.Subject != p.PersonID {
		return errors.New("person.github_linked subject does not match person_id")
	}
	at, err := eventAt(ev)
	if err != nil {
		return err
	}
	q := queries.New(tx)
	person, err := q.GetPerson(ctx, queries.GetPersonParams{OrgID: ev.Org, PersonID: p.PersonID})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return errors.New("person.github_linked person does not exist")
		}
		return fmt.Errorf("person.github_linked load person: %w", err)
	}
	if person.LinkedSeq.Valid {
		return errors.New("person.github_linked person is already linked")
	}
	if _, err := q.GetPersonByGitHubID(ctx, queries.GetPersonByGitHubIDParams{OrgID: ev.Org, GithubID: pgtype.Int8{Int64: p.GitHubID, Valid: true}}); err == nil {
		return errors.New("person.github_linked github_id is already linked to another person")
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return fmt.Errorf("person.github_linked check github_id: %w", err)
	}
	if _, err := q.GetPersonByGitHubLogin(ctx, queries.GetPersonByGitHubLoginParams{OrgID: ev.Org, Column2: p.GitHubLogin}); err == nil {
		return errors.New("person.github_linked github_login is already linked to another person")
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return fmt.Errorf("person.github_linked check github_login: %w", err)
	}
	n, err := q.LinkPersonGitHub(ctx, queries.LinkPersonGitHubParams{
		OrgID:       ev.Org,
		PersonID:    p.PersonID,
		GithubLogin: pgtype.Text{String: p.GitHubLogin, Valid: true},
		GithubID:    pgtype.Int8{Int64: p.GitHubID, Valid: true},
		LinkedSeq:   pgtype.Int8{Int64: ev.Seq, Valid: true},
		LinkedAt:    pgtype.Timestamptz{Time: at, Valid: true},
	})
	if err != nil {
		return fmt.Errorf("person.github_linked update: %w", err)
	}
	if n != 1 {
		return errors.New("person.github_linked person is missing or already linked")
	}
	return nil
}

type credentialEnrolledProjector struct{}

func (credentialEnrolledProjector) Types() []string { return []string{facts.TypeCredentialEnrolled} }

func (credentialEnrolledProjector) Apply(ctx context.Context, tx pgx.Tx, ev events.Event) error {
	if err := checkAppWriter(ev); err != nil {
		return err
	}
	p, err := facts.DecodeCredentialEnrolled(ev.Body)
	if err != nil {
		return fmt.Errorf("credential.enrolled payload: %w", err)
	}
	if ev.Subject != p.CredentialID {
		return errors.New("credential.enrolled subject does not match credential_id")
	}
	at, err := eventAt(ev)
	if err != nil {
		return err
	}
	q := queries.New(tx)
	if _, err := q.GetGateRP(ctx, ev.Org); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return errors.New("credential.enrolled refused: gate.rp_configured is missing for the org")
		}
		return fmt.Errorf("credential.enrolled load gate_rp: %w", err)
	}
	if _, err := q.GetPerson(ctx, queries.GetPersonParams{OrgID: ev.Org, PersonID: p.PersonID}); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return errors.New("credential.enrolled refused: person does not exist")
		}
		return fmt.Errorf("credential.enrolled load person: %w", err)
	}
	if _, err := q.GetCredential(ctx, queries.GetCredentialParams{OrgID: ev.Org, CredentialID: p.CredentialID}); err == nil {
		return errors.New("credential.enrolled credential already exists")
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return fmt.Errorf("credential.enrolled check existing: %w", err)
	}
	spki, err := facts.DecodeCanonicalBase64URL(p.PublicKey, 1, 1024)
	if err != nil {
		return fmt.Errorf("credential.enrolled public_key: %w", err)
	}
	if err := q.InsertCredential(ctx, queries.InsertCredentialParams{
		OrgID:          ev.Org,
		CredentialID:   p.CredentialID,
		PersonID:       p.PersonID,
		Alg:            p.Alg,
		PublicKey:      spki,
		Aaguid:         p.AAGUID,
		BackupEligible: p.BackupEligible,
		UsableAfter:    p.UsableAfter,
		EnrolledSeq:    ev.Seq,
		EnrolledAt:     at,
	}); err != nil {
		return fmt.Errorf("credential.enrolled insert: %w", err)
	}
	return nil
}

type credentialRevokedProjector struct{}

func (credentialRevokedProjector) Types() []string { return []string{facts.TypeCredentialRevoked} }

func (credentialRevokedProjector) Apply(ctx context.Context, tx pgx.Tx, ev events.Event) error {
	if err := checkAppWriter(ev); err != nil {
		return err
	}
	p, err := facts.DecodeCredentialRevoked(ev.Body)
	if err != nil {
		return fmt.Errorf("credential.revoked payload: %w", err)
	}
	if ev.Subject != p.CredentialID {
		return errors.New("credential.revoked subject does not match credential_id")
	}
	at, err := eventAt(ev)
	if err != nil {
		return err
	}
	n, err := queries.New(tx).RevokeCredential(ctx, queries.RevokeCredentialParams{
		OrgID:        ev.Org,
		CredentialID: p.CredentialID,
		RevokedAt:    pgtype.Timestamptz{Time: at, Valid: true},
		RevokedSeq:   pgtype.Int8{Int64: ev.Seq, Valid: true},
	})
	if err != nil {
		return fmt.Errorf("credential.revoked update: %w", err)
	}
	if n != 1 {
		return errors.New("credential.revoked credential is missing or already revoked")
	}
	return nil
}

type credentialAssertedProjector struct{}

func (credentialAssertedProjector) Types() []string { return []string{facts.TypeCredentialAsserted} }

func (credentialAssertedProjector) Apply(ctx context.Context, tx pgx.Tx, ev events.Event) error {
	if err := checkAppWriter(ev); err != nil {
		return err
	}
	p, err := facts.DecodeCredentialAsserted(ev.Body)
	if err != nil {
		return fmt.Errorf("credential.asserted payload: %w", err)
	}
	if ev.Subject != p.CredentialID {
		return errors.New("credential.asserted subject does not match credential_id")
	}
	at, err := eventAt(ev)
	if err != nil {
		return err
	}
	q := queries.New(tx)
	cred, err := q.GetCredential(ctx, queries.GetCredentialParams{OrgID: ev.Org, CredentialID: p.CredentialID})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return errors.New("credential.asserted refused: credential does not exist")
		}
		return fmt.Errorf("credential.asserted load credential: %w", err)
	}
	if cred.RevokedAt.Valid || cred.RevokedSeq.Valid {
		return errors.New("credential.asserted refused: credential is revoked")
	}
	if cred.PersonID != p.PersonID {
		return errors.New("credential.asserted person_id does not match the enrolled credential")
	}
	if !facts.CounterAccepted(uint32(cred.SignCount), uint32(p.SignCount)) {
		return errors.New("credential.asserted sign_count does not satisfy the counter rule")
	}
	if err := q.InsertNonceUse(ctx, queries.InsertNonceUseParams{
		OrgID:        ev.Org,
		CredentialID: p.CredentialID,
		Nonce:        p.Nonce,
		Seq:          ev.Seq,
		Purpose:      p.Purpose,
		Action:       p.Action,
		At:           at,
	}); err != nil {
		return fmt.Errorf("credential.asserted insert nonce_uses: %w", err)
	}
	n, err := q.UpdateCredentialSignCount(ctx, queries.UpdateCredentialSignCountParams{
		OrgID:        ev.Org,
		CredentialID: p.CredentialID,
		SignCount:    p.SignCount,
		SignCount_2:  cred.SignCount,
	})
	if err != nil {
		return fmt.Errorf("credential.asserted update sign_count: %w", err)
	}
	if n != 1 {
		return errors.New("credential.asserted credential is missing, revoked or its sign_count moved")
	}
	return nil
}

type credentialCounterRegressionProjector struct{}

func (credentialCounterRegressionProjector) Types() []string {
	return []string{facts.TypeCredentialCounterRegression}
}

func (credentialCounterRegressionProjector) Apply(ctx context.Context, tx pgx.Tx, ev events.Event) error {
	if err := checkAppWriter(ev); err != nil {
		return err
	}
	p, err := facts.DecodeCredentialCounterRegression(ev.Body)
	if err != nil {
		return fmt.Errorf("credential.counter_regression payload: %w", err)
	}
	if ev.Subject != p.CredentialID {
		return errors.New("credential.counter_regression subject does not match credential_id")
	}
	cred, err := queries.New(tx).GetCredential(ctx, queries.GetCredentialParams{OrgID: ev.Org, CredentialID: p.CredentialID})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return errors.New("credential.counter_regression refused: credential does not exist")
		}
		return fmt.Errorf("credential.counter_regression load credential: %w", err)
	}
	if cred.PersonID != p.PersonID {
		return errors.New("credential.counter_regression person_id does not match the enrolled credential")
	}
	if p.StoredSignCount != cred.SignCount {
		return errors.New("credential.counter_regression stored_sign_count does not match the projected sign_count")
	}
	return nil
}

type sessionStartedProjector struct{}

func (sessionStartedProjector) Types() []string { return []string{facts.TypeSessionStarted} }

func (sessionStartedProjector) Apply(ctx context.Context, tx pgx.Tx, ev events.Event) error {
	if err := checkAppWriter(ev); err != nil {
		return err
	}
	p, err := facts.DecodeSessionStarted(ev.Body)
	if err != nil {
		return fmt.Errorf("session.started payload: %w", err)
	}
	if ev.Subject != p.SessionID {
		return errors.New("session.started subject does not match session_id")
	}
	at, err := eventAt(ev)
	if err != nil {
		return err
	}
	if !time.Unix(p.ExpiresAt, 0).After(at) {
		return errors.New("session.started expires_at must be after the event time")
	}
	q := queries.New(tx)
	if _, err := q.GetPerson(ctx, queries.GetPersonParams{OrgID: ev.Org, PersonID: p.PersonID}); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return errors.New("session.started refused: person does not exist")
		}
		return fmt.Errorf("session.started load person: %w", err)
	}
	cred, err := q.GetCredential(ctx, queries.GetCredentialParams{OrgID: ev.Org, CredentialID: p.CredentialID})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return errors.New("session.started refused: credential does not exist")
		}
		return fmt.Errorf("session.started load credential: %w", err)
	}
	if cred.RevokedAt.Valid || cred.RevokedSeq.Valid {
		return errors.New("session.started refused: credential is revoked")
	}
	if cred.PersonID != p.PersonID {
		return errors.New("session.started credential does not belong to the person")
	}
	tokenHash, err := facts.DecodeTokenHash(p.TokenHash)
	if err != nil {
		return fmt.Errorf("session.started token_hash: %w", err)
	}
	if err := q.InsertSession(ctx, queries.InsertSessionParams{
		OrgID:        ev.Org,
		SessionID:    p.SessionID,
		PersonID:     p.PersonID,
		CredentialID: p.CredentialID,
		TokenHash:    tokenHash,
		CreatedAt:    at,
		ExpiresAt:    time.Unix(p.ExpiresAt, 0).UTC(),
		StartedSeq:   ev.Seq,
	}); err != nil {
		return fmt.Errorf("session.started insert: %w", err)
	}
	return nil
}

type sessionEndedProjector struct{}

func (sessionEndedProjector) Types() []string { return []string{facts.TypeSessionEnded} }

func (sessionEndedProjector) Apply(ctx context.Context, tx pgx.Tx, ev events.Event) error {
	if err := checkAppWriter(ev); err != nil {
		return err
	}
	p, err := facts.DecodeSessionEnded(ev.Body)
	if err != nil {
		return fmt.Errorf("session.ended payload: %w", err)
	}
	if ev.Subject != p.SessionID {
		return errors.New("session.ended subject does not match session_id")
	}
	at, err := eventAt(ev)
	if err != nil {
		return err
	}
	n, err := queries.New(tx).EndSession(ctx, queries.EndSessionParams{
		OrgID:     ev.Org,
		SessionID: p.SessionID,
		EndedAt:   pgtype.Timestamptz{Time: at, Valid: true},
		EndedSeq:  pgtype.Int8{Int64: ev.Seq, Valid: true},
	})
	if err != nil {
		return fmt.Errorf("session.ended update: %w", err)
	}
	if n != 1 {
		return errors.New("session.ended session is missing or already ended")
	}
	return nil
}
