package api

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
	"github.com/bulkhead-labs/merge-checkers/internal/authz"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/store/queries"
)

// ListKeys returns the org's enrolled credentials with status, sign count and
// usable-after times. Every projection row is cross-checked against verified
// credential and person facts inside one REPEATABLE READ, READ ONLY
// transaction; any missing or mismatched row fails closed with
// ErrChainInvalid and no partial list.
func (s *Service) ListKeys(ctx context.Context, p Principal) (apigen.KeyList, error) {
	if err := authorize(p, authz.PermissionGateRead); err != nil {
		return apigen.KeyList{}, err
	}
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return apigen.KeyList{}, fmt.Errorf("api: begin keys read: %w", err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	q := queries.New(tx)
	if err := s.requirePermission(ctx, tx, p, authz.PermissionGateRead); err != nil {
		return apigen.KeyList{}, err
	}

	rows, err := q.ListCredentialsByOrg(ctx, p.Org)
	if err != nil {
		return apigen.KeyList{}, fmt.Errorf("api: list credentials: %w", err)
	}
	subjects, err := q.ListEventSubjectsByType(ctx, queries.ListEventSubjectsByTypeParams{
		OrgID: p.Org,
		Type:  facts.TypeCredentialEnrolled,
	})
	if err != nil {
		return apigen.KeyList{}, fmt.Errorf("api: list credential.enrolled subjects: %w", err)
	}
	if len(rows) != len(subjects) {
		return apigen.KeyList{}, ErrChainInvalid
	}

	type personState struct {
		row  queries.Person
		fact facts.PersonRecord
	}
	persons := make(map[string]personState)
	rowIDs := make(map[string]bool, len(rows))
	items := make([]apigen.CredentialSummary, 0, len(rows))
	for _, row := range rows {
		if row.OrgID != p.Org || rowIDs[row.CredentialID] {
			return apigen.KeyList{}, ErrChainInvalid
		}
		rowIDs[row.CredentialID] = true
		state, err := facts.LoadCredentialState(ctx, tx, p.Org, row.CredentialID)
		if err != nil {
			if errors.Is(err, facts.ErrNotFound) || errors.Is(err, facts.ErrInvalid) {
				return apigen.KeyList{}, ErrChainInvalid
			}
			return apigen.KeyList{}, fmt.Errorf("api: load credential state: %w", err)
		}
		if err := checkCredentialProjection(p.Org, row, state); err != nil {
			return apigen.KeyList{}, ErrChainInvalid
		}

		personID := state.Enrolled.PersonID
		ps, ok := persons[personID]
		if !ok {
			personRow, err := q.GetPerson(ctx, queries.GetPersonParams{OrgID: p.Org, PersonID: personID})
			if err != nil {
				if errors.Is(err, pgx.ErrNoRows) {
					return apigen.KeyList{}, ErrChainInvalid
				}
				return apigen.KeyList{}, fmt.Errorf("api: load person projection: %w", err)
			}
			record, err := facts.LoadPersonRecord(ctx, tx, p.Org, personID)
			if err != nil {
				if errors.Is(err, facts.ErrNotFound) || errors.Is(err, facts.ErrInvalid) {
					return apigen.KeyList{}, ErrChainInvalid
				}
				return apigen.KeyList{}, fmt.Errorf("api: load person facts: %w", err)
			}
			if err := checkPersonProjection(p.Org, personRow, record); err != nil {
				return apigen.KeyList{}, ErrChainInvalid
			}
			ps = personState{row: personRow, fact: record}
			persons[personID] = ps
		}

		githubLogin := ""
		if ps.fact.Link != nil {
			githubLogin = ps.fact.Link.GitHubLogin
		}
		status := apigen.Active
		var revokedAt *string
		if state.Revoked {
			status = apigen.Revoked
			at := state.RevokedAt.UTC().Format(time.RFC3339Nano)
			revokedAt = &at
		}
		items = append(items, apigen.CredentialSummary{
			CredentialId:   row.CredentialID,
			Person:         apigen.PersonSummary{PersonId: personID, GithubLogin: githubLogin},
			Algorithm:      apigen.ES256,
			Aaguid:         state.Enrolled.AAGUID,
			BackupEligible: state.Enrolled.BackupEligible,
			SignCount:      int64(state.SignCount),
			EnrolledAt:     state.EnrolledAt.UTC(),
			UsableAfter:    time.Unix(state.Enrolled.UsableAfter, 0).UTC(),
			Status:         status,
			RevokedAt:      revokedAt,
		})
	}
	for _, subject := range subjects {
		if !rowIDs[subject] {
			return apigen.KeyList{}, ErrChainInvalid
		}
	}
	return apigen.KeyList{Items: items}, nil
}

func checkCredentialProjection(org string, row queries.Credential, state facts.CredentialState) error {
	enrolled := state.Enrolled
	spki, err := facts.DecodeCanonicalBase64URL(enrolled.PublicKey, 1, 1024)
	if err != nil {
		return ErrChainInvalid
	}
	switch {
	case row.OrgID != org,
		row.CredentialID != enrolled.CredentialID,
		row.PersonID != enrolled.PersonID,
		row.Alg != enrolled.Alg,
		!bytes.Equal(row.PublicKey, spki),
		row.Aaguid != enrolled.AAGUID,
		row.BackupEligible != enrolled.BackupEligible,
		row.UsableAfter != enrolled.UsableAfter,
		row.SignCount != int64(state.SignCount),
		row.EnrolledSeq != state.EnrolledSeq,
		!row.EnrolledAt.UTC().Equal(state.EnrolledAt):
		return ErrChainInvalid
	}
	if state.Revoked {
		if !row.RevokedSeq.Valid || row.RevokedSeq.Int64 != state.RevokedSeq ||
			!row.RevokedAt.Valid || !row.RevokedAt.Time.UTC().Equal(state.RevokedAt) {
			return ErrChainInvalid
		}
	} else if row.RevokedSeq.Valid || row.RevokedAt.Valid {
		return ErrChainInvalid
	}
	return nil
}

func checkPersonProjection(org string, row queries.Person, record facts.PersonRecord) error {
	if row.OrgID != org || row.PersonID != record.Added.PersonID || !slices.Equal(row.Roles, record.Added.Roles) ||
		row.AddedSeq != record.AddedSeq || !row.AddedAt.UTC().Equal(record.AddedAt) {
		return ErrChainInvalid
	}
	if record.Link != nil {
		if !row.GithubLogin.Valid || row.GithubLogin.String != record.Link.GitHubLogin ||
			!row.GithubID.Valid || row.GithubID.Int64 != record.Link.GitHubID ||
			!row.LinkedSeq.Valid || row.LinkedSeq.Int64 != record.LinkSeq ||
			!row.LinkedAt.Valid || !row.LinkedAt.Time.UTC().Equal(record.LinkAt) {
			return ErrChainInvalid
		}
		return nil
	}
	if row.GithubLogin.Valid || row.GithubID.Valid || row.LinkedSeq.Valid || row.LinkedAt.Valid {
		return ErrChainInvalid
	}
	return nil
}
