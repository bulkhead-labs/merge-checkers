package facts

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/bulkhead-labs/merge-checkers/internal/store/queries"
)

type fieldType struct {
	name string
	kind string
}

// requireFieldTypes checks the raw JSON type of each payload field so null,
// strings and floats cannot silently decode into Go zero values for strings,
// numbers or booleans.
func requireFieldTypes(obj map[string]any, fields ...fieldType) error {
	for _, f := range fields {
		v, ok := obj[f.name]
		if !ok {
			return fmt.Errorf("payload missing field %q", f.name)
		}
		switch f.kind {
		case "string":
			if _, ok := v.(string); !ok {
				return fmt.Errorf("payload field %q must be a JSON string", f.name)
			}
		case "int":
			if _, ok := v.(json.Number); !ok {
				return fmt.Errorf("payload field %q must be a JSON integer", f.name)
			}
		case "bool":
			if _, ok := v.(bool); !ok {
				return fmt.Errorf("payload field %q must be a JSON boolean", f.name)
			}
		case "strings":
			arr, ok := v.([]any)
			if !ok {
				return fmt.Errorf("payload field %q must be a JSON array of strings", f.name)
			}
			for _, e := range arr {
				if _, ok := e.(string); !ok {
					return fmt.Errorf("payload field %q must be a JSON array of strings", f.name)
				}
			}
		default:
			return fmt.Errorf("unknown field type %q", f.kind)
		}
	}
	return nil
}

// DecodeGateRPConfigured strictly decodes and validates a gate.rp_configured
// payload.
func DecodeGateRPConfigured(body []byte) (GateRPConfigured, error) {
	var p GateRPConfigured
	err := decodePayloadChecked(body, []string{"rp_id", "origin"}, &p, func(obj map[string]any) error {
		return requireFieldTypes(obj,
			fieldType{"rp_id", "string"},
			fieldType{"origin", "string"},
		)
	})
	if err != nil {
		return GateRPConfigured{}, err
	}
	if err := ValidateGateRPConfigured(p); err != nil {
		return GateRPConfigured{}, err
	}
	return p, nil
}

// DecodePersonAdded strictly decodes and validates a person.added payload.
// It accepts the old two-field form (person_id + roles) and the v2 form
// (person_id + access_version: 2, no roles).
func DecodePersonAdded(body []byte) (PersonAdded, error) {
	obj, err := payloadObject(body)
	if err != nil {
		return PersonAdded{}, err
	}
	_, hasRoles := obj["roles"]
	_, hasVersion := obj["access_version"]
	if hasRoles == hasVersion {
		return PersonAdded{}, errors.New("payload must have exactly one of roles or access_version")
	}
	if hasVersion {
		if err := requireExactFields(obj, []string{"person_id", "access_version"}); err != nil {
			return PersonAdded{}, err
		}
		personID, err := jsonStringField(obj, "person_id")
		if err != nil {
			return PersonAdded{}, err
		}
		version, err := jsonIntField(obj, "access_version")
		if err != nil {
			return PersonAdded{}, err
		}
		p := PersonAdded{PersonID: personID, AccessVersion: version}
		if err := ValidatePersonAdded(p); err != nil {
			return PersonAdded{}, err
		}
		return p, nil
	}
	if err := requireExactFields(obj, []string{"person_id", "roles"}); err != nil {
		return PersonAdded{}, err
	}
	personID, err := jsonStringField(obj, "person_id")
	if err != nil {
		return PersonAdded{}, err
	}
	rawRoles, err := jsonArrayField(obj, "roles")
	if err != nil {
		return PersonAdded{}, err
	}
	roles := make([]string, 0, len(rawRoles))
	for i, item := range rawRoles {
		s, ok := item.(string)
		if !ok {
			return PersonAdded{}, fmt.Errorf("payload field \"roles\"[%d] must be a JSON string", i)
		}
		roles = append(roles, s)
	}
	p := PersonAdded{PersonID: personID, Roles: roles}
	if err := ValidatePersonAdded(p); err != nil {
		return PersonAdded{}, err
	}
	return p, nil
}

// DecodePersonGitHubLinked strictly decodes and validates a
// person.github_linked payload.
func DecodePersonGitHubLinked(body []byte) (PersonGitHubLinked, error) {
	var p PersonGitHubLinked
	err := decodePayloadChecked(body, []string{"person_id", "github_login", "github_id"}, &p, func(obj map[string]any) error {
		return requireFieldTypes(obj,
			fieldType{"person_id", "string"},
			fieldType{"github_login", "string"},
			fieldType{"github_id", "int"},
		)
	})
	if err != nil {
		return PersonGitHubLinked{}, err
	}
	if err := ValidatePersonGitHubLinked(p); err != nil {
		return PersonGitHubLinked{}, err
	}
	return p, nil
}

// DecodeCredentialEnrolled strictly decodes and validates a
// credential.enrolled payload.
func DecodeCredentialEnrolled(body []byte) (CredentialEnrolled, error) {
	var p CredentialEnrolled
	fields := []string{"credential_id", "person_id", "alg", "public_key", "aaguid", "backup_eligible", "usable_after"}
	err := decodePayloadChecked(body, fields, &p, func(obj map[string]any) error {
		return requireFieldTypes(obj,
			fieldType{"credential_id", "string"},
			fieldType{"person_id", "string"},
			fieldType{"alg", "int"},
			fieldType{"public_key", "string"},
			fieldType{"aaguid", "string"},
			fieldType{"backup_eligible", "bool"},
			fieldType{"usable_after", "int"},
		)
	})
	if err != nil {
		return CredentialEnrolled{}, err
	}
	if err := ValidateCredentialEnrolled(p); err != nil {
		return CredentialEnrolled{}, err
	}
	return p, nil
}

// DecodeCredentialRevoked strictly decodes and validates a credential.revoked
// payload.
func DecodeCredentialRevoked(body []byte) (CredentialRevoked, error) {
	var p CredentialRevoked
	err := decodePayloadChecked(body, []string{"credential_id"}, &p, func(obj map[string]any) error {
		return requireFieldTypes(obj, fieldType{"credential_id", "string"})
	})
	if err != nil {
		return CredentialRevoked{}, err
	}
	if err := ValidateCredentialRevoked(p); err != nil {
		return CredentialRevoked{}, err
	}
	return p, nil
}

// DecodeCredentialAsserted strictly decodes and validates a
// credential.asserted payload.
func DecodeCredentialAsserted(body []byte) (CredentialAsserted, error) {
	var p CredentialAsserted
	fields := []string{"credential_id", "person_id", "nonce", "sign_count", "purpose", "action"}
	err := decodePayloadChecked(body, fields, &p, func(obj map[string]any) error {
		return requireFieldTypes(obj,
			fieldType{"credential_id", "string"},
			fieldType{"person_id", "string"},
			fieldType{"nonce", "string"},
			fieldType{"sign_count", "int"},
			fieldType{"purpose", "string"},
			fieldType{"action", "string"},
		)
	})
	if err != nil {
		return CredentialAsserted{}, err
	}
	if err := ValidateCredentialAsserted(p); err != nil {
		return CredentialAsserted{}, err
	}
	return p, nil
}

// DecodeCredentialCounterRegression strictly decodes and validates a
// credential.counter_regression payload.
func DecodeCredentialCounterRegression(body []byte) (CredentialCounterRegression, error) {
	var p CredentialCounterRegression
	fields := []string{"credential_id", "person_id", "nonce", "presented_sign_count", "stored_sign_count", "purpose", "action"}
	err := decodePayloadChecked(body, fields, &p, func(obj map[string]any) error {
		return requireFieldTypes(obj,
			fieldType{"credential_id", "string"},
			fieldType{"person_id", "string"},
			fieldType{"nonce", "string"},
			fieldType{"presented_sign_count", "int"},
			fieldType{"stored_sign_count", "int"},
			fieldType{"purpose", "string"},
			fieldType{"action", "string"},
		)
	})
	if err != nil {
		return CredentialCounterRegression{}, err
	}
	if err := ValidateCredentialCounterRegression(p); err != nil {
		return CredentialCounterRegression{}, err
	}
	return p, nil
}

// DecodeSessionStarted strictly decodes and validates a session.started
// payload.
func DecodeSessionStarted(body []byte) (SessionStarted, error) {
	var p SessionStarted
	fields := []string{"session_id", "person_id", "credential_id", "token_hash", "expires_at"}
	err := decodePayloadChecked(body, fields, &p, func(obj map[string]any) error {
		return requireFieldTypes(obj,
			fieldType{"session_id", "string"},
			fieldType{"person_id", "string"},
			fieldType{"credential_id", "string"},
			fieldType{"token_hash", "string"},
			fieldType{"expires_at", "int"},
		)
	})
	if err != nil {
		return SessionStarted{}, err
	}
	if err := ValidateSessionStarted(p); err != nil {
		return SessionStarted{}, err
	}
	return p, nil
}

// DecodeSessionEnded strictly decodes and validates a session.ended payload.
func DecodeSessionEnded(body []byte) (SessionEnded, error) {
	var p SessionEnded
	err := decodePayloadChecked(body, []string{"session_id"}, &p, func(obj map[string]any) error {
		return requireFieldTypes(obj, fieldType{"session_id", "string"})
	})
	if err != nil {
		return SessionEnded{}, err
	}
	if err := ValidateSessionEnded(p); err != nil {
		return SessionEnded{}, err
	}
	return p, nil
}

// LatestRP loads and verifies the org's gate.rp_configured event.
func LatestRP(ctx context.Context, tx pgx.Tx, org string) (GateRPConfigured, error) {
	row, err := queries.New(tx).LatestEventByType(ctx, queries.LatestEventByTypeParams{
		OrgID: org,
		Type:  TypeGateRPConfigured,
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return GateRPConfigured{}, fmt.Errorf("gate.rp_configured for org %q: %w", org, ErrNotFound)
		}
		return GateRPConfigured{}, fmt.Errorf("facts: load gate.rp_configured: %w", err)
	}
	if err := verifyRow(row, org, TypeGateRPConfigured, "", WriterApp); err != nil {
		return GateRPConfigured{}, fmt.Errorf("facts: gate.rp_configured seq %d: %w", row.Seq, err)
	}
	p, err := DecodeGateRPConfigured(row.Body)
	if err != nil {
		return GateRPConfigured{}, fmt.Errorf("%w: facts: gate.rp_configured seq %d payload: %v", ErrInvalid, row.Seq, err)
	}
	if row.Subject != p.RPID {
		return GateRPConfigured{}, fmt.Errorf("%w: facts: gate.rp_configured seq %d subject does not match rp_id", ErrInvalid, row.Seq)
	}
	return p, nil
}

// LatestPersonAdded loads and verifies the person.added event for personID.
func LatestPersonAdded(ctx context.Context, tx pgx.Tx, org, personID string) (PersonAdded, error) {
	row, err := queries.New(tx).LatestEventByTypeSubject(ctx, queries.LatestEventByTypeSubjectParams{
		OrgID:   org,
		Type:    TypePersonAdded,
		Subject: personID,
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return PersonAdded{}, fmt.Errorf("person.added %q: %w", personID, ErrNotFound)
		}
		return PersonAdded{}, fmt.Errorf("facts: load person.added: %w", err)
	}
	if err := verifyRow(row, org, TypePersonAdded, personID, WriterApp); err != nil {
		return PersonAdded{}, fmt.Errorf("facts: person.added seq %d: %w", row.Seq, err)
	}
	p, err := DecodePersonAdded(row.Body)
	if err != nil {
		return PersonAdded{}, fmt.Errorf("%w: facts: person.added seq %d payload: %v", ErrInvalid, row.Seq, err)
	}
	if p.PersonID != personID {
		return PersonAdded{}, fmt.Errorf("%w: facts: person.added seq %d person_id does not match subject", ErrInvalid, row.Seq)
	}
	return p, nil
}

// LatestPersonLink loads and verifies the latest person.github_linked event
// for personID. It returns ErrNotFound when the person has no linked identity.
func LatestPersonLink(ctx context.Context, tx pgx.Tx, org, personID string) (PersonGitHubLinked, error) {
	return PersonLinkBefore(ctx, tx, org, personID, math.MaxInt64)
}

// PersonLinkBefore is LatestPersonLink as of just before seq.
func PersonLinkBefore(ctx context.Context, tx pgx.Tx, org, personID string, seq int64) (PersonGitHubLinked, error) {
	row, err := queries.New(tx).LatestEventByTypeSubjectBefore(ctx, queries.LatestEventByTypeSubjectBeforeParams{
		OrgID:   org,
		Type:    TypePersonGitHubLinked,
		Subject: personID,
		Seq:     seq,
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return PersonGitHubLinked{}, fmt.Errorf("person.github_linked %q: %w", personID, ErrNotFound)
		}
		return PersonGitHubLinked{}, fmt.Errorf("facts: load person.github_linked: %w", err)
	}
	if err := verifyRow(row, org, TypePersonGitHubLinked, personID, WriterApp); err != nil {
		return PersonGitHubLinked{}, fmt.Errorf("facts: person.github_linked seq %d: %w", row.Seq, err)
	}
	p, err := DecodePersonGitHubLinked(row.Body)
	if err != nil {
		return PersonGitHubLinked{}, fmt.Errorf("%w: facts: person.github_linked seq %d payload: %v", ErrInvalid, row.Seq, err)
	}
	if p.PersonID != personID {
		return PersonGitHubLinked{}, fmt.Errorf("%w: facts: person.github_linked seq %d person_id does not match subject", ErrInvalid, row.Seq)
	}
	return p, nil
}

// LatestCredentialEnrolled loads and verifies the credential.enrolled event for
// credentialID.
func LatestCredentialEnrolled(ctx context.Context, tx pgx.Tx, org, credentialID string) (CredentialEnrolled, error) {
	p, _, _, err := latestCredentialEnrolledWithSeq(ctx, tx, org, credentialID)
	return p, err
}

func latestCredentialEnrolledWithSeq(ctx context.Context, tx pgx.Tx, org, credentialID string) (CredentialEnrolled, int64, time.Time, error) {
	row, err := queries.New(tx).LatestEventByTypeSubject(ctx, queries.LatestEventByTypeSubjectParams{
		OrgID:   org,
		Type:    TypeCredentialEnrolled,
		Subject: credentialID,
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return CredentialEnrolled{}, 0, time.Time{}, fmt.Errorf("credential.enrolled %q: %w", credentialID, ErrNotFound)
		}
		return CredentialEnrolled{}, 0, time.Time{}, fmt.Errorf("facts: load credential.enrolled: %w", err)
	}
	if err := verifyRow(row, org, TypeCredentialEnrolled, credentialID, WriterApp); err != nil {
		return CredentialEnrolled{}, 0, time.Time{}, fmt.Errorf("credential.enrolled seq %d: %w", row.Seq, err)
	}
	p, err := DecodeCredentialEnrolled(row.Body)
	if err != nil {
		return CredentialEnrolled{}, 0, time.Time{}, fmt.Errorf("%w: facts: credential.enrolled seq %d payload: %v", ErrInvalid, row.Seq, err)
	}
	if p.CredentialID != credentialID {
		return CredentialEnrolled{}, 0, time.Time{}, fmt.Errorf("%w: facts: credential.enrolled seq %d credential_id does not match subject", ErrInvalid, row.Seq)
	}
	return p, row.Seq, row.At.UTC(), nil
}

// LoadPersonRecord loads and verifies a person's person.added and optional
// person.github_linked facts with their event positions and times.
func LoadPersonRecord(ctx context.Context, tx pgx.Tx, org, personID string) (PersonRecord, error) {
	q := queries.New(tx)
	addedRow, err := q.LatestEventByTypeSubject(ctx, queries.LatestEventByTypeSubjectParams{
		OrgID:   org,
		Type:    TypePersonAdded,
		Subject: personID,
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return PersonRecord{}, fmt.Errorf("person.added %q: %w", personID, ErrNotFound)
		}
		return PersonRecord{}, fmt.Errorf("facts: load person.added: %w", err)
	}
	if err := verifyRow(addedRow, org, TypePersonAdded, personID, WriterApp); err != nil {
		return PersonRecord{}, fmt.Errorf("facts: person.added seq %d: %w", addedRow.Seq, err)
	}
	added, err := DecodePersonAdded(addedRow.Body)
	if err != nil {
		return PersonRecord{}, fmt.Errorf("%w: facts: person.added seq %d payload: %v", ErrInvalid, addedRow.Seq, err)
	}
	if added.PersonID != personID {
		return PersonRecord{}, fmt.Errorf("%w: facts: person.added seq %d person_id does not match subject", ErrInvalid, addedRow.Seq)
	}
	rec := PersonRecord{
		Added:    added,
		AddedSeq: addedRow.Seq,
		AddedAt:  addedRow.At.UTC(),
	}
	linkRow, err := q.LatestEventByTypeSubject(ctx, queries.LatestEventByTypeSubjectParams{
		OrgID:   org,
		Type:    TypePersonGitHubLinked,
		Subject: personID,
	})
	switch {
	case err == nil:
		if err := verifyRow(linkRow, org, TypePersonGitHubLinked, personID, WriterApp); err != nil {
			return PersonRecord{}, fmt.Errorf("facts: person.github_linked seq %d: %w", linkRow.Seq, err)
		}
		link, err := DecodePersonGitHubLinked(linkRow.Body)
		if err != nil {
			return PersonRecord{}, fmt.Errorf("%w: facts: person.github_linked seq %d payload: %v", ErrInvalid, linkRow.Seq, err)
		}
		if link.PersonID != personID {
			return PersonRecord{}, fmt.Errorf("%w: facts: person.github_linked seq %d person_id does not match subject", ErrInvalid, linkRow.Seq)
		}
		rec.Link = &link
		rec.LinkSeq = linkRow.Seq
		rec.LinkAt = linkRow.At.UTC()
	case errors.Is(err, pgx.ErrNoRows):
	default:
		return PersonRecord{}, fmt.Errorf("facts: load person.github_linked: %w", err)
	}
	return rec, nil
}

// LoadPersonLinks loads and verifies every person.github_linked event for org
// and returns the latest linked identity per person.
func LoadPersonLinks(ctx context.Context, tx pgx.Tx, org string) (map[string]PersonGitHubLinked, error) {
	rows, err := tx.Query(ctx, `
		SELECT org_id, seq, at, type, actor, subject, writer, body, prev_hash, hash
		FROM public.events
		WHERE org_id = $1 AND type = $2
		ORDER BY seq ASC`, org, TypePersonGitHubLinked)
	if err != nil {
		return nil, fmt.Errorf("facts: load person.github_linked facts: %w", err)
	}
	defer rows.Close()
	out := map[string]PersonGitHubLinked{}
	for rows.Next() {
		var row queries.Event
		if err := rows.Scan(
			&row.OrgID, &row.Seq, &row.At, &row.Type, &row.Actor, &row.Subject,
			&row.Writer, &row.Body, &row.PrevHash, &row.Hash,
		); err != nil {
			return nil, fmt.Errorf("facts: scan person.github_linked: %w", err)
		}
		if err := verifyRow(row, org, TypePersonGitHubLinked, "", WriterApp); err != nil {
			return nil, fmt.Errorf("facts: person.github_linked seq %d: %w", row.Seq, err)
		}
		p, err := DecodePersonGitHubLinked(row.Body)
		if err != nil {
			return nil, fmt.Errorf("%w: facts: person.github_linked seq %d payload: %v", ErrInvalid, row.Seq, err)
		}
		if p.PersonID != row.Subject {
			return nil, fmt.Errorf("%w: facts: person.github_linked seq %d person_id does not match subject", ErrInvalid, row.Seq)
		}
		out[p.PersonID] = p
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("facts: read person.github_linked facts: %w", err)
	}
	return out, nil
}

// LatestCredentialRevoked loads and verifies the credential.revoked event for
// credentialID. It returns ErrNotFound when the credential is not revoked.
func LatestCredentialRevoked(ctx context.Context, tx pgx.Tx, org, credentialID string) (CredentialRevoked, error) {
	row, err := queries.New(tx).LatestEventByTypeSubject(ctx, queries.LatestEventByTypeSubjectParams{
		OrgID:   org,
		Type:    TypeCredentialRevoked,
		Subject: credentialID,
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return CredentialRevoked{}, fmt.Errorf("credential.revoked %q: %w", credentialID, ErrNotFound)
		}
		return CredentialRevoked{}, fmt.Errorf("facts: load credential.revoked: %w", err)
	}
	if err := verifyRow(row, org, TypeCredentialRevoked, credentialID, WriterApp); err != nil {
		return CredentialRevoked{}, fmt.Errorf("facts: credential.revoked seq %d: %w", row.Seq, err)
	}
	p, err := DecodeCredentialRevoked(row.Body)
	if err != nil {
		return CredentialRevoked{}, fmt.Errorf("%w: facts: credential.revoked seq %d payload: %v", ErrInvalid, row.Seq, err)
	}
	if p.CredentialID != credentialID {
		return CredentialRevoked{}, fmt.Errorf("%w: facts: credential.revoked seq %d credential_id does not match subject", ErrInvalid, row.Seq)
	}
	return p, nil
}

// CredentialAssertions loads and verifies every credential.asserted event for
// credentialID in log order.
func CredentialAssertions(ctx context.Context, tx pgx.Tx, org, credentialID string) ([]CredentialAssertedEvent, error) {
	rows, err := queries.New(tx).EventsByTypeSubject(ctx, queries.EventsByTypeSubjectParams{
		OrgID:   org,
		Type:    TypeCredentialAsserted,
		Subject: credentialID,
	})
	if err != nil {
		return nil, fmt.Errorf("facts: load credential.asserted: %w", err)
	}
	out := make([]CredentialAssertedEvent, 0, len(rows))
	for _, row := range rows {
		if err := verifyRow(row, org, TypeCredentialAsserted, credentialID, WriterApp); err != nil {
			return nil, fmt.Errorf("facts: credential.asserted seq %d: %w", row.Seq, err)
		}
		p, err := DecodeCredentialAsserted(row.Body)
		if err != nil {
			return nil, fmt.Errorf("%w: facts: credential.asserted seq %d payload: %v", ErrInvalid, row.Seq, err)
		}
		if p.CredentialID != credentialID {
			return nil, fmt.Errorf("%w: facts: credential.asserted seq %d credential_id does not match subject", ErrInvalid, row.Seq)
		}
		out = append(out, CredentialAssertedEvent{Seq: row.Seq, At: row.At.UTC(), Payload: p})
	}
	return out, nil
}

// CredentialCounterRegressions loads and verifies every
// credential.counter_regression event for credentialID in log order.
func CredentialCounterRegressions(ctx context.Context, tx pgx.Tx, org, credentialID string) ([]CredentialCounterRegressionEvent, error) {
	rows, err := queries.New(tx).EventsByTypeSubject(ctx, queries.EventsByTypeSubjectParams{
		OrgID:   org,
		Type:    TypeCredentialCounterRegression,
		Subject: credentialID,
	})
	if err != nil {
		return nil, fmt.Errorf("facts: load credential.counter_regression: %w", err)
	}
	out := make([]CredentialCounterRegressionEvent, 0, len(rows))
	for _, row := range rows {
		if err := verifyRow(row, org, TypeCredentialCounterRegression, credentialID, WriterApp); err != nil {
			return nil, fmt.Errorf("facts: credential.counter_regression seq %d: %w", row.Seq, err)
		}
		p, err := DecodeCredentialCounterRegression(row.Body)
		if err != nil {
			return nil, fmt.Errorf("%w: facts: credential.counter_regression seq %d payload: %v", ErrInvalid, row.Seq, err)
		}
		if p.CredentialID != credentialID {
			return nil, fmt.Errorf("%w: facts: credential.counter_regression seq %d credential_id does not match subject", ErrInvalid, row.Seq)
		}
		out = append(out, CredentialCounterRegressionEvent{Seq: row.Seq, At: row.At.UTC(), Payload: p})
	}
	return out, nil
}

// CredentialTimeline loads and verifies the asserted and regression events for
// credentialID, merged in log sequence order.
func CredentialTimeline(ctx context.Context, tx pgx.Tx, org, credentialID string) ([]CredentialTimelineEntry, error) {
	assertions, err := CredentialAssertions(ctx, tx, org, credentialID)
	if err != nil {
		return nil, err
	}
	regressions, err := CredentialCounterRegressions(ctx, tx, org, credentialID)
	if err != nil {
		return nil, err
	}
	out := make([]CredentialTimelineEntry, 0, len(assertions)+len(regressions))
	ai, ri := 0, 0
	for ai < len(assertions) || ri < len(regressions) {
		nextAsserted := ai < len(assertions) && (ri >= len(regressions) || assertions[ai].Seq < regressions[ri].Seq)
		if nextAsserted {
			a := assertions[ai]
			payload := a.Payload
			out = append(out, CredentialTimelineEntry{
				Seq:      a.Seq,
				At:       a.At,
				Type:     TypeCredentialAsserted,
				Asserted: &payload,
			})
			ai++
			continue
		}
		r := regressions[ri]
		payload := r.Payload
		out = append(out, CredentialTimelineEntry{
			Seq:        r.Seq,
			At:         r.At,
			Type:       TypeCredentialCounterRegression,
			Regression: &payload,
		})
		ri++
	}
	return out, nil
}

// LoadCredentialState loads and verifies the full fact state of one credential:
// its enrollment, optional revocation, assertion/regression timeline and
// resulting sign counter. Any timeline inconsistency fails closed with
// ErrInvalid.
func LoadCredentialState(ctx context.Context, tx pgx.Tx, org, credentialID string) (CredentialState, error) {
	enrolled, enrolledSeq, enrolledAt, err := latestCredentialEnrolledWithSeq(ctx, tx, org, credentialID)
	if err != nil {
		return CredentialState{}, err
	}
	revokedRows, err := queries.New(tx).EventsByTypeSubject(ctx, queries.EventsByTypeSubjectParams{
		OrgID:   org,
		Type:    TypeCredentialRevoked,
		Subject: credentialID,
	})
	if err != nil {
		return CredentialState{}, fmt.Errorf("facts: load credential.revoked: %w", err)
	}
	if len(revokedRows) > 1 {
		return CredentialState{}, fmt.Errorf("%w: facts: credential %q has more than one revocation", ErrInvalid, credentialID)
	}
	state := CredentialState{Enrolled: enrolled, EnrolledSeq: enrolledSeq, EnrolledAt: enrolledAt}
	if len(revokedRows) == 1 {
		row := revokedRows[0]
		if err := verifyRow(row, org, TypeCredentialRevoked, credentialID, WriterApp); err != nil {
			return CredentialState{}, fmt.Errorf("facts: credential.revoked seq %d: %w", row.Seq, err)
		}
		p, err := DecodeCredentialRevoked(row.Body)
		if err != nil {
			return CredentialState{}, fmt.Errorf("%w: facts: credential.revoked seq %d payload: %v", ErrInvalid, row.Seq, err)
		}
		if p.CredentialID != credentialID {
			return CredentialState{}, fmt.Errorf("%w: facts: credential.revoked seq %d credential_id does not match subject", ErrInvalid, row.Seq)
		}
		if row.Seq <= enrolledSeq {
			return CredentialState{}, fmt.Errorf("%w: facts: credential.revoked seq %d precedes enrollment seq %d", ErrInvalid, row.Seq, enrolledSeq)
		}
		state.Revoked = true
		state.RevokedSeq = row.Seq
		state.RevokedAt = row.At.UTC()
	}
	timeline, err := CredentialTimeline(ctx, tx, org, credentialID)
	if err != nil {
		return CredentialState{}, err
	}
	var current uint32
	for _, entry := range timeline {
		if entry.Seq <= enrolledSeq {
			return CredentialState{}, fmt.Errorf("%w: facts: credential %q timeline seq %d precedes enrollment seq %d", ErrInvalid, credentialID, entry.Seq, enrolledSeq)
		}
		if state.Revoked && entry.Seq > state.RevokedSeq && entry.Type == TypeCredentialAsserted {
			return CredentialState{}, fmt.Errorf("%w: facts: credential %q asserted after revocation at seq %d", ErrInvalid, credentialID, entry.Seq)
		}
		switch entry.Type {
		case TypeCredentialAsserted:
			p := entry.Asserted
			if p.PersonID != enrolled.PersonID {
				return CredentialState{}, fmt.Errorf("%w: facts: credential.asserted seq %d person does not match enrollment", ErrInvalid, entry.Seq)
			}
			presented := uint32(p.SignCount)
			if !CounterAccepted(current, presented) {
				return CredentialState{}, fmt.Errorf("%w: facts: credential.asserted seq %d sign_count does not follow the counter timeline", ErrInvalid, entry.Seq)
			}
			current = presented
			state.Assertions = append(state.Assertions, CredentialAssertedEvent{Seq: entry.Seq, At: entry.At, Payload: *p})
		case TypeCredentialCounterRegression:
			p := entry.Regression
			if p.PersonID != enrolled.PersonID {
				return CredentialState{}, fmt.Errorf("%w: facts: credential.counter_regression seq %d person does not match enrollment", ErrInvalid, entry.Seq)
			}
			if p.StoredSignCount != int64(current) || !CounterRegression(current, uint32(p.PresentedSignCount)) {
				return CredentialState{}, fmt.Errorf("%w: facts: credential.counter_regression seq %d does not match the counter timeline", ErrInvalid, entry.Seq)
			}
			state.Regressions = append(state.Regressions, CredentialCounterRegressionEvent{Seq: entry.Seq, At: entry.At, Payload: *p})
		}
	}
	state.SignCount = current
	return state, nil
}

// LatestSessionStarted loads and verifies the session.started event for
// sessionID.
func LatestSessionStarted(ctx context.Context, tx pgx.Tx, org, sessionID string) (SessionStarted, error) {
	row, err := queries.New(tx).LatestEventByTypeSubject(ctx, queries.LatestEventByTypeSubjectParams{
		OrgID:   org,
		Type:    TypeSessionStarted,
		Subject: sessionID,
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return SessionStarted{}, fmt.Errorf("session.started %q: %w", sessionID, ErrNotFound)
		}
		return SessionStarted{}, fmt.Errorf("facts: load session.started: %w", err)
	}
	if err := verifyRow(row, org, TypeSessionStarted, sessionID, WriterApp); err != nil {
		return SessionStarted{}, fmt.Errorf("facts: session.started seq %d: %w", row.Seq, err)
	}
	p, err := DecodeSessionStarted(row.Body)
	if err != nil {
		return SessionStarted{}, fmt.Errorf("%w: facts: session.started seq %d payload: %v", ErrInvalid, row.Seq, err)
	}
	if p.SessionID != sessionID {
		return SessionStarted{}, fmt.Errorf("%w: facts: session.started seq %d session_id does not match subject", ErrInvalid, row.Seq)
	}
	if !time.Unix(p.ExpiresAt, 0).After(row.At) {
		return SessionStarted{}, fmt.Errorf("%w: facts: session.started seq %d expires_at is not after the event time", ErrInvalid, row.Seq)
	}
	return p, nil
}

// LatestSessionEnded loads and verifies the session.ended event for sessionID.
// It returns ErrNotFound when the session has not ended.
func LatestSessionEnded(ctx context.Context, tx pgx.Tx, org, sessionID string) (SessionEnded, error) {
	row, err := queries.New(tx).LatestEventByTypeSubject(ctx, queries.LatestEventByTypeSubjectParams{
		OrgID:   org,
		Type:    TypeSessionEnded,
		Subject: sessionID,
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return SessionEnded{}, fmt.Errorf("session.ended %q: %w", sessionID, ErrNotFound)
		}
		return SessionEnded{}, fmt.Errorf("facts: load session.ended: %w", err)
	}
	if err := verifyRow(row, org, TypeSessionEnded, sessionID, WriterApp); err != nil {
		return SessionEnded{}, fmt.Errorf("facts: session.ended seq %d: %w", row.Seq, err)
	}
	p, err := DecodeSessionEnded(row.Body)
	if err != nil {
		return SessionEnded{}, fmt.Errorf("%w: facts: session.ended seq %d payload: %v", ErrInvalid, row.Seq, err)
	}
	if p.SessionID != sessionID {
		return SessionEnded{}, fmt.Errorf("%w: facts: session.ended seq %d session_id does not match subject", ErrInvalid, row.Seq)
	}
	return p, nil
}
