package facts

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/bulkhead-labs/merge-checkers/internal/store/queries"
)

// RosterPerson is one person's verified roster state at a log position.
type RosterPerson struct {
	PersonID     string
	AddedSeq     int64
	AddedAt      time.Time
	AddedVersion int64 // 0 = legacy person.added roles; 2 = new-style access
	LegacyRoles  []string
	Access       *Access
	AccessSeq    int64 // seq of the latest access event (legacy person.added or roles_set)
	ProposalID   string
	Removed      bool
	RemovedSeq   int64
	RemovedAt    time.Time
	RemovedCreds []string
}

// EffectiveRoles returns the role ids this person holds from grants (or the
// legacy person.added roles when no roles_set exists), sorted and unique.
func (p RosterPerson) EffectiveRoles() []string {
	if p.Access != nil {
		seen := map[string]bool{}
		for _, g := range p.Access.Grants {
			seen[g.Role] = true
		}
		out := make([]string, 0, len(seen))
		for role := range seen {
			out = append(out, role)
		}
		sort.Strings(out)
		return out
	}
	out := append([]string(nil), p.LegacyRoles...)
	sort.Strings(out)
	return out
}

// HasRole reports whether the person has role at this roster position. End
// dates are checked separately by HasRoleAt or authz.Can.
func (p RosterPerson) HasRole(role string) bool {
	if p.Removed {
		return false
	}
	if p.Access != nil {
		for _, g := range p.Access.Grants {
			if g.Role == role {
				return true
			}
		}
		return false
	}
	return slices.Contains(p.LegacyRoles, role)
}

// HasRoleAt reports whether the person has role at Unix time at, honoring
// grant end dates (a grant stops at the exact ends_at second).
func (p RosterPerson) HasRoleAt(role string, at time.Time) bool {
	if p.Removed {
		return false
	}
	if p.Access != nil {
		for _, g := range p.Access.Grants {
			if g.Role != role {
				continue
			}
			if g.EndsAt != 0 && at.Unix() >= g.EndsAt {
				continue
			}
			return true
		}
		return false
	}
	return slices.Contains(p.LegacyRoles, role)
}

// Roster is the verified roster for an org at a log position.
type Roster struct {
	Org    string
	MaxSeq int64
	People map[string]RosterPerson
}

// PersonIDs returns the people in stable sorted order.
func (r Roster) PersonIDs() []string {
	out := make([]string, 0, len(r.People))
	for id := range r.People {
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

type rosterState struct {
	personID      string
	addedSeq      int64
	addedAt       time.Time
	addedVersion  int64
	legacyRoles   []string
	access        *Access
	accessSeq     int64
	proposalID    string
	lastAccessSeq int64
	removedSeq    int64
	removedAt     time.Time
	removedCreds  []string
}

type accessFactKey struct {
	personID string
	seq      int64
}

type accessFact struct {
	personID    string
	seq         int64
	at          time.Time
	payload     PersonRolesSet
	accessBytes []byte
}

func copyAccess(a Access) Access {
	out := Access{
		Grants:   make([]Grant, len(a.Grants)),
		Switches: make([]PermissionSwitch, len(a.Switches)),
	}
	for i, g := range a.Grants {
		out.Grants[i] = g
		if g.Repos != nil {
			out.Grants[i].Repos = append([]RepoRef(nil), g.Repos...)
		}
	}
	for i, s := range a.Switches {
		out.Switches[i] = s
		if s.Repos != nil {
			out.Switches[i].Repos = append([]RepoRef(nil), s.Repos...)
		}
	}
	return out
}

// LoadRoster loads and verifies every person.added, person.roles_set and
// person.removed fact for org with seq <= maxSeq (maxSeq 0 means every
// event) in log order, cross-checks them against the persons and
// person_access projection rows at that position, and returns the roster.
// Any hash, copied-column, writer, payload, sequence (wrong previous_seq,
// duplicate add/removal, event after removal) or projection mismatch fails
// closed with ErrInvalid.
func LoadRoster(ctx context.Context, tx pgx.Tx, org string, maxSeq int64) (Roster, error) {
	rows, err := tx.Query(ctx, `
		SELECT org_id, seq, at, type, actor, subject, writer, body, prev_hash, hash
		FROM public.events
		WHERE org_id = $1 AND type IN ($2, $3, $4)
		  AND ($5::bigint = 0 OR seq <= $5::bigint)
		ORDER BY seq ASC`,
		org, TypePersonAdded, TypePersonRolesSet, TypePersonRemoved, maxSeq)
	if err != nil {
		return Roster{}, fmt.Errorf("facts: load roster events: %w", err)
	}
	defer rows.Close()

	states := map[string]*rosterState{}
	accessFacts := map[accessFactKey]accessFact{}
	order := make([]string, 0)
	for rows.Next() {
		var row queries.Event
		if err := rows.Scan(
			&row.OrgID, &row.Seq, &row.At, &row.Type, &row.Actor, &row.Subject,
			&row.Writer, &row.Body, &row.PrevHash, &row.Hash,
		); err != nil {
			return Roster{}, fmt.Errorf("facts: scan roster event: %w", err)
		}
		if err := verifyRow(row, org, row.Type, "", WriterApp); err != nil {
			return Roster{}, fmt.Errorf("facts: %s seq %d: %w", row.Type, row.Seq, err)
		}
		switch row.Type {
		case TypePersonAdded:
			p, err := DecodePersonAdded(row.Body)
			if err != nil {
				return Roster{}, fmt.Errorf("%w: facts: person.added seq %d payload: %v", ErrInvalid, row.Seq, err)
			}
			if row.Subject != p.PersonID {
				return Roster{}, fmt.Errorf("%w: facts: person.added seq %d subject does not match person_id", ErrInvalid, row.Seq)
			}
			if _, dup := states[p.PersonID]; dup {
				return Roster{}, fmt.Errorf("%w: facts: duplicate person.added for %s", ErrInvalid, p.PersonID)
			}
			st := &rosterState{
				personID: p.PersonID, addedSeq: row.Seq, addedAt: row.At.UTC(),
				addedVersion: p.AccessVersion,
			}
			if p.AccessVersion == 2 {
				st.legacyRoles = []string{}
			} else {
				st.legacyRoles = append([]string(nil), p.Roles...)
				st.lastAccessSeq = row.Seq
				st.accessSeq = row.Seq
			}
			states[p.PersonID] = st
			order = append(order, p.PersonID)
		case TypePersonRolesSet:
			p, err := DecodePersonRolesSet(row.Body)
			if err != nil {
				return Roster{}, fmt.Errorf("%w: facts: person.roles_set seq %d payload: %v", ErrInvalid, row.Seq, err)
			}
			if row.Subject != p.PersonID {
				return Roster{}, fmt.Errorf("%w: facts: person.roles_set seq %d subject does not match person_id", ErrInvalid, row.Seq)
			}
			st := states[p.PersonID]
			if st == nil {
				return Roster{}, fmt.Errorf("%w: facts: person.roles_set seq %d for unknown person", ErrInvalid, row.Seq)
			}
			if st.removedSeq > 0 {
				return Roster{}, fmt.Errorf("%w: facts: person.roles_set seq %d after person.removed seq %d", ErrInvalid, row.Seq, st.removedSeq)
			}
			if p.PreviousSeq != st.lastAccessSeq {
				return Roster{}, fmt.Errorf("%w: facts: person.roles_set seq %d previous_seq %d does not match latest access seq %d", ErrInvalid, row.Seq, p.PreviousSeq, st.lastAccessSeq)
			}
			copy := copyAccess(p.Access)
			st.access = &copy
			st.accessSeq = row.Seq
			st.proposalID = p.ProposalID
			st.lastAccessSeq = row.Seq
			access, err := CanonicalAccessBytes(p.Access)
			if err != nil {
				return Roster{}, fmt.Errorf("%w: facts: person.roles_set seq %d access bytes: %v", ErrInvalid, row.Seq, err)
			}
			accessFacts[accessFactKey{personID: p.PersonID, seq: row.Seq}] = accessFact{
				personID: p.PersonID, seq: row.Seq, at: row.At.UTC(),
				payload: p, accessBytes: access,
			}
		case TypePersonRemoved:
			p, err := DecodePersonRemoved(row.Body)
			if err != nil {
				return Roster{}, fmt.Errorf("%w: facts: person.removed seq %d payload: %v", ErrInvalid, row.Seq, err)
			}
			if row.Subject != p.PersonID {
				return Roster{}, fmt.Errorf("%w: facts: person.removed seq %d subject does not match person_id", ErrInvalid, row.Seq)
			}
			st := states[p.PersonID]
			if st == nil {
				return Roster{}, fmt.Errorf("%w: facts: person.removed seq %d for unknown person", ErrInvalid, row.Seq)
			}
			if st.removedSeq > 0 {
				return Roster{}, fmt.Errorf("%w: facts: person.removed seq %d for already removed person", ErrInvalid, row.Seq)
			}
			if st.lastAccessSeq < 1 || p.PreviousSeq != st.lastAccessSeq {
				return Roster{}, fmt.Errorf("%w: facts: person.removed seq %d previous_seq %d does not match latest access seq %d", ErrInvalid, row.Seq, p.PreviousSeq, st.lastAccessSeq)
			}
			st.removedSeq = row.Seq
			st.removedAt = row.At.UTC()
			st.removedCreds = append([]string(nil), p.RevokedCredentialIDs...)
		}
	}
	if err := rows.Err(); err != nil {
		return Roster{}, fmt.Errorf("facts: read roster events: %w", err)
	}
	for _, id := range order {
		st := states[id]
		if st.addedVersion == 2 && st.access == nil {
			// A v2 person.added must be paired with person.roles_set in the
			// same transaction. When replaying to an earlier position inside
			// that transaction (maxSeq cuts between the pair), the later
			// event exists and the person is simply not yet given access;
			// anything else is a malformed log.
			if maxSeq == 0 {
				return Roster{}, fmt.Errorf("%w: facts: v2 person.added for %s has no following person.roles_set", ErrInvalid, id)
			}
			var later bool
			if err := tx.QueryRow(ctx, `
				SELECT EXISTS (
					SELECT 1 FROM public.events
					WHERE org_id = $1 AND type = $2 AND subject = $3 AND seq > $4
				)`, org, TypePersonRolesSet, id, maxSeq).Scan(&later); err != nil {
				return Roster{}, fmt.Errorf("facts: check later person.roles_set: %w", err)
			}
			if !later {
				return Roster{}, fmt.Errorf("%w: facts: v2 person.added for %s has no following person.roles_set", ErrInvalid, id)
			}
		}
	}

	// Cross-check the persons projection rows in the same seq range.
	projRows, err := queries.New(tx).ListPersonsByOrg(ctx, org)
	if err != nil {
		return Roster{}, fmt.Errorf("facts: list persons: %w", err)
	}
	matched := make(map[string]bool, len(states))
	for _, row := range projRows {
		if maxSeq > 0 && row.AddedSeq > maxSeq {
			continue
		}
		st := states[row.PersonID]
		if st == nil {
			return Roster{}, fmt.Errorf("%w: facts: persons row %s has no person.added fact", ErrInvalid, row.PersonID)
		}
		if st.addedSeq != row.AddedSeq || !st.addedAt.Equal(row.AddedAt.UTC()) {
			return Roster{}, fmt.Errorf("%w: facts: persons row %s does not match person.added fact", ErrInvalid, row.PersonID)
		}
		if st.addedVersion == 2 {
			if len(row.Roles) != 0 {
				return Roster{}, fmt.Errorf("%w: facts: persons row %s roles do not match v2 person.added", ErrInvalid, row.PersonID)
			}
		} else if !slices.Equal(st.legacyRoles, row.Roles) {
			return Roster{}, fmt.Errorf("%w: facts: persons row %s roles do not match person.added fact", ErrInvalid, row.PersonID)
		}
		rowRemovedInRange := row.RemovedSeq.Valid && (maxSeq == 0 || row.RemovedSeq.Int64 <= maxSeq)
		if st.removedSeq > 0 {
			if !rowRemovedInRange || row.RemovedSeq.Int64 != st.removedSeq ||
				!row.RemovedAt.Valid || !row.RemovedAt.Time.UTC().Equal(st.removedAt) {
				return Roster{}, fmt.Errorf("%w: facts: persons row %s removed columns do not match person.removed fact", ErrInvalid, row.PersonID)
			}
		} else if rowRemovedInRange {
			return Roster{}, fmt.Errorf("%w: facts: persons row %s has removal columns without a person.removed fact", ErrInvalid, row.PersonID)
		}
		matched[row.PersonID] = true
	}
	for id := range states {
		if !matched[id] {
			return Roster{}, fmt.Errorf("%w: facts: person.added %s has no persons projection row", ErrInvalid, id)
		}
	}

	// Cross-check person_access rows in the same seq range.
	accessRows, err := queries.New(tx).ListPersonAccessForOrg(ctx, org)
	if err != nil {
		return Roster{}, fmt.Errorf("facts: list person_access: %w", err)
	}
	matchedAccess := make(map[accessFactKey]bool, len(accessFacts))
	for _, row := range accessRows {
		if row.OrgID != org {
			return Roster{}, fmt.Errorf("%w: facts: person_access row has wrong org", ErrInvalid)
		}
		if maxSeq > 0 && row.Seq > maxSeq {
			continue
		}
		key := accessFactKey{personID: row.PersonID, seq: row.Seq}
		fact, ok := accessFacts[key]
		if !ok {
			return Roster{}, fmt.Errorf("%w: facts: person_access row %s seq %d has no person.roles_set fact", ErrInvalid, row.PersonID, row.Seq)
		}
		if row.PreviousSeq != fact.payload.PreviousSeq ||
			row.ProposalID != fact.payload.ProposalID ||
			row.AuthorityPermission != fact.payload.Authority.Permission ||
			row.AuthoritySeq != fact.payload.Authority.Seq ||
			!bytes.Equal(row.Access, fact.accessBytes) ||
			!row.At.Equal(fact.at) {
			return Roster{}, fmt.Errorf("%w: facts: person_access row %s seq %d does not match person.roles_set fact", ErrInvalid, row.PersonID, row.Seq)
		}
		matchedAccess[key] = true
	}
	for key := range accessFacts {
		if !matchedAccess[key] {
			return Roster{}, fmt.Errorf("%w: facts: person.roles_set %s seq %d has no person_access projection row", ErrInvalid, key.personID, key.seq)
		}
	}

	roster := Roster{Org: org, MaxSeq: maxSeq, People: make(map[string]RosterPerson, len(states))}
	for id, st := range states {
		rp := RosterPerson{
			PersonID: st.personID, AddedSeq: st.addedSeq, AddedAt: st.addedAt,
			AddedVersion: st.addedVersion,
			LegacyRoles:  append([]string(nil), st.legacyRoles...),
			AccessSeq:    st.accessSeq,
			ProposalID:   st.proposalID,
			Removed:      st.removedSeq > 0,
			RemovedSeq:   st.removedSeq,
			RemovedAt:    st.removedAt,
			RemovedCreds: append([]string(nil), st.removedCreds...),
		}
		if st.access != nil {
			a := copyAccess(*st.access)
			rp.Access = &a
		}
		roster.People[id] = rp
	}
	return roster, nil
}

// RepoIdentity is one verified repo.identified fact.
type RepoIdentity struct {
	ID   int64
	Name string
	Seq  int64
	At   time.Time
}

// RepoIndex is the verified repo identity index. LookupID resolves a repo
// name case-insensitively to the current GitHub repo ID (only the latest
// identified name for an ID resolves; a rename keeps its ID, and a new repo
// reusing an old name gets a new ID).
type RepoIndex struct {
	Org          string
	byID         map[int64]RepoIdentity
	latestByName map[string]RepoIdentity
}

// LookupID resolves name (case-insensitive) to the current identified repo ID.
// Unknown names and names no longer current for their ID return false.
func (idx RepoIndex) LookupID(name string) (int64, bool) {
	latest, ok := idx.latestByName[strings.ToLower(name)]
	if !ok {
		return 0, false
	}
	cur, ok := idx.byID[latest.ID]
	if !ok || !strings.EqualFold(cur.Name, name) {
		return 0, false
	}
	return latest.ID, true
}

// CurrentName returns the latest identified name for id.
func (idx RepoIndex) CurrentName(id int64) (string, bool) {
	cur, ok := idx.byID[id]
	if !ok {
		return "", false
	}
	return cur.Name, true
}

// All returns one current identity per identified repo ID, sorted by ID.
func (idx RepoIndex) All() []RepoIdentity {
	out := make([]RepoIdentity, 0, len(idx.byID))
	for _, cur := range idx.byID {
		out = append(out, cur)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// LoadRepoIndex loads and verifies every repo.identified fact for org and
// cross-checks the repo_identities projection rows. Any mismatch fails closed
// with ErrInvalid.
func LoadRepoIndex(ctx context.Context, tx pgx.Tx, org string) (RepoIndex, error) {
	rows, err := tx.Query(ctx, `
		SELECT org_id, seq, at, type, actor, subject, writer, body, prev_hash, hash
		FROM public.events
		WHERE org_id = $1 AND type = $2
		ORDER BY seq ASC`, org, TypeRepoIdentified)
	if err != nil {
		return RepoIndex{}, fmt.Errorf("facts: load repo identities: %w", err)
	}
	defer rows.Close()
	idx := RepoIndex{Org: org, byID: map[int64]RepoIdentity{}, latestByName: map[string]RepoIdentity{}}
	factsByKey := map[struct {
		id  int64
		seq int64
	}]RepoIdentity{}
	for rows.Next() {
		var row queries.Event
		if err := rows.Scan(
			&row.OrgID, &row.Seq, &row.At, &row.Type, &row.Actor, &row.Subject,
			&row.Writer, &row.Body, &row.PrevHash, &row.Hash,
		); err != nil {
			return RepoIndex{}, fmt.Errorf("facts: scan repo identity: %w", err)
		}
		if err := verifyRow(row, org, TypeRepoIdentified, "", WriterApp); err != nil {
			return RepoIndex{}, fmt.Errorf("facts: repo.identified seq %d: %w", row.Seq, err)
		}
		p, err := DecodeRepoIdentified(row.Body)
		if err != nil {
			return RepoIndex{}, fmt.Errorf("%w: facts: repo.identified seq %d payload: %v", ErrInvalid, row.Seq, err)
		}
		if row.Subject != p.Name {
			return RepoIndex{}, fmt.Errorf("%w: facts: repo.identified seq %d subject does not match name", ErrInvalid, row.Seq)
		}
		ri := RepoIdentity{ID: p.ID, Name: p.Name, Seq: row.Seq, At: row.At.UTC()}
		idx.byID[p.ID] = ri
		idx.latestByName[strings.ToLower(p.Name)] = ri
		factsByKey[struct {
			id  int64
			seq int64
		}{p.ID, row.Seq}] = ri
	}
	if err := rows.Err(); err != nil {
		return RepoIndex{}, fmt.Errorf("facts: read repo identities: %w", err)
	}

	projRows, err := queries.New(tx).ListRepoIdentitiesForOrg(ctx, org)
	if err != nil {
		return RepoIndex{}, fmt.Errorf("facts: list repo_identities: %w", err)
	}
	matched := make(map[struct {
		id  int64
		seq int64
	}]bool, len(factsByKey))
	for _, row := range projRows {
		if row.OrgID != org {
			return RepoIndex{}, fmt.Errorf("%w: facts: repo_identities row has wrong org", ErrInvalid)
		}
		key := struct {
			id  int64
			seq int64
		}{row.RepoID, row.Seq}
		fact, ok := factsByKey[key]
		if !ok {
			return RepoIndex{}, fmt.Errorf("%w: facts: repo_identities row %d seq %d has no repo.identified fact", ErrInvalid, row.RepoID, row.Seq)
		}
		if row.Name != fact.Name || !row.At.Equal(fact.At) {
			return RepoIndex{}, fmt.Errorf("%w: facts: repo_identities row %d seq %d does not match repo.identified fact", ErrInvalid, row.RepoID, row.Seq)
		}
		matched[key] = true
	}
	for key := range factsByKey {
		if !matched[key] {
			return RepoIndex{}, fmt.Errorf("%w: facts: repo.identified %d seq %d has no repo_identities projection row", ErrInvalid, key.id, key.seq)
		}
	}
	return idx, nil
}

// LatestRepoIdentity loads and verifies the latest repo.identified event for
// name (case-insensitive). found is false when the org has no such event.
func LatestRepoIdentity(ctx context.Context, tx pgx.Tx, org, name string) (RepoIdentified, bool, error) {
	row, err := queries.New(tx).LatestEventByTypeSubjectFold(ctx, queries.LatestEventByTypeSubjectFoldParams{
		OrgID: org,
		Type:  TypeRepoIdentified,
		Lower: name,
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return RepoIdentified{}, false, nil
		}
		return RepoIdentified{}, false, fmt.Errorf("facts: load repo.identified: %w", err)
	}
	if err := verifyRow(row, org, TypeRepoIdentified, "", WriterApp); err != nil {
		return RepoIdentified{}, false, fmt.Errorf("facts: repo.identified seq %d: %w", row.Seq, err)
	}
	p, err := DecodeRepoIdentified(row.Body)
	if err != nil {
		return RepoIdentified{}, false, fmt.Errorf("%w: facts: repo.identified seq %d payload: %v", ErrInvalid, row.Seq, err)
	}
	if row.Subject != p.Name || !strings.EqualFold(p.Name, name) {
		return RepoIdentified{}, false, fmt.Errorf("%w: facts: repo.identified seq %d subject does not match name", ErrInvalid, row.Seq)
	}
	return p, true, nil
}

// LatestRepoIdentityByID loads and verifies the latest repo.identified event
// for id. found is false when the org has no repo.identified event for id.
func LatestRepoIdentityByID(ctx context.Context, tx pgx.Tx, org string, id int64) (RepoIdentified, bool, error) {
	if id < 1 || id > MaxSafeInteger {
		return RepoIdentified{}, false, nil
	}
	rows, err := tx.Query(ctx, `
		SELECT org_id, seq, at, type, actor, subject, writer, body, prev_hash, hash
		FROM public.events
		WHERE org_id = $1 AND type = $2
		ORDER BY seq DESC`, org, TypeRepoIdentified)
	if err != nil {
		return RepoIdentified{}, false, fmt.Errorf("facts: load repo.identified by id: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var row queries.Event
		if err := rows.Scan(
			&row.OrgID, &row.Seq, &row.At, &row.Type, &row.Actor, &row.Subject,
			&row.Writer, &row.Body, &row.PrevHash, &row.Hash,
		); err != nil {
			return RepoIdentified{}, false, fmt.Errorf("facts: scan repo.identified by id: %w", err)
		}
		if err := verifyRow(row, org, TypeRepoIdentified, "", WriterApp); err != nil {
			return RepoIdentified{}, false, fmt.Errorf("facts: repo.identified seq %d: %w", row.Seq, err)
		}
		p, err := DecodeRepoIdentified(row.Body)
		if err != nil {
			return RepoIdentified{}, false, fmt.Errorf("%w: facts: repo.identified seq %d payload: %v", ErrInvalid, row.Seq, err)
		}
		if row.Subject != p.Name {
			return RepoIdentified{}, false, fmt.Errorf("%w: facts: repo.identified seq %d subject does not match name", ErrInvalid, row.Seq)
		}
		if p.ID == id {
			return p, true, nil
		}
	}
	if err := rows.Err(); err != nil {
		return RepoIdentified{}, false, fmt.Errorf("facts: read repo.identified by id: %w", err)
	}
	return RepoIdentified{}, false, nil
}

// RepoIdentityCurrent reports whether the latest verified repo.identified
// event for name (case-insensitive) names id and the latest verified
// repo.identified event for id names name (case-insensitive). Ingest and the
// reconciler write a new identity event unless both hold, so an app -> web ->
// app rename round trip writes a fresh app event and becomes current again.
func RepoIdentityCurrent(ctx context.Context, tx pgx.Tx, org, name string, id int64) (bool, error) {
	if id <= 0 {
		return false, nil
	}
	byName, found, err := LatestRepoIdentity(ctx, tx, org, name)
	if err != nil || !found || byName.ID != id {
		return false, err
	}
	byID, found, err := LatestRepoIdentityByID(ctx, tx, org, id)
	if err != nil || !found {
		return false, err
	}
	return strings.EqualFold(byID.Name, name), nil
}
