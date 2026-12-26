package proposals

import (
	"context"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/store/queries"
)

func approvedLogins(ctx context.Context, tx pgx.Tx, org string) (map[string]string, error) {
	ids, err := queries.New(tx).ListAppliedPersonAddProposalsForOrg(ctx, org)
	if err != nil {
		return nil, fmt.Errorf("proposals: list applied person.add proposals: %w", err)
	}
	out := make(map[string]string, len(ids))
	for _, id := range ids {
		v, err := LoadVerified(ctx, tx, org, id)
		if err != nil {
			return nil, err
		}
		if v.Action.Action != "person.add" || v.Applied == nil || v.Applied.Applied.PersonID == "" {
			return nil, fmt.Errorf("%w: applied person.add %s is malformed", facts.ErrInvalid, id)
		}
		if err := facts.ValidateGitHubLogin(v.Action.GitHubLogin); err != nil {
			return nil, fmt.Errorf("%w: person.add approved login: %v", facts.ErrInvalid, err)
		}
		personID := v.Applied.Applied.PersonID
		if _, dup := out[personID]; dup {
			return nil, fmt.Errorf("%w: multiple applied person.add proposals for %s", facts.ErrInvalid, personID)
		}
		out[personID] = v.Action.GitHubLogin
	}
	return out, nil
}

// ApprovedLogin returns the GitHub login signed by the applied person.add
// proposal that created personID. The proposal is re-loaded with LoadVerified
// so its signatures, quorum, event chain and projections are re-checked, and
// its applied person id must equal personID. No matching applied proposal is
// facts.ErrNotFound; any mismatch or tampered fact is facts.ErrInvalid.
func ApprovedLogin(ctx context.Context, tx pgx.Tx, org, personID string) (string, error) {
	if err := facts.ValidatePersonID(personID); err != nil {
		return "", fmt.Errorf("%w: approved login person_id: %v", facts.ErrInvalid, err)
	}
	logins, err := approvedLogins(ctx, tx, org)
	if err != nil {
		return "", err
	}
	login, ok := logins[personID]
	if !ok {
		return "", fmt.Errorf("approved login for %s: %w", personID, facts.ErrNotFound)
	}
	return login, nil
}

// LoginTaken reports whether login is already held by a linked person or was
// approved for a person still waiting to link, ignoring case.
func LoginTaken(ctx context.Context, tx pgx.Tx, org, login string) (bool, error) {
	if err := facts.ValidateGitHubLogin(login); err != nil {
		return false, fmt.Errorf("%w: %v", facts.ErrInvalid, err)
	}
	people, err := facts.LoadPersonAddedFacts(ctx, tx, org, 0)
	if err != nil {
		return false, err
	}
	approved, err := approvedLogins(ctx, tx, org)
	if err != nil {
		return false, err
	}
	for _, person := range people {
		rec, err := facts.LoadPersonRecord(ctx, tx, org, person.PersonID)
		if err != nil {
			return false, err
		}
		if rec.Link != nil {
			if strings.EqualFold(rec.Link.GitHubLogin, login) {
				return true, nil
			}
			continue
		}
		if signed, ok := approved[person.PersonID]; ok && strings.EqualFold(signed, login) {
			return true, nil
		}
	}
	return false, nil
}
