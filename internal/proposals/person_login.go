package proposals

import (
	"context"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/bulkhead-labs/merge-checkers/internal/facts"
)

// ApprovedLogin returns the GitHub login signed by the applied person.add
// proposal that created personID. Candidate proposals are found from the
// verified proposal.applied facts (by payload person_id or the immediately
// preceding person.added subject), and only the matching proposal is re-loaded
// with LoadVerified so its signatures, quorum, event chain and projections are
// re-checked. No matching applied proposal is facts.ErrNotFound; any mismatch
// or tampered fact is facts.ErrInvalid.
func ApprovedLogin(ctx context.Context, tx pgx.Tx, org, personID string) (string, error) {
	login, _, err := ApprovedLoginProposal(ctx, tx, org, personID)
	return login, err
}

// ApprovedLoginProposal is ApprovedLogin plus the applied person.add
// proposal id that approved the login, for surfaces (listPeople) that report
// which proposal added a still-unlinked person.
func ApprovedLoginProposal(ctx context.Context, tx pgx.Tx, org, personID string) (string, string, error) {
	if err := facts.ValidatePersonID(personID); err != nil {
		return "", "", fmt.Errorf("%w: approved login person_id: %v", facts.ErrInvalid, err)
	}
	refs, err := facts.LoadAppliedProposals(ctx, tx, org, "person.add")
	if err != nil {
		return "", "", err
	}
	var match *facts.AppliedProposalRef
	for i := range refs {
		ref := &refs[i]
		if ref.Event.Applied.PersonID != personID && ref.PrevAddedPerson != personID {
			continue
		}
		if match != nil {
			return "", "", fmt.Errorf("%w: multiple applied person.add proposals for %s", facts.ErrInvalid, personID)
		}
		match = ref
	}
	if match == nil {
		return "", "", fmt.Errorf("approved login for %s: %w", personID, facts.ErrNotFound)
	}
	v, err := LoadVerified(ctx, tx, org, match.ProposalID)
	if err != nil {
		return "", "", err
	}
	if v.Action.Action != "person.add" || v.Applied == nil || v.Applied.Applied.PersonID != personID {
		return "", "", fmt.Errorf("%w: applied person.add %s is malformed for %s", facts.ErrInvalid, match.ProposalID, personID)
	}
	if err := facts.ValidateGitHubLogin(v.Action.GitHubLogin); err != nil {
		return "", "", fmt.Errorf("%w: person.add approved login: %v", facts.ErrInvalid, err)
	}
	return v.Action.GitHubLogin, match.ProposalID, nil
}

// AppliedPersonAddLogin is one waiting person's verified approved login and
// the applied person.add proposal that created them.
type AppliedPersonAddLogin struct {
	PersonID   string
	Login      string
	ProposalID string
}

// ApprovedPersonAddLogins loads the applied proposal facts once, verifies
// every applied person.add proposal whose added person is in needed (all when
// needed is nil) with a shared roster history, and returns the approved login
// and proposal id per person. Any malformed, mismatched or tampered applied
// proposal, roster fact or projection fails closed with facts.ErrInvalid;
// multiple applied person.add proposals for one person fail closed too.
func ApprovedPersonAddLogins(ctx context.Context, tx pgx.Tx, org string, history *facts.RosterHistory, needed map[string]bool) (map[string]AppliedPersonAddLogin, error) {
	refs, err := facts.LoadAppliedProposals(ctx, tx, org, "person.add")
	if err != nil {
		return nil, err
	}
	if len(refs) == 0 {
		return map[string]AppliedPersonAddLogin{}, nil
	}
	byPerson := make(map[string]string, len(refs))
	for _, ref := range refs {
		personID := ref.Event.Applied.PersonID
		if personID == "" {
			return nil, fmt.Errorf("%w: applied person.add %s is missing applied person_id", facts.ErrInvalid, ref.ProposalID)
		}
		if _, dup := byPerson[personID]; dup {
			return nil, fmt.Errorf("%w: multiple applied person.add proposals for %s", facts.ErrInvalid, personID)
		}
		byPerson[personID] = ref.ProposalID
		if ref.PrevAddedPerson != "" && ref.PrevAddedPerson != personID {
			return nil, fmt.Errorf("%w: applied person.add %s person_id does not match preceding person.added %s", facts.ErrInvalid, ref.ProposalID, ref.PrevAddedPerson)
		}
	}
	if history == nil {
		history, err = facts.LoadRosterHistory(ctx, tx, org)
		if err != nil {
			return nil, err
		}
	}
	vc := newVerifyContext(history)
	out := make(map[string]AppliedPersonAddLogin, len(refs))
	for _, ref := range refs {
		personID := ref.Event.Applied.PersonID
		if needed != nil && !needed[personID] {
			continue
		}
		v, err := loadVerifiedWith(ctx, tx, org, ref.ProposalID, vc)
		if err != nil {
			return nil, err
		}
		if v.Action.Action != "person.add" || v.Applied == nil || v.Applied.Applied.PersonID != personID {
			return nil, fmt.Errorf("%w: applied person.add %s is malformed for %s", facts.ErrInvalid, ref.ProposalID, personID)
		}
		if err := facts.ValidateGitHubLogin(v.Action.GitHubLogin); err != nil {
			return nil, fmt.Errorf("%w: person.add approved login: %v", facts.ErrInvalid, err)
		}
		out[personID] = AppliedPersonAddLogin{
			PersonID:   personID,
			Login:      v.Action.GitHubLogin,
			ProposalID: ref.ProposalID,
		}
	}
	return out, nil
}

// LoginTaken reports whether login is already held by a linked person or was
// approved for a person still waiting to link, ignoring case. Linked people
// are checked from verified person.github_linked facts; only applied person.add
// proposals for people who are still unlinked are considered, and only a
// proposal whose signed action login matches login is re-loaded with
// LoadVerified.
func LoginTaken(ctx context.Context, tx pgx.Tx, org, login string) (bool, error) {
	if err := facts.ValidateGitHubLogin(login); err != nil {
		return false, fmt.Errorf("%w: %v", facts.ErrInvalid, err)
	}
	links, err := facts.LoadPersonLinks(ctx, tx, org)
	if err != nil {
		return false, err
	}
	roster, err := facts.LoadRoster(ctx, tx, org, 0)
	if err != nil {
		return false, err
	}
	unlinked := make(map[string]bool, len(roster.People))
	for _, personID := range roster.PersonIDs() {
		if link, ok := links[personID]; ok {
			if strings.EqualFold(link.GitHubLogin, login) {
				return true, nil
			}
			continue
		}
		unlinked[personID] = true
	}
	if len(unlinked) == 0 {
		return false, nil
	}
	refs, err := facts.LoadAppliedProposals(ctx, tx, org, "person.add")
	if err != nil {
		return false, err
	}
	seen := make(map[string]bool, len(refs))
	for _, ref := range refs {
		personID := ref.Event.Applied.PersonID
		if personID == "" {
			return false, fmt.Errorf("%w: applied person.add %s is missing applied person_id", facts.ErrInvalid, ref.ProposalID)
		}
		if seen[personID] {
			return false, fmt.Errorf("%w: multiple applied person.add proposals for %s", facts.ErrInvalid, personID)
		}
		seen[personID] = true
	}
	for _, ref := range refs {
		personID := ref.Event.Applied.PersonID
		if !unlinked[personID] {
			continue
		}
		created, _, err := facts.LoadProposalCreated(ctx, tx, org, ref.ProposalID, ref.CreatedSeq)
		if err != nil {
			return false, err
		}
		if created.Action.Action != "person.add" {
			return false, fmt.Errorf("%w: applied person.add %s has action %q", facts.ErrInvalid, ref.ProposalID, created.Action.Action)
		}
		if !strings.EqualFold(created.Action.GitHubLogin, login) {
			continue
		}
		v, err := LoadVerified(ctx, tx, org, ref.ProposalID)
		if err != nil {
			return false, err
		}
		if v.Action.Action != "person.add" || v.Applied == nil || v.Applied.Applied.PersonID == "" {
			return false, fmt.Errorf("%w: applied person.add %s is malformed", facts.ErrInvalid, ref.ProposalID)
		}
		if err := facts.ValidateGitHubLogin(v.Action.GitHubLogin); err != nil {
			return false, fmt.Errorf("%w: person.add approved login: %v", facts.ErrInvalid, err)
		}
		if unlinked[v.Applied.Applied.PersonID] && strings.EqualFold(v.Action.GitHubLogin, login) {
			return true, nil
		}
	}
	return false, nil
}
