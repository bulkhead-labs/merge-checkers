package keys

import (
	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
)

// Draft constructors validate the payload and return an events.Draft with the
// event type, subject and exact-field payload set. Writers add preconditions
// and append through events.Log.

// DraftGateRPConfigured builds a gate.rp_configured draft with subject rp_id.
func DraftGateRPConfigured(actor, rpID, origin string) (events.Draft, error) {
	p := facts.GateRPConfigured{RPID: rpID, Origin: origin}
	if err := facts.ValidateGateRPConfigured(p); err != nil {
		return events.Draft{}, err
	}
	return events.Draft{
		Type:    facts.TypeGateRPConfigured,
		Actor:   actor,
		Subject: p.RPID,
		Payload: p,
	}, nil
}

// DraftPersonAdded builds a person.added draft with subject person_id.
func DraftPersonAdded(actor, personID string, roles []string) (events.Draft, error) {
	p := facts.PersonAdded{PersonID: personID, Roles: append([]string(nil), roles...)}
	if err := facts.ValidatePersonAdded(p); err != nil {
		return events.Draft{}, err
	}
	return events.Draft{
		Type:    facts.TypePersonAdded,
		Actor:   actor,
		Subject: p.PersonID,
		Payload: p,
	}, nil
}

// DraftRepoIdentified builds a repo.identified draft with subject name.
func DraftRepoIdentified(actor string, p facts.RepoIdentified) (events.Draft, error) {
	if err := facts.ValidateRepoIdentified(p); err != nil {
		return events.Draft{}, err
	}
	return events.Draft{
		Type:    facts.TypeRepoIdentified,
		Actor:   actor,
		Subject: p.Name,
		Payload: p,
	}, nil
}

// DraftPersonGitHubLinked builds a person.github_linked draft with subject
// person_id.
func DraftPersonGitHubLinked(actor, personID, login string, githubID int64) (events.Draft, error) {
	p := facts.PersonGitHubLinked{PersonID: personID, GitHubLogin: login, GitHubID: githubID}
	if err := facts.ValidatePersonGitHubLinked(p); err != nil {
		return events.Draft{}, err
	}
	return events.Draft{
		Type:    facts.TypePersonGitHubLinked,
		Actor:   actor,
		Subject: p.PersonID,
		Payload: p,
	}, nil
}

// DraftCredentialEnrolled builds a credential.enrolled draft with subject
// credential_id.
func DraftCredentialEnrolled(actor string, p facts.CredentialEnrolled) (events.Draft, error) {
	if err := facts.ValidateCredentialEnrolled(p); err != nil {
		return events.Draft{}, err
	}
	return events.Draft{
		Type:    facts.TypeCredentialEnrolled,
		Actor:   actor,
		Subject: p.CredentialID,
		Payload: p,
	}, nil
}

// DraftCredentialRevoked builds a credential.revoked draft with subject
// credential_id.
func DraftCredentialRevoked(actor, credentialID string) (events.Draft, error) {
	p := facts.CredentialRevoked{CredentialID: credentialID}
	if err := facts.ValidateCredentialRevoked(p); err != nil {
		return events.Draft{}, err
	}
	return events.Draft{
		Type:    facts.TypeCredentialRevoked,
		Actor:   actor,
		Subject: p.CredentialID,
		Payload: p,
	}, nil
}

// DraftCredentialAsserted builds a credential.asserted draft with subject
// credential_id.
func DraftCredentialAsserted(actor string, p facts.CredentialAsserted) (events.Draft, error) {
	if err := facts.ValidateCredentialAsserted(p); err != nil {
		return events.Draft{}, err
	}
	return events.Draft{
		Type:    facts.TypeCredentialAsserted,
		Actor:   actor,
		Subject: p.CredentialID,
		Payload: p,
	}, nil
}

// DraftCredentialCounterRegression builds a credential.counter_regression draft
// with subject credential_id.
func DraftCredentialCounterRegression(actor string, p facts.CredentialCounterRegression) (events.Draft, error) {
	if err := facts.ValidateCredentialCounterRegression(p); err != nil {
		return events.Draft{}, err
	}
	return events.Draft{
		Type:    facts.TypeCredentialCounterRegression,
		Actor:   actor,
		Subject: p.CredentialID,
		Payload: p,
	}, nil
}

// DraftSessionStarted builds a session.started draft with subject session_id.
func DraftSessionStarted(actor string, p facts.SessionStarted) (events.Draft, error) {
	if err := facts.ValidateSessionStarted(p); err != nil {
		return events.Draft{}, err
	}
	return events.Draft{
		Type:    facts.TypeSessionStarted,
		Actor:   actor,
		Subject: p.SessionID,
		Payload: p,
	}, nil
}

// DraftSessionEnded builds a session.ended draft with subject session_id.
func DraftSessionEnded(actor, sessionID string) (events.Draft, error) {
	p := facts.SessionEnded{SessionID: sessionID}
	if err := facts.ValidateSessionEnded(p); err != nil {
		return events.Draft{}, err
	}
	return events.Draft{
		Type:    facts.TypeSessionEnded,
		Actor:   actor,
		Subject: p.SessionID,
		Payload: p,
	}, nil
}
