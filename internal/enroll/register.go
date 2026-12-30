package enroll

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/protocol/webauthncose"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
	"github.com/bulkhead-labs/merge-checkers/internal/checks"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/keys"
	"github.com/bulkhead-labs/merge-checkers/internal/mds3"
	"github.com/bulkhead-labs/merge-checkers/internal/policystore"
	"github.com/bulkhead-labs/merge-checkers/internal/store/queries"
)

var challengeIDPattern = regexp.MustCompile(`^chl_[0-9a-f]{32}$`)

// RegisterInput is the finishEnroll body after base64url validation. Binary
// fields are strings because the canonical base64url form is re-checked.
type RegisterInput struct {
	InviteToken       string
	ChallengeID       string
	CredentialID      string
	ClientDataJSON    string
	AttestationObject string
	Transports        []string
	// ProofCookie is the sealed __Host-mc_enroll value issued by
	// FinishGitHubLink for this invite and browser.
	ProofCookie string
}

// Redeem validates a one-time invite and issues a registration challenge and
// WebAuthn creation options bound to the verified gate.rp_configured.
func (s *Service) Redeem(ctx context.Context, inviteToken, proofCookie string) (apigen.EnrollRedeemResponse, error) {
	if s == nil || s.pool == nil {
		return apigen.EnrollRedeemResponse{}, ErrInternal
	}
	if !validInviteToken(inviteToken) {
		return apigen.EnrollRedeemResponse{}, ErrInvalidParameter
	}
	at := s.clock()
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return apigen.EnrollRedeemResponse{}, fmt.Errorf("enroll: begin redeem: %w", err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	inv, err := lookupActiveInvite(ctx, tx, inviteToken, at)
	if err != nil {
		return apigen.EnrollRedeemResponse{}, err
	}
	if _, _, err := verifyInviteProposal(ctx, tx, inv); err != nil {
		return apigen.EnrollRedeemResponse{}, err
	}
	added, link, err := loadPersonFacts(ctx, tx, inv.OrgID, inv.PersonID)
	if err != nil {
		return apigen.EnrollRedeemResponse{}, err
	}
	if err := s.verifyProof(proofCookie, inviteToken, inv, link, at); err != nil {
		return apigen.EnrollRedeemResponse{}, err
	}
	rp, err := loadRP(ctx, tx, inv.OrgID)
	if err != nil {
		return apigen.EnrollRedeemResponse{}, err
	}
	attestation, err := creationAttestation(ctx, tx, inv.OrgID)
	if err != nil {
		return apigen.EnrollRedeemResponse{}, err
	}
	q := queries.New(tx)
	challengeID, err := newChallengeID()
	if err != nil {
		return apigen.EnrollRedeemResponse{}, err
	}
	challenge, err := newChallenge()
	if err != nil {
		return apigen.EnrollRedeemResponse{}, err
	}
	expiresAt := at.Add(s.challengeTTL)
	if err := q.InsertEnrollChallenge(ctx, queries.InsertEnrollChallengeParams{
		OrgID:       inv.OrgID,
		ChallengeID: challengeID,
		InviteID:    inv.InviteID,
		Challenge:   challenge,
		ExpiresAt:   expiresAt,
		CreatedAt:   at,
	}); err != nil {
		return apigen.EnrollRedeemResponse{}, fmt.Errorf("enroll: insert challenge: %w", err)
	}
	if _, err := q.MarkEnrollInviteRedeemed(ctx, queries.MarkEnrollInviteRedeemedParams{
		OrgID:      inv.OrgID,
		InviteID:   inv.InviteID,
		RedeemedAt: pgtype.Timestamptz{Time: at, Valid: true},
	}); err != nil {
		return apigen.EnrollRedeemResponse{}, fmt.Errorf("enroll: mark invite redeemed: %w", err)
	}
	options, err := creationOptions(ctx, tx, inv.OrgID, inv.PersonID, link, rp, attestation, challenge)
	if err != nil {
		return apigen.EnrollRedeemResponse{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return apigen.EnrollRedeemResponse{}, fmt.Errorf("enroll: commit redeem: %w", err)
	}
	return apigen.EnrollRedeemResponse{
		Person:      personSummary(inv.PersonID, added, link),
		ExpiresAt:   expiresAt.UTC(),
		ChallengeId: challengeID,
		Options:     options,
	}, nil
}

// creationAttestation is the attestation a new key must be created with:
// direct when the verified policy has an AAGUID allowlist, none otherwise.
func creationAttestation(ctx context.Context, tx pgx.Tx, org string) (apigen.WebAuthnCreationOptionsAttestation, error) {
	attestation := apigen.None
	policy, _, err := facts.LatestPolicy(ctx, tx, org)
	switch {
	case err == nil:
		if len(policy.Release.AAGUIDs) > 0 {
			attestation = apigen.Direct
		}
	case errors.Is(err, facts.ErrNotFound):
		// Bootstrap and default installs have no policy yet: attestation none.
	case errors.Is(err, facts.ErrInvalid):
		return "", ErrChainInvalid
	default:
		return "", fmt.Errorf("enroll: load policy: %w", err)
	}
	return attestation, nil
}

// creationOptions builds the WebAuthn creation options for one new key of a
// person: discoverable, user verification required and excluding the person's
// active credentials. It reads only; the caller keeps the challenge and checks
// the answer against it.
func creationOptions(ctx context.Context, tx pgx.Tx, org, personID string, link *facts.PersonGitHubLinked, rp facts.GateRPConfigured, attestation apigen.WebAuthnCreationOptionsAttestation, challenge []byte) (apigen.WebAuthnCreationOptions, error) {
	exclude, err := queries.New(tx).ListActiveCredentialsForPerson(ctx, queries.ListActiveCredentialsForPersonParams{
		OrgID:    org,
		PersonID: personID,
	})
	if err != nil {
		return apigen.WebAuthnCreationOptions{}, fmt.Errorf("enroll: list active credentials: %w", err)
	}
	if exclude == nil {
		exclude = []string{}
	}
	userName := personID
	if link != nil {
		userName = link.GitHubLogin
	}
	return apigen.WebAuthnCreationOptions{
		Challenge:            base64.RawURLEncoding.EncodeToString(challenge),
		RpId:                 rp.RPID,
		RpName:               "Merge Checkers",
		UserId:               base64.RawURLEncoding.EncodeToString([]byte(personID)),
		UserName:             userName,
		UserDisplayName:      userName,
		TimeoutMs:            60000,
		Attestation:          attestation,
		ResidentKey:          apigen.WebAuthnCreationOptionsResidentKeyRequired,
		UserVerification:     apigen.WebAuthnCreationOptionsUserVerificationRequired,
		ExcludeCredentialIds: exclude,
	}, nil
}

type enrollUser struct {
	id      []byte
	name    string
	display string
}

func (u enrollUser) WebAuthnID() []byte                         { return u.id }
func (u enrollUser) WebAuthnName() string                       { return u.name }
func (u enrollUser) WebAuthnDisplayName() string                { return u.display }
func (u enrollUser) WebAuthnCredentials() []webauthn.Credential { return nil }

// FinishEnroll verifies a registration attestation with go-webauthn, enforces
// the invite/challenge one-time rules, writes credential.enrolled and sets
// usable_after from the first-key rule or the current policy enrollment delay.
// For the bootstrap invite it also seeds the first policy in the same
// transaction.
func (s *Service) FinishEnroll(ctx context.Context, in RegisterInput) (apigen.EnrollRegisterResponse, error) {
	if s == nil || s.pool == nil {
		return apigen.EnrollRegisterResponse{}, ErrInternal
	}
	if !validInviteToken(in.InviteToken) || !challengeIDPattern.MatchString(in.ChallengeID) {
		return apigen.EnrollRegisterResponse{}, ErrInvalidParameter
	}
	credID, err := registrationCredentialID(in)
	if err != nil {
		return apigen.EnrollRegisterResponse{}, err
	}
	at := s.clock()

	// Read the verified facts and challenge in one read-only snapshot.
	readTx, err := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return apigen.EnrollRegisterResponse{}, fmt.Errorf("enroll: begin register read: %w", err)
	}
	inv, err := lookupActiveInvite(ctx, readTx, in.InviteToken, at)
	if err != nil {
		_ = readTx.Rollback(context.Background())
		return apigen.EnrollRegisterResponse{}, err
	}
	q := queries.New(readTx)
	invProposal, hasProposal, err := verifyInviteProposal(ctx, readTx, inv)
	if err != nil {
		_ = readTx.Rollback(context.Background())
		return apigen.EnrollRegisterResponse{}, err
	}
	if hasProposal && invProposal.Action.Action == "person.add" {
		hasCred, cerr := q.PersonHasCredential(ctx, queries.PersonHasCredentialParams{
			OrgID: inv.OrgID, PersonID: inv.PersonID,
		})
		if cerr != nil {
			_ = readTx.Rollback(context.Background())
			return apigen.EnrollRegisterResponse{}, fmt.Errorf("enroll: check person credentials: %w", cerr)
		}
		if hasCred {
			_ = readTx.Rollback(context.Background())
			return apigen.EnrollRegisterResponse{}, fmt.Errorf("%w: person already enrolled a key", ErrConflict)
		}
	}
	chRow, err := q.GetEnrollChallenge(ctx, queries.GetEnrollChallengeParams{OrgID: inv.OrgID, ChallengeID: in.ChallengeID})
	if err != nil {
		_ = readTx.Rollback(context.Background())
		if errors.Is(err, pgx.ErrNoRows) {
			return apigen.EnrollRegisterResponse{}, ErrUnauthenticated
		}
		return apigen.EnrollRegisterResponse{}, fmt.Errorf("enroll: load challenge: %w", err)
	}
	if chRow.InviteID != inv.InviteID {
		_ = readTx.Rollback(context.Background())
		return apigen.EnrollRegisterResponse{}, fmt.Errorf("%w: challenge does not belong to the invite", ErrForbidden)
	}
	if chRow.ConsumedAt.Valid {
		_ = readTx.Rollback(context.Background())
		return apigen.EnrollRegisterResponse{}, fmt.Errorf("%w: challenge already used", ErrConflict)
	}
	if !chRow.ExpiresAt.After(at) {
		_ = readTx.Rollback(context.Background())
		return apigen.EnrollRegisterResponse{}, ErrUnauthenticated
	}
	if len(chRow.Challenge) != 32 {
		_ = readTx.Rollback(context.Background())
		return apigen.EnrollRegisterResponse{}, ErrChainInvalid
	}
	added, link, err := loadPersonFacts(ctx, readTx, inv.OrgID, inv.PersonID)
	if err != nil {
		_ = readTx.Rollback(context.Background())
		return apigen.EnrollRegisterResponse{}, err
	}
	if link == nil {
		_ = readTx.Rollback(context.Background())
		return apigen.EnrollRegisterResponse{}, fmt.Errorf("%w: person has not linked GitHub", ErrForbidden)
	}
	if err := s.verifyProof(in.ProofCookie, in.InviteToken, inv, link, at); err != nil {
		_ = readTx.Rollback(context.Background())
		return apigen.EnrollRegisterResponse{}, err
	}
	rp, err := loadRP(ctx, readTx, inv.OrgID)
	if err != nil {
		_ = readTx.Rollback(context.Background())
		return apigen.EnrollRegisterResponse{}, err
	}
	_ = readTx.Rollback(context.Background())

	// Verify the registration attestation with go-webauthn (app only).
	verified, err := verifyRegistration(rp, inv.PersonID, link.GitHubLogin, chRow.Challenge, credID, in)
	if err != nil {
		return apigen.EnrollRegisterResponse{}, err
	}

	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return apigen.EnrollRegisterResponse{}, fmt.Errorf("enroll: begin register write: %w", err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	var headSeq int64
	var headHash []byte
	var headWriter string
	if err := tx.QueryRow(ctx, `SELECT seq, hash, writer FROM public.mc_lock_head($1::text)`, inv.OrgID).
		Scan(&headSeq, &headHash, &headWriter); err != nil {
		return apigen.EnrollRegisterResponse{}, fmt.Errorf("enroll: lock head: %w", err)
	}
	qw := queries.New(tx)
	invRow, err := qw.GetEnrollInviteByTokenHash(ctx, inv.TokenHash)
	if err != nil {
		return apigen.EnrollRegisterResponse{}, fmt.Errorf("enroll: reload invite: %w", err)
	}
	if invRow.OrgID != inv.OrgID || invRow.InviteID != inv.InviteID || invRow.ConsumedAt.Valid || !invRow.ExpiresAt.After(at) {
		return apigen.EnrollRegisterResponse{}, fmt.Errorf("%w: invite not active", ErrInviteUnavailable)
	}
	writeProposal, writeHasProposal, err := verifyInviteProposal(ctx, tx, invRow)
	if err != nil {
		return apigen.EnrollRegisterResponse{}, err
	}
	if writeHasProposal && writeProposal.Action.Action == "person.add" {
		hasCred, cerr := qw.PersonHasCredential(ctx, queries.PersonHasCredentialParams{
			OrgID: invRow.OrgID, PersonID: invRow.PersonID,
		})
		if cerr != nil {
			return apigen.EnrollRegisterResponse{}, fmt.Errorf("enroll: check person credentials: %w", cerr)
		}
		if hasCred {
			return apigen.EnrollRegisterResponse{}, fmt.Errorf("%w: person already enrolled a key", ErrConflict)
		}
	}
	chNow, err := qw.GetEnrollChallenge(ctx, queries.GetEnrollChallengeParams{OrgID: inv.OrgID, ChallengeID: in.ChallengeID})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return apigen.EnrollRegisterResponse{}, ErrUnauthenticated
		}
		return apigen.EnrollRegisterResponse{}, fmt.Errorf("enroll: reload challenge: %w", err)
	}
	if chNow.InviteID != inv.InviteID {
		return apigen.EnrollRegisterResponse{}, fmt.Errorf("%w: challenge does not belong to the invite", ErrForbidden)
	}
	if chNow.ConsumedAt.Valid {
		return apigen.EnrollRegisterResponse{}, fmt.Errorf("%w: challenge already used", ErrConflict)
	}
	if !chNow.ExpiresAt.After(at) || len(chNow.Challenge) != 32 {
		return apigen.EnrollRegisterResponse{}, ErrUnauthenticated
	}
	// Re-check the person is still linked and the sign-in proof still matches
	// inside the write transaction.
	added, link, err = loadPersonFacts(ctx, tx, invRow.OrgID, invRow.PersonID)
	if err != nil {
		return apigen.EnrollRegisterResponse{}, err
	}
	if link == nil {
		return apigen.EnrollRegisterResponse{}, fmt.Errorf("%w: person has not linked GitHub", ErrForbidden)
	}
	if err := s.verifyProof(in.ProofCookie, in.InviteToken, invRow, link, at); err != nil {
		return apigen.EnrollRegisterResponse{}, err
	}
	log := newFullLog(at)
	usableAfter, first, err := s.enrollKeyTx(ctx, tx, log, at, inv.OrgID, inv.PersonID, in.CredentialID, verified)
	if err != nil {
		return apigen.EnrollRegisterResponse{}, err
	}
	if inv.Kind == "bootstrap" && first {
		policy := checks.M1Policy([]string{inv.PersonID}, nil)
		// New installs accept synced passkeys by default (#198 D5). Older
		// stored policies and their hashes are unchanged.
		policy.Release.AllowSyncedPasskeys = true
		quorum := 1
		policy.Governance = &engine.Governance{
			Admins:      []string{inv.PersonID},
			AdminQuorum: &quorum,
		}
		if _, err := policystore.SeedFirstTx(ctx, tx, log, policystore.Seed{
			Org:    inv.OrgID,
			Actor:  actorApp,
			Policy: policy,
		}); err != nil {
			return apigen.EnrollRegisterResponse{}, fmt.Errorf("enroll: seed first policy: %w", err)
		}
	}
	if _, err := qw.ConsumeEnrollChallenge(ctx, queries.ConsumeEnrollChallengeParams{
		OrgID:       inv.OrgID,
		ChallengeID: in.ChallengeID,
		ConsumedAt:  pgtype.Timestamptz{Time: at, Valid: true},
	}); err != nil {
		return apigen.EnrollRegisterResponse{}, fmt.Errorf("enroll: consume challenge: %w", err)
	}
	if _, err := qw.ConsumeEnrollInvite(ctx, queries.ConsumeEnrollInviteParams{
		OrgID:      inv.OrgID,
		InviteID:   inv.InviteID,
		ConsumedAt: pgtype.Timestamptz{Time: at, Valid: true},
	}); err != nil {
		return apigen.EnrollRegisterResponse{}, fmt.Errorf("enroll: consume invite: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return apigen.EnrollRegisterResponse{}, fmt.Errorf("enroll: commit register: %w", err)
	}
	return registerResponse(inv.PersonID, added, link, in.CredentialID, verified, at, usableAfter), nil
}

// registrationCredentialID checks the encoding of a registration's fields and
// returns its decoded credential id.
func registrationCredentialID(in RegisterInput) ([]byte, error) {
	credID, err := facts.DecodeCanonicalBase64URL(in.CredentialID, 1, 1023)
	if err != nil {
		return nil, fmt.Errorf("%w: credential_id", ErrInvalidParameter)
	}
	if _, err := facts.DecodeCanonicalBase64URL(in.ClientDataJSON, 1, 8192); err != nil {
		return nil, fmt.Errorf("%w: client_data_json", ErrInvalidParameter)
	}
	if _, err := facts.DecodeCanonicalBase64URL(in.AttestationObject, 1, 64*1024); err != nil {
		return nil, fmt.Errorf("%w: attestation_object", ErrInvalidParameter)
	}
	for _, tr := range in.Transports {
		switch tr {
		case "usb", "nfc", "ble", "cable", "hybrid", "smart-card", "internal":
		default:
			return nil, fmt.Errorf("%w: transports", ErrInvalidParameter)
		}
	}
	return credID, nil
}

// registerResponse is the answer for a key enrolled at at.
func registerResponse(personID string, added facts.PersonAdded, link *facts.PersonGitHubLinked, credentialID string, verified verifiedRegistration, at time.Time, usableAfter int64) apigen.EnrollRegisterResponse {
	return apigen.EnrollRegisterResponse{
		Person: personView(personID, added, link),
		Credential: apigen.CredentialSummary{
			CredentialId:   credentialID,
			Person:         personSummary(personID, added, link),
			Algorithm:      apigen.ES256,
			Aaguid:         verified.AAGUID,
			BackupEligible: verified.BackupEligible,
			SignCount:      0,
			EnrolledAt:     at.UTC(),
			UsableAfter:    time.Unix(usableAfter, 0).UTC(),
			Status:         apigen.Active,
			RevokedAt:      nil,
		},
	}
}

// enrollKeyTx is the registration step inside the caller's transaction: it
// checks a verified registration against the current policy (unused credential,
// enrollment delay, synced passkeys, AAGUID allowlist) and then appends
// credential.enrolled. It returns when the key becomes usable, and first when
// it is the first key ever enrolled in the org, which has no delay.
//
// The caller must hold the org head lock in tx, must have proven after taking it
// that personID may add this key (a session is checked again after the lock),
// must pass the credentialID that verified was made from, must use up whatever
// allowed it in the same tx, and commits or rolls back. A caller that never
// enrolls a first key must refuse first.
func (s *Service) enrollKeyTx(ctx context.Context, tx pgx.Tx, log *events.Log, at time.Time, org, personID, credentialID string, verified verifiedRegistration) (usableAfter int64, first bool, err error) {
	qw := queries.New(tx)
	if _, err := qw.GetCredential(ctx, queries.GetCredentialParams{OrgID: org, CredentialID: credentialID}); err == nil {
		return 0, false, fmt.Errorf("%w: credential already enrolled", ErrConflict)
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return 0, false, fmt.Errorf("enroll: check credential: %w", err)
	}
	count, err := qw.CountCredentialsForOrg(ctx, org)
	if err != nil {
		return 0, false, fmt.Errorf("enroll: count credentials: %w", err)
	}
	first = count == 0
	policy, _, policyErr := facts.LatestPolicy(ctx, tx, org)
	hasPolicy := policyErr == nil
	if policyErr != nil && !errors.Is(policyErr, facts.ErrNotFound) {
		if errors.Is(policyErr, facts.ErrInvalid) {
			return 0, false, ErrChainInvalid
		}
		return 0, false, fmt.Errorf("enroll: load policy: %w", policyErr)
	}
	if first {
		usableAfter = at.Unix()
	} else {
		if !hasPolicy {
			return 0, false, fmt.Errorf("%w: policy is required for later keys", ErrInternal)
		}
		delay := policy.EnrollmentDelay()
		if delay < 0 || delay > engine.MaxDelaySeconds || at.Unix() > facts.MaxSafeInteger-delay {
			return 0, false, fmt.Errorf("%w: enrollment delay out of range", ErrInternal)
		}
		usableAfter = at.Unix() + delay
	}
	if hasPolicy && verified.BackupEligible && !policy.Release.AllowSyncedPasskeys {
		return 0, false, ErrSyncedPasskeyNotAllowed
	}
	if hasPolicy && len(policy.Release.AAGUIDs) > 0 {
		if err := s.checkEnrollAttestation(at, policy.Release.AAGUIDs, verified); err != nil {
			return 0, false, err
		}
	}
	kw := keys.NewWriter(log)
	if _, err := kw.EnrollCredential(ctx, tx, org, actorApp, facts.CredentialEnrolled{
		CredentialID:   credentialID,
		PersonID:       personID,
		Alg:            facts.AlgES256,
		PublicKey:      verified.PublicKeySPKI,
		AAGUID:         verified.AAGUID,
		BackupEligible: verified.BackupEligible,
		UsableAfter:    usableAfter,
	}); err != nil {
		return 0, false, fmt.Errorf("enroll: append credential.enrolled: %w", err)
	}
	return usableAfter, first, nil
}

func (s *Service) checkEnrollAttestation(at time.Time, allowlist []string, verified verifiedRegistration) error {
	allowed := false
	for _, a := range allowlist {
		if a == verified.AAGUID {
			allowed = true
			break
		}
	}
	if !allowed {
		return fmt.Errorf("%w: AAGUID %s is not in the policy allowlist", ErrKeyModelNotAllowed, verified.AAGUID)
	}
	if s.mds3 == nil {
		return fmt.Errorf("%w: metadata verification is required for an allowlisted AAGUID", ErrKeyModelNotAllowed)
	}
	if _, err := s.mds3.VerifyRegistration(at, verified.AAGUID, verified.Attestation, verified.AuthData, verified.ClientDataJSON); err != nil {
		return fmt.Errorf("%w: attestation or metadata refused: %v", ErrKeyModelNotAllowed, err)
	}
	return nil
}

type verifiedRegistration struct {
	PublicKeySPKI  string
	AAGUID         string
	BackupEligible bool
	Attestation    mds3.Attestation
	AuthData       []byte
	ClientDataJSON []byte
}

func verifyRegistration(rp facts.GateRPConfigured, personID, login string, challenge, credID []byte, in RegisterInput) (verifiedRegistration, error) {
	reqBody := map[string]any{
		"id":    in.CredentialID,
		"rawId": in.CredentialID,
		"type":  "public-key",
		"response": map[string]any{
			"clientDataJSON":    in.ClientDataJSON,
			"attestationObject": in.AttestationObject,
		},
		"clientExtensionResults": map[string]any{},
	}
	if len(in.Transports) > 0 {
		reqBody["response"].(map[string]any)["transports"] = in.Transports
	}
	raw, err := json.Marshal(reqBody)
	if err != nil {
		return verifiedRegistration{}, ErrInvalidParameter
	}
	defer clear(raw)
	parsed, err := protocol.ParseCredentialCreationResponseBytes(raw)
	if err != nil {
		return verifiedRegistration{}, fmt.Errorf("%w: registration response malformed", ErrInvalidParameter)
	}
	if !byteEqual(parsed.RawID, credID) {
		return verifiedRegistration{}, fmt.Errorf("%w: credential id mismatch", ErrInvalidParameter)
	}
	wa, err := webauthn.New(&webauthn.Config{
		RPID:          rp.RPID,
		RPDisplayName: "Merge Checkers",
		RPOrigins:     []string{rp.Origin},
	})
	if err != nil {
		return verifiedRegistration{}, fmt.Errorf("enroll: webauthn config: %w", ErrInternal)
	}
	user := enrollUser{id: []byte(personID), name: login, display: login}
	session := webauthn.SessionData{
		Challenge:        base64.RawURLEncoding.EncodeToString(challenge),
		RelyingPartyID:   rp.RPID,
		Origin:           rp.Origin,
		UserID:           []byte(personID),
		UserVerification: protocol.VerificationRequired,
		CredParams: []protocol.CredentialParameter{
			{Type: protocol.PublicKeyCredentialType, Algorithm: webauthncose.AlgES256},
		},
		Mediation: protocol.MediationDefault,
	}
	cred, err := wa.CreateCredential(user, session, parsed)
	if err != nil {
		return verifiedRegistration{}, fmt.Errorf("%w: registration attestation refused", ErrForbidden)
	}
	if !byteEqual(cred.ID, credID) {
		return verifiedRegistration{}, fmt.Errorf("%w: credential id mismatch", ErrForbidden)
	}
	if cred.Attestation.PublicKeyAlgorithm != int64(webauthncose.AlgES256) && cred.Attestation.PublicKeyAlgorithm != 0 {
		return verifiedRegistration{}, fmt.Errorf("%w: unsupported algorithm", ErrForbidden)
	}
	pubAny, err := webauthncose.ParsePublicKey(cred.PublicKey)
	if err != nil {
		return verifiedRegistration{}, fmt.Errorf("%w: malformed credential public key", ErrForbidden)
	}
	var ec *ecdsa.PublicKey
	switch pk := pubAny.(type) {
	case webauthncose.EC2PublicKeyData:
		ec, err = pk.ToECDSA()
	case *webauthncose.EC2PublicKeyData:
		ec, err = pk.ToECDSA()
	default:
		return verifiedRegistration{}, fmt.Errorf("%w: only ES256/P-256 credentials are accepted", ErrForbidden)
	}
	if err != nil || ec == nil || ec.Curve != elliptic.P256() || ec.X == nil || ec.Y == nil || !ec.Curve.IsOnCurve(ec.X, ec.Y) {
		return verifiedRegistration{}, fmt.Errorf("%w: only ES256/P-256 credentials are accepted", ErrForbidden)
	}
	spki, err := x509.MarshalPKIXPublicKey(ec)
	if err != nil {
		return verifiedRegistration{}, fmt.Errorf("%w: marshal public key", ErrForbidden)
	}
	if err := facts.ValidateSPKIP256(spki); err != nil {
		return verifiedRegistration{}, fmt.Errorf("%w: %v", ErrForbidden, err)
	}
	if len(cred.Authenticator.AAGUID) != 16 {
		return verifiedRegistration{}, fmt.Errorf("%w: malformed AAGUID", ErrForbidden)
	}
	aaguid := hex.EncodeToString(cred.Authenticator.AAGUID)
	if err := facts.ValidateAAGUID(aaguid); err != nil {
		return verifiedRegistration{}, fmt.Errorf("%w: malformed AAGUID", ErrForbidden)
	}
	attObj := parsed.Response.AttestationObject
	att := mds3.Attestation{Format: attObj.Format}
	if stmt := attObj.AttStatement; stmt != nil {
		if v, ok := stmt["alg"]; ok {
			if i, ok := v.(int64); ok {
				att.Alg = i
			} else {
				att.Malformed = true
			}
		}
		if v, ok := stmt["sig"]; ok {
			if b, ok := v.([]byte); ok {
				att.Signature = append([]byte(nil), b...)
			} else {
				att.Malformed = true
			}
		}
		if v, ok := stmt["x5c"]; ok {
			att.HasX5C = true
			if arr, ok := v.([]any); ok {
				for _, el := range arr {
					b, ok := el.([]byte)
					if !ok {
						att.Malformed = true
						continue
					}
					att.X5C = append(att.X5C, append([]byte(nil), b...))
				}
			} else {
				att.Malformed = true
			}
		}
	}
	return verifiedRegistration{
		PublicKeySPKI:  base64.RawURLEncoding.EncodeToString(spki),
		AAGUID:         aaguid,
		BackupEligible: cred.Flags.BackupEligible,
		Attestation:    att,
		AuthData:       append([]byte(nil), attObj.RawAuthData...),
		ClientDataJSON: append([]byte(nil), parsed.Raw.AttestationResponse.ClientDataJSON...),
	}, nil
}

func byteEqual(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	var diff byte
	for i := range a {
		diff |= a[i] ^ b[i]
	}
	return diff == 0
}
