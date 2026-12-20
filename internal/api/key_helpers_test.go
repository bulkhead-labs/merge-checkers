package api_test

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/bulkhead-labs/merge-checkers/internal/api"
	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/keys"
	"github.com/bulkhead-labs/merge-checkers/internal/webauthn/webauthntest"
)

const (
	testRPID   = "gate.example.com"
	testOrigin = "https://gate.example.com"
)

// Fixed test clock with whole seconds so expiry and Max-Age are exact.
var testBaseTime = time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)

type keyWorldOpts struct {
	RPID           string
	Origin         string
	GitHubLogin    string
	GitHubID       int64
	Roles          []string
	BackupEligible bool
	UsableAfter    int64
	CounterStep    uint32
}

type keyWorld struct {
	org          string
	rpID         string
	origin       string
	personID     string
	credentialID string
	auth         *webauthntest.Authenticator
	spki         []byte
	aaguid       [16]byte
	backup       bool
}

func seedKeyWorld(t *testing.T, ctx context.Context, app *pgxpool.Pool, org string, opts keyWorldOpts) keyWorld {
	t.Helper()
	if opts.RPID == "" {
		opts.RPID = testRPID
	}
	if opts.Origin == "" {
		opts.Origin = testOrigin
	}
	if len(opts.Roles) == 0 {
		opts.Roles = []string{"admin"}
	}
	auth, err := webauthntest.New(webauthntest.Options{UV: true, UP: true, CounterStep: opts.CounterStep, BackupEligible: opts.BackupEligible})
	if err != nil {
		t.Fatalf("webauthntest.New: %v", err)
	}
	reg, err := auth.MakeCredential(opts.RPID, opts.Origin, []byte("registration-challenge-00000000000"), []byte("user-handle"))
	if err != nil {
		t.Fatalf("MakeCredential: %v", err)
	}
	credentialID := base64.RawURLEncoding.EncodeToString(reg.CredentialID)
	personID, err := keys.NewPersonID()
	if err != nil {
		t.Fatalf("NewPersonID: %v", err)
	}
	tx, err := app.Begin(ctx)
	if err != nil {
		t.Fatalf("begin seed: %v", err)
	}
	defer tx.Rollback(context.Background())
	writer := keys.NewWriter(nil)
	if _, err := writer.ConfigureRP(ctx, tx, org, "init", opts.RPID, opts.Origin); err != nil {
		t.Fatalf("ConfigureRP: %v", err)
	}
	if _, err := writer.AddPerson(ctx, tx, org, "init", personID, opts.Roles); err != nil {
		t.Fatalf("AddPerson: %v", err)
	}
	if opts.GitHubLogin != "" {
		if _, err := writer.LinkGitHub(ctx, tx, org, "init", personID, opts.GitHubLogin, opts.GitHubID); err != nil {
			t.Fatalf("LinkGitHub: %v", err)
		}
	}
	enrolled := facts.CredentialEnrolled{
		CredentialID:   credentialID,
		PersonID:       personID,
		Alg:            facts.AlgES256,
		PublicKey:      base64.RawURLEncoding.EncodeToString(reg.SPKI),
		AAGUID:         hex.EncodeToString(reg.AAGUID[:]),
		BackupEligible: opts.BackupEligible,
		UsableAfter:    opts.UsableAfter,
	}
	if _, err := writer.EnrollCredential(ctx, tx, org, "init", enrolled); err != nil {
		t.Fatalf("EnrollCredential: %v", err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatalf("commit seed: %v", err)
	}
	return keyWorld{
		org:          org,
		rpID:         opts.RPID,
		origin:       opts.Origin,
		personID:     personID,
		credentialID: credentialID,
		auth:         auth,
		spki:         reg.SPKI,
		aaguid:       reg.AAGUID,
		backup:       opts.BackupEligible,
	}
}

// enrollSameCredentialInAnotherOrg adds the same credential id to org2 by
// configuring a relying party, person and credential with the same public key.
func enrollSameCredentialInAnotherOrg(t *testing.T, ctx context.Context, app *pgxpool.Pool, org2, rpID, origin, credentialID string, spki, aaguid []byte, backup bool) {
	t.Helper()
	personID, err := keys.NewPersonID()
	if err != nil {
		t.Fatal(err)
	}
	tx, err := app.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(context.Background())
	writer := keys.NewWriter(nil)
	if _, err := writer.ConfigureRP(ctx, tx, org2, "init", rpID, origin); err != nil {
		t.Fatalf("ConfigureRP org2: %v", err)
	}
	if _, err := writer.AddPerson(ctx, tx, org2, "init", personID, []string{"admin"}); err != nil {
		t.Fatalf("AddPerson org2: %v", err)
	}
	if _, err := writer.EnrollCredential(ctx, tx, org2, "init", facts.CredentialEnrolled{
		CredentialID:   credentialID,
		PersonID:       personID,
		Alg:            facts.AlgES256,
		PublicKey:      base64.RawURLEncoding.EncodeToString(spki),
		AAGUID:         hex.EncodeToString(aaguid),
		BackupEligible: backup,
		UsableAfter:    0,
	}); err != nil {
		t.Fatalf("EnrollCredential org2: %v", err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
}

func assertionInput(t *testing.T, rpID, origin string, challenge []byte, auth *webauthntest.Authenticator, m webauthntest.Mutate) api.SignInAssertion {
	t.Helper()
	a, err := auth.GetAssertion(rpID, origin, challenge, m)
	if err != nil {
		t.Fatalf("GetAssertion: %v", err)
	}
	return api.SignInAssertion{
		CredentialID:      a.CredentialID,
		AuthenticatorData: a.AuthenticatorData,
		ClientDataJSON:    a.ClientDataJSON,
		Signature:         a.Signature,
		UserHandle:        a.UserHandle,
	}
}

func assertionFromAPI(t *testing.T, a api.SignInAssertion) apigen.WebAuthnAssertion {
	t.Helper()
	return apigen.WebAuthnAssertion{
		CredentialId:      base64.RawURLEncoding.EncodeToString(a.CredentialID),
		AuthenticatorData: base64.RawURLEncoding.EncodeToString(a.AuthenticatorData),
		ClientDataJson:    base64.RawURLEncoding.EncodeToString(a.ClientDataJSON),
		Signature:         base64.RawURLEncoding.EncodeToString(a.Signature),
		UserHandle:        strPtr(base64.RawURLEncoding.EncodeToString(a.UserHandle)),
	}
}

func strPtr(s string) *string { return &s }

func beginAndSignIn(t *testing.T, ctx context.Context, app *pgxpool.Pool, signIn *api.SignInService, w keyWorld) api.SignInResult {
	t.Helper()
	begin, err := signIn.BeginSignIn(ctx)
	if err != nil {
		t.Fatalf("BeginSignIn: %v", err)
	}
	challenge, err := base64.RawURLEncoding.DecodeString(begin.Options.Challenge)
	if err != nil {
		t.Fatalf("decode challenge: %v", err)
	}
	in := assertionInput(t, w.rpID, w.origin, challenge, w.auth, webauthntest.Mutate{})
	res, err := signIn.FinishSignIn(ctx, in)
	if err != nil {
		t.Fatalf("FinishSignIn: %v", err)
	}
	return res
}
