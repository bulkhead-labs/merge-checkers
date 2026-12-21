package api_test

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/bulkhead-labs/merge-checkers/internal/api"
	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/keys"
	"github.com/bulkhead-labs/merge-checkers/internal/webauthn/webauthntest"
)

func addTestCredential(t *testing.T, ctx context.Context, app *pgxpool.Pool, w keyWorld, opts keyWorldOpts) (string, [16]byte, *webauthntest.Authenticator) {
	t.Helper()
	auth, err := webauthntest.New(webauthntest.Options{UV: true, UP: true, CounterStep: opts.CounterStep, BackupEligible: opts.BackupEligible})
	if err != nil {
		t.Fatalf("webauthntest.New: %v", err)
	}
	reg, err := auth.MakeCredential(w.rpID, w.origin, []byte("registration-challenge-00000000000"), []byte("user-handle"))
	if err != nil {
		t.Fatalf("MakeCredential: %v", err)
	}
	credentialID := base64.RawURLEncoding.EncodeToString(reg.CredentialID)
	tx, err := app.Begin(ctx)
	if err != nil {
		t.Fatalf("begin add credential: %v", err)
	}
	defer tx.Rollback(context.Background())
	writer := keys.NewWriter(nil)
	if _, err := writer.EnrollCredential(ctx, tx, w.org, "init", facts.CredentialEnrolled{
		CredentialID:   credentialID,
		PersonID:       w.personID,
		Alg:            facts.AlgES256,
		PublicKey:      base64.RawURLEncoding.EncodeToString(reg.SPKI),
		AAGUID:         hex.EncodeToString(reg.AAGUID[:]),
		BackupEligible: opts.BackupEligible,
		UsableAfter:    opts.UsableAfter,
	}); err != nil {
		t.Fatalf("EnrollCredential: %v", err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatalf("commit add credential: %v", err)
	}
	return credentialID, reg.AAGUID, auth
}

func TestS_59_1_ListKeysVerifiedFieldsAccessAndIsolation(t *testing.T) {
	_, admin, app, ctx := testDB(t)
	usableAfter := time.Date(2027, 1, 2, 3, 4, 5, 0, time.UTC).Unix()
	world := seedKeyWorld(t, ctx, app, "acme", keyWorldOpts{
		GitHubLogin: "alice", GitHubID: 42, Roles: []string{"admin", "member"},
		CounterStep: 1, UsableAfter: usableAfter,
	})
	secondID, secondAAGUID, secondAuth := addTestCredential(t, ctx, app, world, keyWorldOpts{
		CounterStep: 1, BackupEligible: true, UsableAfter: usableAfter + 3600,
	})
	thirdID, thirdAAGUID, _ := addTestCredential(t, ctx, app, world, keyWorldOpts{UsableAfter: usableAfter})

	// Revoke the first credential.
	tx, err := app.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := keys.NewWriter(nil).RevokeCredential(ctx, tx, "acme", "init", world.credentialID); err != nil {
		t.Fatalf("RevokeCredential: %v", err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}

	clock := newTestClock(time.Now().UTC().Add(time.Minute).Truncate(time.Second))
	signIn := api.NewSignInService(app, api.SignInOptions{Now: clock.Now})
	auth := api.NewAuthenticatorWithClock(app, clock.Now)
	svc := api.NewServiceWithClock(app, clock.Now)
	_, readP := issueAndAuth(t, ctx, app, "acme", api.ScopeRead)
	_, proposeP := issueAndAuth(t, ctx, app, "acme", api.ScopePropose)

	// Signing in with the active second credential increments its sign count.
	signInWorld := world
	signInWorld.credentialID = secondID
	signInWorld.auth = secondAuth
	res := beginAndSignIn(t, ctx, app, signIn, signInWorld)
	sessionP, err := auth.AuthenticateSession(ctx, res.Token)
	if err != nil {
		t.Fatalf("AuthenticateSession: %v", err)
	}

	// A second org's credentials never appear in the first org's list.
	other := seedKeyWorld(t, ctx, app, "other", keyWorldOpts{
		GitHubLogin: "bob", GitHubID: 57, CounterStep: 1, UsableAfter: usableAfter,
	})
	_, otherReadP := issueAndAuth(t, ctx, app, "other", api.ScopeRead)

	for _, tc := range []struct {
		name string
		p    api.Principal
	}{
		{"read bearer", readP},
		{"propose bearer", proposeP},
		{"session", sessionP},
	} {
		list, err := svc.ListKeys(ctx, tc.p)
		if err != nil {
			t.Fatalf("%s ListKeys: %v", tc.name, err)
		}
		if len(list.Items) != 3 {
			t.Fatalf("%s items = %d, want 3", tc.name, len(list.Items))
		}
		byID := map[string]apigen.CredentialSummary{}
		for _, item := range list.Items {
			byID[item.CredentialId] = item
		}
		revoked, ok := byID[world.credentialID]
		if !ok {
			t.Fatalf("%s missing revoked credential", tc.name)
		}
		if revoked.Status != apigen.Revoked || revoked.RevokedAt == nil {
			t.Errorf("%s revoked summary = %+v", tc.name, revoked)
		}
		if revoked.SignCount != 0 {
			t.Errorf("%s revoked sign_count = %d, want 0", tc.name, revoked.SignCount)
		}
		if revoked.RevokedAt != nil {
			if _, err := time.Parse(time.RFC3339Nano, *revoked.RevokedAt); err != nil {
				t.Errorf("%s revoked_at = %q: %v", tc.name, *revoked.RevokedAt, err)
			}
		}
		active, ok := byID[secondID]
		if !ok {
			t.Fatalf("%s missing second credential", tc.name)
		}
		if active.Status != apigen.Active || active.RevokedAt != nil {
			t.Errorf("%s active summary = %+v", tc.name, active)
		}
		if active.CredentialId != secondID || active.Person.PersonId != world.personID ||
			active.Person.GithubLogin != "alice" || active.Algorithm != apigen.ES256 ||
			active.Aaguid != hex.EncodeToString(secondAAGUID[:]) || !active.BackupEligible || active.SignCount != 1 {
			t.Errorf("%s second summary = %+v", tc.name, active)
		}
		if !active.UsableAfter.Equal(time.Unix(usableAfter+3600, 0).UTC()) || active.EnrolledAt.IsZero() {
			t.Errorf("%s second times = enrolled %v usable_after %v", tc.name, active.EnrolledAt, active.UsableAfter)
		}
		third := byID[thirdID]
		if third.Status != apigen.Active || third.Aaguid != hex.EncodeToString(thirdAAGUID[:]) || third.BackupEligible || third.SignCount != 0 {
			t.Errorf("%s third summary = %+v", tc.name, third)
		}
		if !third.UsableAfter.Equal(time.Unix(usableAfter, 0).UTC()) {
			t.Errorf("%s third usable_after = %v", tc.name, third.UsableAfter)
		}
	}

	// Other org isolation: only bob's credential is listed.
	otherList, err := svc.ListKeys(ctx, otherReadP)
	if err != nil {
		t.Fatalf("other ListKeys: %v", err)
	}
	if len(otherList.Items) != 1 || otherList.Items[0].CredentialId != other.credentialID ||
		otherList.Items[0].Person.GithubLogin != "bob" {
		t.Errorf("other org keys = %+v", otherList)
	}

	// Missing auth is refused by the service.
	if _, err := svc.ListKeys(ctx, api.Principal{}); !errors.Is(err, api.ErrUnauthenticated) {
		t.Errorf("zero principal ListKeys = %v, want ErrUnauthenticated", err)
	}

	// Tampered projection rows and facts fail closed with ErrChainInvalid.
	countEvents := func() int {
		t.Helper()
		var n int
		if err := admin.QueryRow(ctx, `SELECT count(*) FROM public.events WHERE org_id = 'acme'`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	beforeEvents := countEvents()
	if _, err := admin.Exec(ctx, `UPDATE public.credentials SET sign_count = 99 WHERE org_id = 'acme' AND credential_id = $1`, thirdID); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.ListKeys(ctx, readP); !errors.Is(err, api.ErrChainInvalid) {
		t.Errorf("tampered credential projection ListKeys = %v, want ErrChainInvalid", err)
	}
	if _, err := admin.Exec(ctx, `UPDATE public.credentials SET sign_count = 0 WHERE org_id = 'acme' AND credential_id = $1`, thirdID); err != nil {
		t.Fatal(err)
	}

	if _, err := admin.Exec(ctx, `UPDATE public.persons SET github_login = 'mallory' WHERE org_id = 'acme' AND person_id = $1`, world.personID); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.ListKeys(ctx, readP); !errors.Is(err, api.ErrChainInvalid) {
		t.Errorf("tampered person projection ListKeys = %v, want ErrChainInvalid", err)
	}
	if _, err := admin.Exec(ctx, `UPDATE public.persons SET github_login = 'alice' WHERE org_id = 'acme' AND person_id = $1`, world.personID); err != nil {
		t.Fatal(err)
	}

	var oldBody []byte
	if err := admin.QueryRow(ctx, `
		SELECT body FROM public.events
		WHERE org_id = 'acme' AND type = $1 AND subject = $2`, facts.TypeCredentialEnrolled, thirdID).Scan(&oldBody); err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Exec(ctx, `ALTER TABLE public.events DISABLE TRIGGER ALL`); err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Exec(ctx, `UPDATE public.events SET body = $3 WHERE org_id = 'acme' AND type = $1 AND subject = $2`, facts.TypeCredentialEnrolled, thirdID, []byte(`{}`)); err != nil {
		t.Fatal(err)
	}
	var tamperRecoveryErr error
	if _, tamperRecoveryErr = svc.ListKeys(ctx, readP); !errors.Is(tamperRecoveryErr, api.ErrChainInvalid) {
		t.Errorf("tampered credential fact ListKeys = %v, want ErrChainInvalid", tamperRecoveryErr)
	}
	if _, err := admin.Exec(ctx, `UPDATE public.events SET body = $3 WHERE org_id = 'acme' AND type = $1 AND subject = $2`, facts.TypeCredentialEnrolled, thirdID, oldBody); err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Exec(ctx, `ALTER TABLE public.events ENABLE TRIGGER ALL`); err != nil {
		t.Fatal(err)
	}

	if _, err := admin.Exec(ctx, `
		INSERT INTO public.credentials (org_id, credential_id, person_id, alg, public_key, aaguid,
			backup_eligible, usable_after, sign_count, enrolled_seq, enrolled_at)
		VALUES ('acme', 'b3JwaGFu', $1, -7, '\x01', repeat('0', 32), false, 0, 0, 999999, now())`,
		world.personID); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.ListKeys(ctx, readP); !errors.Is(err, api.ErrChainInvalid) {
		t.Errorf("orphan credential projection ListKeys = %v, want ErrChainInvalid", err)
	}
	if _, err := admin.Exec(ctx, `DELETE FROM public.credentials WHERE org_id = 'acme' AND credential_id = 'b3JwaGFu'`); err != nil {
		t.Fatal(err)
	}

	if _, err := admin.Exec(ctx, `DELETE FROM public.credentials WHERE org_id = 'acme' AND credential_id = $1`, thirdID); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.ListKeys(ctx, readP); !errors.Is(err, api.ErrChainInvalid) {
		t.Errorf("missing credential projection ListKeys = %v, want ErrChainInvalid", err)
	}

	if got := countEvents(); got != beforeEvents {
		t.Errorf("ListKeys appended events: before=%d after=%d", beforeEvents, got)
	}
}
