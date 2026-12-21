package enroll_test

import (
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
	"github.com/bulkhead-labs/merge-checkers/internal/enroll"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/mds3"
	"github.com/bulkhead-labs/merge-checkers/internal/mds3/mds3test"
)

func s61TamperPayload(t *testing.T, blob []byte) []byte {
	t.Helper()
	parts := strings.Split(string(blob), ".")
	if len(parts) != 3 || len(parts[1]) < 16 {
		t.Fatalf("unexpected compact JWS shape")
	}
	pos := len(parts[1]) / 2
	b := []byte(parts[1])
	if b[pos] == 'A' {
		b[pos] = 'B'
	} else {
		b[pos] = 'A'
	}
	parts[1] = string(b)
	return []byte(strings.Join(parts, "."))
}

func TestS_61_2_EnrollmentRefusesBadAttestationAndMetadata(t *testing.T) {
	t.Run("missing metadata fails closed", func(t *testing.T) {
		f := newS61Fixture(t, "FIDO_CERTIFIED", "")
		missing := filepath.Join(t.TempDir(), "absent-mds3.jwt")
		verifier := mds3.NewVerifier(missing, mds3test.Pool(f.mdsRoot))
		w, personID, firstAuth := s61SetupWorld(t, verifier, []string{s61Hex(s61KnownAAGUID), s61Hex(s61UnknownAllowAAGUID)})
		inv := w.issueInviteWith(t, firstAuth, personID, "s61-missing-known")
		token, redeem, ch, uh := w.redeemInvite(t, inv.URL)
		if redeem.Options.Attestation != apigen.Direct {
			t.Fatalf("redeem attestation = %q, want direct", redeem.Options.Attestation)
		}
		before := countEvents(t, w.admin, w.ctx, testOrg, facts.TypeCredentialEnrolled)
		if _, err := w.finishWith(t, token, redeem, ch, uh, f.directAuthenticator(t, s61KnownAAGUID)); !errors.Is(err, enroll.ErrForbidden) {
			t.Fatalf("known AAGUID with missing metadata = %v, want ErrForbidden", err)
		}
		w.assertUnconsumedNoEnroll(t, token, redeem.ChallengeId, before)

		// Even an allowlisted AAGUID absent from MDS3 fails closed when the
		// metadata bundle is missing (load fails before entry lookup).
		invUnknown := w.issueInviteWith(t, firstAuth, personID, "s61-missing-unknown")
		tokenU, redeemU, chU, uhU := w.redeemInvite(t, invUnknown.URL)
		if _, err := w.finishWith(t, tokenU, redeemU, chU, uhU, s61NoneAuthenticator(t, s61UnknownAllowAAGUID)); !errors.Is(err, enroll.ErrForbidden) {
			t.Fatalf("unknown allowlisted AAGUID with missing metadata = %v, want ErrForbidden", err)
		}
		w.assertUnconsumedNoEnroll(t, tokenU, redeemU.ChallengeId, before)
	})

	t.Run("tampered metadata fails closed", func(t *testing.T) {
		f := newS61Fixture(t, "FIDO_CERTIFIED", "")
		tampered := s61TamperPayload(t, f.blob)
		path := filepath.Join(t.TempDir(), "tampered-mds3.jwt")
		mds3test.WriteFile(t, path, tampered)
		verifier := mds3.NewVerifier(path, mds3test.Pool(f.mdsRoot))
		w, personID, firstAuth := s61SetupWorld(t, verifier, []string{s61Hex(s61KnownAAGUID)})
		inv := w.issueInviteWith(t, firstAuth, personID, "s61-tampered")
		token, redeem, ch, uh := w.redeemInvite(t, inv.URL)
		before := countEvents(t, w.admin, w.ctx, testOrg, facts.TypeCredentialEnrolled)
		if _, err := w.finishWith(t, token, redeem, ch, uh, f.directAuthenticator(t, s61KnownAAGUID)); !errors.Is(err, enroll.ErrForbidden) {
			t.Fatalf("tampered metadata = %v, want ErrForbidden", err)
		}
		w.assertUnconsumedNoEnroll(t, token, redeem.ChallengeId, before)
	})

	t.Run("expired metadata fails closed", func(t *testing.T) {
		f := newS61Fixture(t, "FIDO_CERTIFIED", baseTime.AddDate(0, 0, -1).Format("2006-01-02"))
		verifier := f.verifier(t)
		w, personID, firstAuth := s61SetupWorld(t, verifier, []string{s61Hex(s61KnownAAGUID), s61Hex(s61UnknownAllowAAGUID)})
		inv := w.issueInviteWith(t, firstAuth, personID, "s61-expired")
		token, redeem, ch, uh := w.redeemInvite(t, inv.URL)
		before := countEvents(t, w.admin, w.ctx, testOrg, facts.TypeCredentialEnrolled)
		if _, err := w.finishWith(t, token, redeem, ch, uh, f.directAuthenticator(t, s61KnownAAGUID)); !errors.Is(err, enroll.ErrForbidden) {
			t.Fatalf("expired metadata = %v, want ErrForbidden", err)
		}
		w.assertUnconsumedNoEnroll(t, token, redeem.ChallengeId, before)
		invUnknown := w.issueInviteWith(t, firstAuth, personID, "s61-expired-unknown")
		tokenU, redeemU, chU, uhU := w.redeemInvite(t, invUnknown.URL)
		if _, err := w.finishWith(t, tokenU, redeemU, chU, uhU, s61NoneAuthenticator(t, s61UnknownAllowAAGUID)); !errors.Is(err, enroll.ErrForbidden) {
			t.Fatalf("unknown allowlisted AAGUID with expired metadata = %v, want ErrForbidden", err)
		}
		w.assertUnconsumedNoEnroll(t, tokenU, redeemU.ChallengeId, before)
	})

	t.Run("revoked metadata entry fails closed", func(t *testing.T) {
		f := newS61Fixture(t, "REVOKED", "")
		verifier := f.verifier(t)
		w, personID, firstAuth := s61SetupWorld(t, verifier, []string{s61Hex(s61KnownAAGUID)})
		inv := w.issueInviteWith(t, firstAuth, personID, "s61-revoked")
		token, redeem, ch, uh := w.redeemInvite(t, inv.URL)
		before := countEvents(t, w.admin, w.ctx, testOrg, facts.TypeCredentialEnrolled)
		if _, err := w.finishWith(t, token, redeem, ch, uh, f.directAuthenticator(t, s61KnownAAGUID)); !errors.Is(err, enroll.ErrForbidden) {
			t.Fatalf("revoked metadata entry = %v, want ErrForbidden", err)
		}
		w.assertUnconsumedNoEnroll(t, token, redeem.ChallengeId, before)
	})

	t.Run("untrusted attestation chain fails closed", func(t *testing.T) {
		f := newS61Fixture(t, "FIDO_CERTIFIED", "")
		verifier := f.verifier(t)
		w, personID, firstAuth := s61SetupWorld(t, verifier, []string{s61Hex(s61KnownAAGUID)})
		inv := w.issueInviteWith(t, firstAuth, personID, "s61-chain")
		token, redeem, ch, uh := w.redeemInvite(t, inv.URL)
		chain, signer := s61WrongChainCert(t, s61KnownAAGUID)
		auth := s61X5CAuthenticator(t, s61KnownAAGUID, chain, signer)
		before := countEvents(t, w.admin, w.ctx, testOrg, facts.TypeCredentialEnrolled)
		if _, err := w.finishWith(t, token, redeem, ch, uh, auth); !errors.Is(err, enroll.ErrForbidden) {
			t.Fatalf("untrusted attestation chain = %v, want ErrForbidden", err)
		}
		w.assertUnconsumedNoEnroll(t, token, redeem.ChallengeId, before)
	})

	t.Run("empty allowlist unaffected by unavailable metadata", func(t *testing.T) {
		cases := []struct {
			name    string
			newPath func(t *testing.T, f *s61Fixture) (string, *s61Fixture)
		}{
			{
				name: "missing",
				newPath: func(t *testing.T, f *s61Fixture) (string, *s61Fixture) {
					return filepath.Join(t.TempDir(), "missing.jwt"), f
				},
			},
			{
				name: "tampered",
				newPath: func(t *testing.T, f *s61Fixture) (string, *s61Fixture) {
					path := filepath.Join(t.TempDir(), "tampered.jwt")
					mds3test.WriteFile(t, path, s61TamperPayload(t, f.blob))
					return path, f
				},
			},
			{
				name: "expired",
				newPath: func(t *testing.T, f *s61Fixture) (string, *s61Fixture) {
					expired := newS61Fixture(t, "FIDO_CERTIFIED", baseTime.AddDate(0, 0, -1).Format("2006-01-02"))
					return expired.verifierPath(t), expired
				},
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				f := newS61Fixture(t, "FIDO_CERTIFIED", "")
				path, rootsFixture := tc.newPath(t, f)
				verifier := mds3.NewVerifier(path, mds3test.Pool(rootsFixture.mdsRoot))
				w, personID, firstAuth := s61SetupWorld(t, verifier, []string{})
				inv := w.issueInviteWith(t, firstAuth, personID, "s61-empty-"+tc.name)
				token, redeem, ch, uh := w.redeemInvite(t, inv.URL)
				if redeem.Options.Attestation != apigen.None {
					t.Fatalf("empty allowlist redeem attestation = %q, want none", redeem.Options.Attestation)
				}
				before := countEvents(t, w.admin, w.ctx, testOrg, facts.TypeCredentialEnrolled)
				if _, err := w.finishWith(t, token, redeem, ch, uh, s61NoneAuthenticator(t, s61KnownAAGUID)); err != nil {
					t.Fatalf("empty allowlist enrollment with %s metadata: %v", tc.name, err)
				}
				if got := countEvents(t, w.admin, w.ctx, testOrg, facts.TypeCredentialEnrolled); got != before+1 {
					t.Errorf("credential.enrolled = %d, want %d", got, before+1)
				}
			})
		}
	})
}
