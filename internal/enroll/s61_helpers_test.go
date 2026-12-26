package enroll_test

import (
	"crypto"
	"encoding/base64"
	"encoding/hex"
	"path/filepath"
	"testing"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
	"github.com/bulkhead-labs/merge-checkers/internal/checks"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/enroll"
	"github.com/bulkhead-labs/merge-checkers/internal/mds3"
	"github.com/bulkhead-labs/merge-checkers/internal/mds3/mds3test"
	"github.com/bulkhead-labs/merge-checkers/internal/webauthn/webauthntest"
)

var (
	s61KnownAAGUID        = [16]byte{0x61, 0x61, 0x61, 0x61, 0x61, 0x61, 0x61, 0x61, 0x61, 0x61, 0x61, 0x61, 0x61, 0x61, 0x61, 0x61}
	s61UnknownAllowAAGUID = [16]byte{0x62, 0x62, 0x62, 0x62, 0x62, 0x62, 0x62, 0x62, 0x62, 0x62, 0x62, 0x62, 0x62, 0x62, 0x62, 0x62}
	s61UnlistedAAGUID     = [16]byte{0x63, 0x63, 0x63, 0x63, 0x63, 0x63, 0x63, 0x63, 0x63, 0x63, 0x63, 0x63, 0x63, 0x63, 0x63, 0x63}
)

func s61Hex(a [16]byte) string { return hex.EncodeToString(a[:]) }

// s61Window returns a certificate validity window that covers both the test
// service clock (baseTime) and the real clock go-webauthn uses for its own
// packed attestation certificate checks.
func s61Window() (time.Time, time.Time) {
	realNow := time.Now().UTC()
	start := baseTime
	if realNow.Before(start) {
		start = realNow
	}
	end := baseTime
	if realNow.After(end) {
		end = realNow
	}
	return start.Add(-24 * time.Hour), end.Add(48 * time.Hour)
}

type s61Fixture struct {
	attRoot   *mds3test.Cert
	attInter  *mds3test.Cert
	mdsRoot   *mds3test.Cert
	mdsSigner *mds3test.Cert
	blob      []byte
	notBefore time.Time
	notAfter  time.Time
}

func newS61Fixture(t *testing.T, status string, nextUpdate string) *s61Fixture {
	t.Helper()
	notBefore, notAfter := s61Window()
	rootNotBefore := notBefore.AddDate(-1, 0, 0)
	rootNotAfter := notAfter.AddDate(1, 0, 0)
	mdsRoot := mds3test.NewRoot(t, "Synthetic MDS Root", rootNotBefore, rootNotAfter)
	mdsSigner := mdsRoot.Issue(t, mds3test.IssueOptions{
		CN: "Synthetic MDS Signer", NotBefore: notBefore, NotAfter: notAfter,
	})
	attRoot := mds3test.NewRoot(t, "Synthetic Attestation Root", rootNotBefore, rootNotAfter)
	attInter := attRoot.Issue(t, mds3test.IssueOptions{
		CN: "Synthetic Attestation Intermediate", IsCA: true,
		NotBefore: notBefore, NotAfter: notAfter,
	})
	reports := []mds3test.StatusReport(nil)
	if status != "" && status != "FIDO_CERTIFIED" {
		reports = []mds3test.StatusReport{{Status: status, EffectiveDate: baseTime.AddDate(0, 0, -5).Format("2006-01-02")}}
	}
	if nextUpdate == "" {
		nextUpdate = baseTime.AddDate(0, 1, 0).Format("2006-01-02")
	}
	blob := mds3test.SignBlob(t, mds3test.BlobSpec{
		NextUpdate: nextUpdate,
		Entries: []mds3test.EntrySpec{{
			AAGUID:        mds3test.UUID(s61KnownAAGUID),
			RootCerts:     [][]byte{attRoot.DER},
			StatusReports: reports,
		}},
	}, mdsSigner, "ES256")
	return &s61Fixture{
		attRoot: attRoot, attInter: attInter, mdsRoot: mdsRoot, mdsSigner: mdsSigner,
		blob: blob, notBefore: notBefore, notAfter: notAfter,
	}
}

func (f *s61Fixture) verifierPath(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "mds3-blob.jwt")
	mds3test.WriteFile(t, path, f.blob)
	return path
}

func (f *s61Fixture) verifier(t *testing.T) *mds3.Verifier {
	t.Helper()
	return mds3.NewVerifier(f.verifierPath(t), mds3test.Pool(f.mdsRoot))
}

func (f *s61Fixture) leaf(t *testing.T, aaguid [16]byte, rsaKey bool) *mds3test.Cert {
	t.Helper()
	return f.attInter.Issue(t, mds3test.IssueOptions{
		CN: "Synthetic Attestation Leaf", AAGUID: &aaguid, RSA: rsaKey,
		NotBefore: f.notBefore, NotAfter: f.notAfter,
	})
}

func (f *s61Fixture) directAuthenticator(t *testing.T, aaguid [16]byte) *webauthntest.Authenticator {
	t.Helper()
	leaf := f.leaf(t, aaguid, false)
	return s61X5CAuthenticator(t, aaguid, [][]byte{leaf.DER, f.attInter.DER}, leaf.Key)
}

func s61NoneAuthenticator(t *testing.T, aaguid [16]byte) *webauthntest.Authenticator {
	t.Helper()
	auth, err := webauthntest.New(webauthntest.Options{
		AAGUID: aaguid, UV: true, UP: true, CounterStep: 1,
	})
	if err != nil {
		t.Fatalf("webauthntest.New: %v", err)
	}
	return auth
}

func s61X5CAuthenticator(t *testing.T, aaguid [16]byte, chain [][]byte, signer crypto.Signer) *webauthntest.Authenticator {
	t.Helper()
	auth, err := webauthntest.New(webauthntest.Options{
		AAGUID: aaguid, UV: true, UP: true, CounterStep: 1,
		Format: webauthntest.FormatPacked,
		X5C:    &webauthntest.X5C{Chain: chain, Signer: signer, Alg: -7},
	})
	if err != nil {
		t.Fatalf("webauthntest.New: %v", err)
	}
	return auth
}

func (w *enrollWorld) appendAllowlistPolicy(t *testing.T, personID string, aaguids []string) {
	t.Helper()
	p := checks.M1Policy([]string{"alice"}, nil)
	p.Release.AAGUIDs = append([]string(nil), aaguids...)
	p.Governance = &engine.Governance{
		Admins:                 []string{personID},
		AdminQuorum:            intPtr(1),
		EnrollmentDelaySeconds: intPtr(0),
	}
	w.appendPolicy(p)
}

func (w *enrollWorld) issueInviteWith(t *testing.T, auth *webauthntest.Authenticator, personID, nonce string) enroll.IssuedInvite {
	t.Helper()
	expires := w.clock.Now().Add(5 * time.Minute).Unix()
	inv, err := w.svc.IssueEnrollInvite(w.ctx, enroll.IssueInviteRequest{
		Org: testOrg, Actor: "test", PersonID: personID,
		Nonce: nonce, Expires: expires,
		Assertions: w.signEnrollAction(auth, testOrg, personID, nonce, expires, webauthntest.Mutate{}),
	})
	if err != nil {
		t.Fatalf("IssueEnrollInvite %s: %v", nonce, err)
	}
	return inv
}

func (w *enrollWorld) redeemInvite(t *testing.T, inviteURL string) (string, apigen.EnrollRedeemResponse, []byte, []byte) {
	t.Helper()
	token := inviteToken(t, inviteURL)
	proof := w.proofForToken(t, token)
	redeem, err := w.svc.Redeem(w.ctx, token, proof)
	if err != nil {
		t.Fatalf("Redeem: %v", err)
	}
	challenge, err := base64.RawURLEncoding.DecodeString(redeem.Options.Challenge)
	if err != nil {
		t.Fatalf("decode challenge: %v", err)
	}
	userHandle, err := base64.RawURLEncoding.DecodeString(redeem.Options.UserId)
	if err != nil {
		t.Fatalf("decode user id: %v", err)
	}
	return token, redeem, challenge, userHandle
}

func (w *enrollWorld) finishWith(t *testing.T, token string, redeem apigen.EnrollRedeemResponse, challenge, userHandle []byte, auth *webauthntest.Authenticator) (apigen.EnrollRegisterResponse, error) {
	t.Helper()
	reg, err := auth.MakeCredential(redeem.Options.RpId, w.origin, challenge, userHandle)
	if err != nil {
		t.Fatalf("MakeCredential: %v", err)
	}
	return w.svc.FinishEnroll(w.ctx, enroll.RegisterInput{
		InviteToken:       token,
		ChallengeID:       redeem.ChallengeId,
		CredentialID:      base64.RawURLEncoding.EncodeToString(reg.CredentialID),
		ClientDataJSON:    base64.RawURLEncoding.EncodeToString(reg.ClientDataJSON),
		AttestationObject: base64.RawURLEncoding.EncodeToString(reg.AttestationObject),
		ProofCookie:       w.proofForToken(t, token),
	})
}

func (w *enrollWorld) assertUnconsumedNoEnroll(t *testing.T, token, challengeID string, enrolledBefore int) {
	t.Helper()
	hash := sha256HexBytes(token)
	var inviteConsumed, challengeConsumed bool
	if err := w.admin.QueryRow(w.ctx, `SELECT consumed_at IS NOT NULL FROM public.enroll_invites WHERE org_id=$1 AND token_hash=$2`, testOrg, hash).Scan(&inviteConsumed); err != nil {
		t.Fatalf("query invite consumed: %v", err)
	}
	if inviteConsumed {
		t.Error("refused enrollment consumed the invite")
	}
	if err := w.admin.QueryRow(w.ctx, `SELECT consumed_at IS NOT NULL FROM public.enroll_challenges WHERE org_id=$1 AND challenge_id=$2`, testOrg, challengeID).Scan(&challengeConsumed); err != nil {
		t.Fatalf("query challenge consumed: %v", err)
	}
	if challengeConsumed {
		t.Error("refused enrollment consumed the challenge")
	}
	if got := countEvents(t, w.admin, w.ctx, testOrg, factsCredentialEnrolled); got != enrolledBefore {
		t.Errorf("refused enrollment changed credential.enrolled count from %d to %d", enrolledBefore, got)
	}
}

// factsCredentialEnrolled avoids an extra import alias in helper code.
const factsCredentialEnrolled = "credential.enrolled"

func s61SetupWorld(t *testing.T, verifier *mds3.Verifier, aaguids []string) (w *enrollWorld, personID string, firstAuth *webauthntest.Authenticator) {
	t.Helper()
	w = newEnrollWorldWithMDS3(t, verifier)
	res := w.bootstrap()
	if _, err := w.linkPerson(res.InviteURL, "alice"); err != nil {
		t.Fatalf("link alice: %v", err)
	}
	firstAuth = newAuthenticator(t, false)
	if _, err := w.registerKey(res.InviteURL, firstAuth); err != nil {
		t.Fatalf("first key register: %v", err)
	}
	w.appendAllowlistPolicy(t, res.PersonID, aaguids)
	return w, res.PersonID, firstAuth
}

func s61WrongChainCert(t *testing.T, aaguid [16]byte) ([][]byte, crypto.Signer) {
	t.Helper()
	notBefore, notAfter := s61Window()
	root := mds3test.NewRoot(t, "Synthetic Untrusted Root", notBefore.AddDate(-1, 0, 0), notAfter.AddDate(1, 0, 0))
	leaf := root.Issue(t, mds3test.IssueOptions{
		CN: "Synthetic Untrusted Leaf", AAGUID: &aaguid, NotBefore: notBefore, NotAfter: notAfter,
	})
	return [][]byte{leaf.DER}, leaf.Key
}
