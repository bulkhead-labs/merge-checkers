package mds3_test

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/mds3"
	"github.com/bulkhead-labs/merge-checkers/internal/mds3/mds3test"
)

var (
	testAAGUID    = [16]byte{0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xab, 0xac, 0xad, 0xae, 0xaf, 0xb0}
	otherAAGUID   = [16]byte{0xb1, 0xb2, 0xb3, 0xb4, 0xb5, 0xb6, 0xb7, 0xb8, 0xb9, 0xba, 0xbb, 0xbc, 0xbd, 0xbe, 0xbf, 0xc0}
	unknownAAGUID = [16]byte{0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7, 0xc8, 0xc9, 0xca, 0xcb, 0xcc, 0xcd, 0xce, 0xcf, 0xd0}
	testNow       = time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
)

func aaguidHex(a [16]byte) string { return hex.EncodeToString(a[:]) }

func testAuthData(aaguid [16]byte) []byte {
	data := make([]byte, 37+16)
	// Synthetic authenticator data: only the attested credential AAGUID
	// slice (37..53) is read by this layer.
	copy(data[37:53], aaguid[:])
	return data
}

func signAttestation(t *testing.T, signer crypto.Signer, alg int64, authData, clientDataJSON []byte) []byte {
	t.Helper()
	clientHash := sha256.Sum256(clientDataJSON)
	message := make([]byte, 0, len(authData)+len(clientHash))
	message = append(message, authData...)
	message = append(message, clientHash[:]...)
	sum := sha256.Sum256(message)
	switch alg {
	case mds3.AlgES256:
		key, ok := signer.(*ecdsa.PrivateKey)
		if !ok || key.Curve != elliptic.P256() {
			t.Fatal("signAttestation: ES256 requires ECDSA P-256")
		}
		sig, err := ecdsa.SignASN1(rand.Reader, key, sum[:])
		if err != nil {
			t.Fatal(err)
		}
		return sig
	case mds3.AlgRS256:
		key, ok := signer.(*rsa.PrivateKey)
		if !ok {
			t.Fatal("signAttestation: RS256 requires RSA")
		}
		sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:])
		if err != nil {
			t.Fatal(err)
		}
		return sig
	default:
		t.Fatalf("signAttestation: unsupported alg %d", alg)
		return nil
	}
}

func makeAttestation(t *testing.T, alg int64, chain [][]byte, signer crypto.Signer, aaguid [16]byte, clientDataJSON []byte) (mds3.Attestation, []byte, []byte) {
	t.Helper()
	authData := testAuthData(aaguid)
	sig := signAttestation(t, signer, alg, authData, clientDataJSON)
	return mds3.Attestation{
		Format:    "packed",
		Alg:       alg,
		Signature: sig,
		X5C:       chain,
		HasX5C:    true,
	}, authData, clientDataJSON
}

func writeBlob(t *testing.T, blob []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "mds3-blob.jwt")
	mds3test.WriteFile(t, path, blob)
	return path
}

func TestS_61_1_SyntheticMetadataAndDirectAttestation(t *testing.T) {
	rootNotBefore := testNow.AddDate(-1, 0, 0)
	rootNotAfter := testNow.AddDate(1, 0, 0)
	mdsRoot := mds3test.NewRoot(t, "Synthetic MDS Root", rootNotBefore, rootNotAfter)
	mdsSignerES := mdsRoot.Issue(t, mds3test.IssueOptions{
		CN: "Synthetic MDS ES256 Signer", NotBefore: testNow.AddDate(0, -1, 0), NotAfter: testNow.AddDate(0, 1, 0),
	})
	mdsSignerRS := mdsRoot.Issue(t, mds3test.IssueOptions{
		CN: "Synthetic MDS RS256 Signer", RSA: true,
		NotBefore: testNow.AddDate(0, -1, 0), NotAfter: testNow.AddDate(0, 1, 0),
	})
	attRoot := mds3test.NewRoot(t, "Synthetic Attestation Root", rootNotBefore, rootNotAfter)
	attInter := attRoot.Issue(t, mds3test.IssueOptions{
		CN: "Synthetic Attestation Intermediate", IsCA: true,
		NotBefore: testNow.AddDate(0, -1, 0), NotAfter: testNow.AddDate(0, 1, 0),
	})
	leafES := attInter.Issue(t, mds3test.IssueOptions{
		CN: "Synthetic ES256 Attestation Leaf", AAGUID: &testAAGUID,
		NotBefore: testNow.AddDate(0, -1, 0), NotAfter: testNow.AddDate(0, 1, 0),
	})
	leafRS := attInter.Issue(t, mds3test.IssueOptions{
		CN: "Synthetic RS256 Attestation Leaf", AAGUID: &testAAGUID, RSA: true,
		NotBefore: testNow.AddDate(0, -1, 0), NotAfter: testNow.AddDate(0, 1, 0),
	})
	leafNoAAGUIDExt := attInter.Issue(t, mds3test.IssueOptions{
		CN:        "Synthetic No-Extension Attestation Leaf",
		NotBefore: testNow.AddDate(0, -1, 0), NotAfter: testNow.AddDate(0, 1, 0),
	})
	otherRoot := mds3test.NewRoot(t, "Synthetic Other Root", rootNotBefore, rootNotAfter)

	spec := mds3test.BlobSpec{
		No:         7,
		NextUpdate: testNow.AddDate(0, 1, 0).Format("2006-01-02"),
		Entries: []mds3test.EntrySpec{
			{AAGUID: mds3test.UUID(testAAGUID), RootCerts: [][]byte{attRoot.DER}},
			{
				AAGUID:    mds3test.UUID(otherAAGUID),
				RootCerts: [][]byte{attRoot.DER},
				StatusReports: []mds3test.StatusReport{
					{Status: "FIDO_CERTIFIED_L2plus", EffectiveDate: "2026-06-01"},
				},
			},
		},
	}
	for _, tc := range []struct {
		name   string
		alg    string
		signer *mds3test.Cert
	}{
		{name: "ES256 BLOB", alg: "ES256", signer: mdsSignerES},
		{name: "RS256 BLOB", alg: "RS256", signer: mdsSignerRS},
	} {
		t.Run(tc.name, func(t *testing.T) {
			blob := mds3test.SignBlob(t, spec, tc.signer, tc.alg)
			v := mds3.NewVerifier(writeBlob(t, blob), mds3test.Pool(mdsRoot))
			loaded, err := v.Load(testNow)
			if err != nil {
				t.Fatalf("Load: %v", err)
			}
			if loaded.No != 7 || loaded.LegalHeader == "" || loaded.NextUpdate.Format("2006-01-02") != testNow.AddDate(0, 1, 0).Format("2006-01-02") {
				t.Errorf("loaded blob = no=%d legal=%q nextUpdate=%v", loaded.No, loaded.LegalHeader, loaded.NextUpdate)
			}
			entry, ok := loaded.Lookup(aaguidHex(testAAGUID))
			if !ok || entry.AAGUID != aaguidHex(testAAGUID) || len(entry.RootCertificates) != 1 {
				t.Fatalf("known entry = %+v ok=%v", entry, ok)
			}
			if status, ok := entry.Status(); !ok || status != "FIDO_CERTIFIED" {
				t.Errorf("entry status = %q ok=%v", status, ok)
			}
			otherEntry, ok := loaded.Lookup(aaguidHex(otherAAGUID))
			if !ok {
				t.Fatal("other entry missing")
			}
			if status, ok := otherEntry.Status(); !ok || status != "FIDO_CERTIFIED_L2plus" {
				t.Errorf("other entry status = %q ok=%v", status, ok)
			}
			if _, ok := loaded.Lookup(aaguidHex(unknownAAGUID)); ok {
				t.Error("unknown AAGUID unexpectedly present")
			}

			clientData := []byte(`{"type":"webauthn.create","challenge":"synthetic","origin":"https://gate.example.com"}`)
			for _, attCase := range []struct {
				name   string
				alg    int64
				chain  [][]byte
				signer crypto.Signer
				leaf   *mds3test.Cert
			}{
				{name: "ES256 leaf with intermediate", alg: mds3.AlgES256, chain: [][]byte{leafES.DER, attInter.DER}, signer: leafES.Key, leaf: leafES},
				{name: "RS256 leaf with intermediate", alg: mds3.AlgRS256, chain: [][]byte{leafRS.DER, attInter.DER}, signer: leafRS.Key, leaf: leafRS},
				{name: "leaf without AAGUID extension", alg: mds3.AlgES256, chain: [][]byte{leafNoAAGUIDExt.DER, attInter.DER}, signer: leafNoAAGUIDExt.Key, leaf: leafNoAAGUIDExt},
			} {
				att, authData, client := makeAttestation(t, attCase.alg, attCase.chain, attCase.signer, testAAGUID, clientData)
				known, err := v.VerifyRegistration(testNow, aaguidHex(testAAGUID), att, authData, client)
				if err != nil || !known {
					t.Errorf("%s: VerifyRegistration known=%v err=%v, want known true nil", attCase.name, known, err)
				}
			}

			// Decision 9: an explicitly allowlisted AAGUID absent from a valid
			// bundle returns known=false, nil (the caller lets it pass).
			known, err := v.VerifyRegistration(testNow, aaguidHex(unknownAAGUID), mds3.Attestation{Format: "none"}, testAuthData(unknownAAGUID), clientData)
			if err != nil || known {
				t.Errorf("unknown AAGUID in valid bundle: known=%v err=%v, want false nil", known, err)
			}
			_ = otherRoot
		})
	}
}

func TestS_61_1_AllowedStatusesAndLatestReport(t *testing.T) {
	rootNotBefore := testNow.AddDate(-1, 0, 0)
	rootNotAfter := testNow.AddDate(1, 0, 0)
	mdsRoot := mds3test.NewRoot(t, "Synthetic MDS Root", rootNotBefore, rootNotAfter)
	mdsSigner := mdsRoot.Issue(t, mds3test.IssueOptions{
		CN: "Synthetic MDS Signer", NotBefore: testNow.AddDate(0, -1, 0), NotAfter: testNow.AddDate(0, 1, 0),
	})
	attRoot := mds3test.NewRoot(t, "Synthetic Attestation Root", rootNotBefore, rootNotAfter)
	allowed := []string{
		"NOT_FIDO_CERTIFIED", "FIDO_CERTIFIED", "FIDO_CERTIFIED_L1", "FIDO_CERTIFIED_L1plus",
		"FIDO_CERTIFIED_L2", "FIDO_CERTIFIED_L2plus", "FIDO_CERTIFIED_L3", "FIDO_CERTIFIED_L3plus",
		"FIPS140_CERTIFIED_L1", "FIPS140_CERTIFIED_L2", "FIPS140_CERTIFIED_L3", "FIPS140_CERTIFIED_L4",
		"UPDATE_AVAILABLE", "SELF_ASSERTION_SUBMITTED",
	}
	for _, status := range allowed {
		t.Run(status, func(t *testing.T) {
			blob := mds3test.SignBlob(t, mds3test.BlobSpec{
				NextUpdate: testNow.AddDate(0, 1, 0).Format("2006-01-02"),
				Entries: []mds3test.EntrySpec{{
					AAGUID:        mds3test.UUID(testAAGUID),
					RootCerts:     [][]byte{attRoot.DER},
					StatusReports: []mds3test.StatusReport{{Status: status, EffectiveDate: "2026-01-01"}},
				}},
			}, mdsSigner, "ES256")
			v := mds3.NewVerifier(writeBlob(t, blob), mds3test.Pool(mdsRoot))
			loaded, err := v.Load(testNow)
			if err != nil {
				t.Fatalf("Load: %v", err)
			}
			entry, _ := loaded.Lookup(aaguidHex(testAAGUID))
			if err := entry.CheckStatus(); err != nil {
				t.Errorf("status %s refused: %v", status, err)
			}
		})
	}
	// The latest report by effectiveDate wins: a later certification after an
	// earlier revocation is accepted.
	blob := mds3test.SignBlob(t, mds3test.BlobSpec{
		NextUpdate: testNow.AddDate(0, 1, 0).Format("2006-01-02"),
		Entries: []mds3test.EntrySpec{{
			AAGUID:    mds3test.UUID(testAAGUID),
			RootCerts: [][]byte{attRoot.DER},
			StatusReports: []mds3test.StatusReport{
				{Status: "REVOKED", EffectiveDate: "2026-01-01"},
				{Status: "FIDO_CERTIFIED", EffectiveDate: "2026-02-01"},
			},
		}},
	}, mdsSigner, "ES256")
	v := mds3.NewVerifier(writeBlob(t, blob), mds3test.Pool(mdsRoot))
	loaded, err := v.Load(testNow)
	if err != nil {
		t.Fatalf("Load latest: %v", err)
	}
	entry, _ := loaded.Lookup(aaguidHex(testAAGUID))
	if err := entry.CheckStatus(); err != nil {
		t.Errorf("latest certification after earlier revocation refused: %v", err)
	}
}

func TestS_61_1_MixedBlobEntriesAndCrossSignedRootChain(t *testing.T) {
	rootNotBefore := testNow.AddDate(-1, 0, 0)
	rootNotAfter := testNow.AddDate(1, 0, 0)
	mdsRoot := mds3test.NewRoot(t, "Synthetic Pinned MDS Root", rootNotBefore, rootNotAfter)
	oldRoot := mds3test.NewRoot(t, "Synthetic Old MDS Root", rootNotBefore, rootNotAfter)
	crossSignedRoot := oldRoot.CrossSignRoot(t, mdsRoot)
	mdsInter := mdsRoot.Issue(t, mds3test.IssueOptions{
		CN: "Synthetic MDS Signing Intermediate", IsCA: true,
		NotBefore: testNow.AddDate(0, -1, 0), NotAfter: testNow.AddDate(0, 1, 0),
	})
	mdsSigner := mdsInter.Issue(t, mds3test.IssueOptions{
		CN:        "Synthetic MDS Signer Leaf",
		NotBefore: testNow.AddDate(0, -1, 0), NotAfter: testNow.AddDate(0, 1, 0),
	})
	attInter := mdsRoot.Issue(t, mds3test.IssueOptions{
		CN: "Synthetic Attestation Intermediate", IsCA: true,
		NotBefore: testNow.AddDate(0, -1, 0), NotAfter: testNow.AddDate(0, 1, 0),
	})
	leaf := attInter.Issue(t, mds3test.IssueOptions{
		CN: "Synthetic Attestation Leaf", AAGUID: &testAAGUID,
		NotBefore: testNow.AddDate(0, -1, 0), NotAfter: testNow.AddDate(0, 1, 0),
	})
	emptyRootAAGUID := [16]byte{0xd1, 0xd2, 0xd3, 0xd4, 0xd5, 0xd6, 0xd7, 0xd8, 0xd9, 0xda, 0xdb, 0xdc, 0xdd, 0xde, 0xdf, 0xe0}
	emptyRootLeaf := attInter.Issue(t, mds3test.IssueOptions{
		CN: "Synthetic Empty-Root Attestation Leaf", AAGUID: &emptyRootAAGUID,
		NotBefore: testNow.AddDate(0, -1, 0), NotAfter: testNow.AddDate(0, 1, 0),
	})

	// Mirrors the real unmodified FIDO MDS3 BLOB shape: a non-AAGUID (U2F/UAF)
	// entry, an AAGUID entry with an empty attestationRootCertificates array,
	// and normal AAGUID entries in one signed bundle, with the JWS x5c chain
	// containing a cross-signed root certificate (leaf -> intermediate ->
	// cross-signed root).
	blob := mds3test.SignBlob(t, mds3test.BlobSpec{
		No:         312,
		NextUpdate: testNow.AddDate(0, 1, 0).Format("2006-01-02"),
		Entries: []mds3test.EntrySpec{
			{OmitPayloadAAGUID: true, RootCerts: [][]byte{mdsRoot.DER}},
			{AAGUID: mds3test.UUID(emptyRootAAGUID), RootCerts: nil},
			{AAGUID: mds3test.UUID(testAAGUID), RootCerts: [][]byte{mdsRoot.DER}},
		},
	}, mdsSigner, "ES256", mdsInter.DER, crossSignedRoot.DER)
	v := mds3.NewVerifier(writeBlob(t, blob), mds3test.Pool(mdsRoot))
	loaded, err := v.Load(testNow)
	if err != nil {
		t.Fatalf("Load mixed bundle with cross-signed root chain: %v", err)
	}
	if _, ok := loaded.Lookup(aaguidHex(unknownAAGUID)); ok {
		t.Error("unknown AAGUID unexpectedly present")
	}
	emptyRootEntry, ok := loaded.Lookup(aaguidHex(emptyRootAAGUID))
	if !ok || emptyRootEntry.AAGUID != aaguidHex(emptyRootAAGUID) || len(emptyRootEntry.RootCertificates) != 0 {
		t.Fatalf("empty-root entry = %+v ok=%v, want known with no roots", emptyRootEntry, ok)
	}
	if status, ok := emptyRootEntry.Status(); !ok || status != "FIDO_CERTIFIED" {
		t.Errorf("empty-root entry status = %q ok=%v", status, ok)
	}
	if err := emptyRootEntry.CheckStatus(); err != nil {
		t.Errorf("empty-root entry status refused: %v", err)
	}

	clientData := []byte(`{"type":"webauthn.create","challenge":"synthetic","origin":"https://gate.example.com"}`)
	// A known AAGUID with an empty root pool must not downgrade to an unknown
	// decision-9 pass: selecting it fails closed with ErrAttestationChain.
	att, authData, client := makeAttestation(t, mds3.AlgES256,
		[][]byte{emptyRootLeaf.DER, attInter.DER, crossSignedRoot.DER},
		emptyRootLeaf.Key, emptyRootAAGUID, clientData)
	known, err := v.VerifyRegistration(testNow, aaguidHex(emptyRootAAGUID), att, authData, client)
	if !known || !errors.Is(err, mds3.ErrAttestationChain) {
		t.Errorf("empty-root AAGUID = known=%v err=%v, want known true ErrAttestationChain", known, err)
	}

	// Normal entries in the mixed bundle still verify, including an attestation
	// x5c chain carrying the cross-signed root (leaf -> intermediate ->
	// cross-signed root).
	testEntry, ok := loaded.Lookup(aaguidHex(testAAGUID))
	if !ok || len(testEntry.RootCertificates) != 1 {
		t.Fatalf("normal entry = %+v ok=%v", testEntry, ok)
	}
	att, authData, client = makeAttestation(t, mds3.AlgES256,
		[][]byte{leaf.DER, attInter.DER, crossSignedRoot.DER}, leaf.Key, testAAGUID, clientData)
	known, err = v.VerifyRegistration(testNow, aaguidHex(testAAGUID), att, authData, client)
	if err != nil || !known {
		t.Errorf("normal entry with cross-signed root chain = known=%v err=%v, want known true nil", known, err)
	}
}

func TestS_61_1_PinnedRootsAndLicenseGuard(t *testing.T) {
	pool := mds3.PinnedRoots()
	if pool == nil || len(pool.Subjects()) != 1 {
		t.Fatalf("PinnedRoots subjects = %v, want exactly the GlobalSign Root R46 anchor", pool)
	}
	// Mutating a returned pool must not alter future copies.
	extra := mds3test.NewRoot(t, "Unrelated", testNow.Add(-time.Hour), testNow.Add(time.Hour))
	pool.AddCert(extra.Cert)
	if got := len(mds3.PinnedRoots().Subjects()); got != 1 {
		t.Errorf("PinnedRoots after mutating a copy has %d subjects, want 1", got)
	}

	// License guard: the public repo commits no FIDO MDS metadata or fixture
	// files; tests build synthetic metadata in memory. The spec records the
	// license rule and the operator-bundled path setting.
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	root := filepath.Clean(filepath.Join(filepath.Dir(file), "..", ".."))
	if _, err := os.Stat(filepath.Join(root, "internal", "mds3", "testdata")); err == nil {
		t.Error("internal/mds3/testdata exists; fixtures must be synthetic in memory, not committed metadata")
	}
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			switch d.Name() {
			case ".git", ".mc", "bin", "node_modules", "dist":
				return filepath.SkipDir
			}
			return nil
		}
		switch strings.ToLower(filepath.Ext(path)) {
		case ".jwt", ".jws", ".mds3":
			t.Errorf("committed metadata-like file %s", path)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk repo: %v", err)
	}
	spec, err := os.ReadFile(filepath.Join(root, "docs", "spec", "mds3-attestation.md"))
	if err != nil {
		t.Fatalf("read mds3-attestation spec: %v", err)
	}
	text := string(spec)
	for _, want := range []string{"FIDO Metadata Usage Terms", "MC_MDS3_METADATA", "synthetic"} {
		if !strings.Contains(text, want) {
			t.Errorf("mds3-attestation spec missing %q", want)
		}
	}
}
