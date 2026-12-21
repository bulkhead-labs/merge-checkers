package mds3_test

import (
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/mds3"
	"github.com/bulkhead-labs/merge-checkers/internal/mds3/mds3test"
)

type mdsFixture struct {
	mdsRoot   *mds3test.Cert
	mdsSigner *mds3test.Cert
	attRoot   *mds3test.Cert
	attInter  *mds3test.Cert
	leaf      *mds3test.Cert
	verifier  *mds3.Verifier
	client    []byte
	blob      []byte
}

func newMDSFixture(t *testing.T) *mdsFixture {
	t.Helper()
	rootNotBefore := testNow.AddDate(-1, 0, 0)
	rootNotAfter := testNow.AddDate(1, 0, 0)
	mdsRoot := mds3test.NewRoot(t, "Synthetic MDS Root", rootNotBefore, rootNotAfter)
	mdsSigner := mdsRoot.Issue(t, mds3test.IssueOptions{
		CN: "Synthetic MDS Signer", NotBefore: testNow.AddDate(0, -1, 0), NotAfter: testNow.AddDate(0, 1, 0),
	})
	attRoot := mds3test.NewRoot(t, "Synthetic Attestation Root", rootNotBefore, rootNotAfter)
	attInter := attRoot.Issue(t, mds3test.IssueOptions{
		CN: "Synthetic Attestation Intermediate", IsCA: true,
		NotBefore: testNow.AddDate(0, -1, 0), NotAfter: testNow.AddDate(0, 1, 0),
	})
	leaf := attInter.Issue(t, mds3test.IssueOptions{
		CN: "Synthetic Attestation Leaf", AAGUID: &testAAGUID,
		NotBefore: testNow.AddDate(0, -1, 0), NotAfter: testNow.AddDate(0, 1, 0),
	})
	blob := mds3test.SignBlob(t, mds3test.BlobSpec{
		NextUpdate: testNow.AddDate(0, 1, 0).Format("2006-01-02"),
		Entries: []mds3test.EntrySpec{{
			AAGUID:    mds3test.UUID(testAAGUID),
			RootCerts: [][]byte{attRoot.DER},
		}},
	}, mdsSigner, "ES256")
	return &mdsFixture{
		mdsRoot:   mdsRoot,
		mdsSigner: mdsSigner,
		attRoot:   attRoot,
		attInter:  attInter,
		leaf:      leaf,
		verifier:  mds3.NewVerifier(writeBlob(t, blob), mds3test.Pool(mdsRoot)),
		client:    []byte(`{"type":"webauthn.create","challenge":"synthetic","origin":"https://gate.example.com"}`),
		blob:      blob,
	}
}

func (f *mdsFixture) validAttestation(t *testing.T) (mds3.Attestation, []byte, []byte) {
	t.Helper()
	return makeAttestation(t, mds3.AlgES256, [][]byte{f.leaf.DER, f.attInter.DER}, f.leaf.Key, testAAGUID, f.client)
}

func flipCompactSegment(t *testing.T, blob []byte, segment int, pos int) []byte {
	t.Helper()
	parts := strings.Split(string(blob), ".")
	if len(parts) != 3 {
		t.Fatalf("blob has %d segments", len(parts))
	}
	b := []byte(parts[segment])
	if pos >= len(b) {
		t.Fatalf("segment %d too short", segment)
	}
	if b[pos] == 'A' {
		b[pos] = 'B'
	} else {
		b[pos] = 'A'
	}
	parts[segment] = string(b)
	return []byte(strings.Join(parts, "."))
}

func rawCompactJWS(t *testing.T, header map[string]any, payload []byte, sig []byte) []byte {
	t.Helper()
	h, err := json.Marshal(header)
	if err != nil {
		t.Fatal(err)
	}
	return []byte(base64.RawURLEncoding.EncodeToString(h) + "." +
		base64.RawURLEncoding.EncodeToString(payload) + "." +
		base64.RawURLEncoding.EncodeToString(sig))
}

func TestS_61_2_MetadataRefusals(t *testing.T) {
	f := newMDSFixture(t)
	roots := mds3test.Pool(f.mdsRoot)
	otherRoot := mds3test.NewRoot(t, "Synthetic Other Root", testNow.AddDate(-1, 0, 0), testNow.AddDate(1, 0, 0))
	tmp := t.TempDir()

	t.Run("missing configured path", func(t *testing.T) {
		if _, err := mds3.NewVerifier("", roots).Load(testNow); !errors.Is(err, mds3.ErrMetadataMissing) {
			t.Errorf("empty path = %v, want ErrMetadataMissing", err)
		}
		missing := filepath.Join(tmp, "does-not-exist.jwt")
		if _, err := mds3.NewVerifier(missing, roots).Load(testNow); !errors.Is(err, mds3.ErrMetadataMissing) {
			t.Errorf("nonexistent path = %v, want ErrMetadataMissing", err)
		}
	})
	t.Run("cached missing error", func(t *testing.T) {
		missing := filepath.Join(tmp, "late.jwt")
		v := mds3.NewVerifier(missing, roots)
		if _, err := v.Load(testNow); !errors.Is(err, mds3.ErrMetadataMissing) {
			t.Fatalf("first load = %v, want ErrMetadataMissing", err)
		}
		mds3test.WriteFile(t, missing, f.blob)
		if _, err := v.Load(testNow); !errors.Is(err, mds3.ErrMetadataMissing) {
			t.Errorf("cached load = %v, want cached ErrMetadataMissing", err)
		}
	})
	t.Run("read error", func(t *testing.T) {
		if _, err := mds3.NewVerifier(tmp, roots).Load(testNow); !errors.Is(err, mds3.ErrMetadataRead) {
			t.Errorf("directory path = %v, want ErrMetadataRead", err)
		}
	})
	t.Run("tampered payload", func(t *testing.T) {
		bad := flipCompactSegment(t, f.blob, 1, 8)
		_, err := mds3.NewVerifier(writeBlob(t, bad), roots).Load(testNow)
		if !errors.Is(err, mds3.ErrMetadataSignature) {
			t.Errorf("tampered payload = %v, want ErrMetadataSignature", err)
		}
	})
	t.Run("tampered signature", func(t *testing.T) {
		bad := flipCompactSegment(t, f.blob, 2, 2)
		_, err := mds3.NewVerifier(writeBlob(t, bad), roots).Load(testNow)
		if !errors.Is(err, mds3.ErrMetadataSignature) {
			t.Errorf("tampered signature = %v, want ErrMetadataSignature", err)
		}
	})
	t.Run("wrong trust root", func(t *testing.T) {
		_, err := mds3.NewVerifier(writeBlob(t, f.blob), mds3test.Pool(otherRoot)).Load(testNow)
		if !errors.Is(err, mds3.ErrMetadataTrust) {
			t.Errorf("wrong root = %v, want ErrMetadataTrust", err)
		}
	})
	t.Run("no configured roots", func(t *testing.T) {
		_, err := mds3.NewVerifier(writeBlob(t, f.blob), nil).Load(testNow)
		if !errors.Is(err, mds3.ErrMetadataTrust) {
			t.Errorf("nil roots = %v, want ErrMetadataTrust", err)
		}
	})
	t.Run("expired nextUpdate and cached blob expiry recheck", func(t *testing.T) {
		expiredBlob := mds3test.SignBlob(t, mds3test.BlobSpec{
			NextUpdate: testNow.AddDate(0, 0, -1).Format("2006-01-02"),
			Entries: []mds3test.EntrySpec{{
				AAGUID: mds3test.UUID(testAAGUID), RootCerts: [][]byte{f.attRoot.DER},
			}},
		}, f.mdsSigner, "ES256")
		v := mds3.NewVerifier(writeBlob(t, expiredBlob), roots)
		if _, err := v.Load(testNow); !errors.Is(err, mds3.ErrMetadataExpired) {
			t.Errorf("expired nextUpdate = %v, want ErrMetadataExpired", err)
		}
		// A blob loaded while valid expires on a later clock read from the
		// same cached verifier.
		v2 := mds3.NewVerifier(writeBlob(t, f.blob), roots)
		if _, err := v2.Load(testNow); err != nil {
			t.Fatalf("valid load: %v", err)
		}
		if _, err := v2.Load(testNow.AddDate(0, 2, 0)); !errors.Is(err, mds3.ErrMetadataExpired) {
			t.Errorf("cached expired load = %v, want ErrMetadataExpired", err)
		}
		// nextUpdate equal to the verification clock is expired.
		boundary := time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)
		equalBlob := mds3test.SignBlob(t, mds3test.BlobSpec{
			NextUpdate: "2026-12-20",
			Entries:    []mds3test.EntrySpec{{AAGUID: mds3test.UUID(testAAGUID), RootCerts: [][]byte{f.attRoot.DER}}},
		}, f.mdsSigner, "ES256")
		if _, err := mds3.NewVerifier(writeBlob(t, equalBlob), roots).Load(boundary); !errors.Is(err, mds3.ErrMetadataExpired) {
			t.Errorf("nextUpdate == now = %v, want ErrMetadataExpired", err)
		}
	})
	t.Run("duplicate entries", func(t *testing.T) {
		blob := mds3test.SignBlob(t, mds3test.BlobSpec{
			Entries: []mds3test.EntrySpec{
				{AAGUID: mds3test.UUID(testAAGUID), RootCerts: [][]byte{f.attRoot.DER}},
				{AAGUID: mds3test.UUID(testAAGUID), RootCerts: [][]byte{f.attRoot.DER}},
			},
		}, f.mdsSigner, "ES256")
		_, err := mds3.NewVerifier(writeBlob(t, blob), roots).Load(testNow)
		if !errors.Is(err, mds3.ErrMetadataMalformed) {
			t.Errorf("duplicate entries = %v, want ErrMetadataMalformed", err)
		}
	})
	t.Run("metadata statement AAGUID mismatch", func(t *testing.T) {
		blob := mds3test.SignBlob(t, mds3test.BlobSpec{
			Entries: []mds3test.EntrySpec{{
				AAGUID: mds3test.UUID(testAAGUID), MetadataAAGUID: mds3test.UUID(otherAAGUID),
				RootCerts: [][]byte{f.attRoot.DER},
			}},
		}, f.mdsSigner, "ES256")
		_, err := mds3.NewVerifier(writeBlob(t, blob), roots).Load(testNow)
		if !errors.Is(err, mds3.ErrMetadataMalformed) {
			t.Errorf("statement AAGUID mismatch = %v, want ErrMetadataMalformed", err)
		}
	})
	t.Run("empty root certificates parse as known with empty pool", func(t *testing.T) {
		blob := mds3test.SignBlob(t, mds3test.BlobSpec{
			NextUpdate: testNow.AddDate(0, 1, 0).Format("2006-01-02"),
			Entries: []mds3test.EntrySpec{{
				AAGUID: mds3test.UUID(testAAGUID), RootCerts: nil,
			}},
		}, f.mdsSigner, "ES256")
		v := mds3.NewVerifier(writeBlob(t, blob), roots)
		loaded, err := v.Load(testNow)
		if err != nil {
			t.Fatalf("empty root certs Load: %v", err)
		}
		entry, ok := loaded.Lookup(aaguidHex(testAAGUID))
		if !ok || len(entry.RootCertificates) != 0 {
			t.Fatalf("empty-root entry = %+v ok=%v, want known with no roots", entry, ok)
		}
		att, authData, client := f.validAttestation(t)
		known, err := v.VerifyRegistration(testNow, aaguidHex(testAAGUID), att, authData, client)
		if !known || !errors.Is(err, mds3.ErrAttestationChain) {
			t.Errorf("empty-root VerifyRegistration = known=%v err=%v, want known true ErrAttestationChain", known, err)
		}
	})
	t.Run("missing root certificates field", func(t *testing.T) {
		aaguid := mds3test.UUID(testAAGUID)
		payload := []byte(`{"legalHeader":"x","no":1,"nextUpdate":"2030-01-01","entries":[{"aaguid":"` + aaguid +
			`","metadataStatement":{"aaguid":"` + aaguid +
			`"},"statusReports":[{"status":"FIDO_CERTIFIED","effectiveDate":"2026-01-01"}]}]}`)
		token := mds3test.SignRawJWS(t, payload, f.mdsSigner, "ES256")
		_, err := mds3.NewVerifier(writeBlob(t, token), roots).Load(testNow)
		if !errors.Is(err, mds3.ErrMetadataMalformed) {
			t.Errorf("missing root certs field = %v, want ErrMetadataMalformed", err)
		}
	})
	t.Run("malformed root certificate", func(t *testing.T) {
		blob := mds3test.SignBlob(t, mds3test.BlobSpec{
			NextUpdate: testNow.AddDate(0, 1, 0).Format("2006-01-02"),
			Entries: []mds3test.EntrySpec{{
				AAGUID: mds3test.UUID(testAAGUID), RootCerts: [][]byte{[]byte("not a certificate")},
			}},
		}, f.mdsSigner, "ES256")
		_, err := mds3.NewVerifier(writeBlob(t, blob), roots).Load(testNow)
		if !errors.Is(err, mds3.ErrMetadataMalformed) {
			t.Errorf("malformed root certificate = %v, want ErrMetadataMalformed", err)
		}
	})
	t.Run("malformed entry AAGUID", func(t *testing.T) {
		payload := []byte(`{"legalHeader":"x","no":1,"nextUpdate":"2030-01-01","entries":[{"aaguid":123,"metadataStatement":{"aaguid":"` +
			mds3test.UUID(testAAGUID) + `"}}]}`)
		token := mds3test.SignRawJWS(t, payload, f.mdsSigner, "ES256")
		_, err := mds3.NewVerifier(writeBlob(t, token), roots).Load(testNow)
		if !errors.Is(err, mds3.ErrMetadataMalformed) {
			t.Errorf("malformed entry aaguid = %v, want ErrMetadataMalformed", err)
		}
	})
	t.Run("duplicate JSON key and missing nextUpdate", func(t *testing.T) {
		dup := []byte(`{"legalHeader":"x","no":1,"no":2,"nextUpdate":"2027-01-01","entries":[]}`)
		token := mds3test.SignRawJWS(t, dup, f.mdsSigner, "ES256")
		_, err := mds3.NewVerifier(writeBlob(t, token), roots).Load(testNow)
		if !errors.Is(err, mds3.ErrMetadataMalformed) {
			t.Errorf("duplicate payload key = %v, want ErrMetadataMalformed", err)
		}
		noNext := []byte(`{"legalHeader":"x","no":1,"entries":[]}`)
		token = mds3test.SignRawJWS(t, noNext, f.mdsSigner, "ES256")
		_, err = mds3.NewVerifier(writeBlob(t, token), roots).Load(testNow)
		if !errors.Is(err, mds3.ErrMetadataMalformed) {
			t.Errorf("missing nextUpdate = %v, want ErrMetadataMalformed", err)
		}
	})
	t.Run("unsupported JWS algorithms and headers", func(t *testing.T) {
		payload := mds3test.BuildPayload(t, mds3test.BlobSpec{})
		x5c := []string{base64.StdEncoding.EncodeToString(f.mdsSigner.DER)}
		for _, alg := range []string{"none", "HS256", "ES384", "RS512"} {
			token := rawCompactJWS(t, map[string]any{"alg": alg, "typ": "JWT", "x5c": x5c}, payload, []byte{1})
			_, err := mds3.NewVerifier(writeBlob(t, token), roots).Load(testNow)
			if !errors.Is(err, mds3.ErrMetadataAlgorithm) {
				t.Errorf("alg %s = %v, want ErrMetadataAlgorithm", alg, err)
			}
		}
		crit := map[string]any{"alg": "ES256", "typ": "JWT", "x5c": x5c, "crit": []string{"b64"}}
		token := rawCompactJWS(t, crit, payload, []byte{1})
		_, err := mds3.NewVerifier(writeBlob(t, token), roots).Load(testNow)
		if !errors.Is(err, mds3.ErrMetadataMalformed) {
			t.Errorf("unexpected critical header = %v, want ErrMetadataMalformed", err)
		}
		if _, err := mds3.NewVerifier(writeBlob(t, []byte("only.two")), roots).Load(testNow); !errors.Is(err, mds3.ErrMetadataMalformed) {
			t.Errorf("two-part token = %v, want ErrMetadataMalformed", err)
		}
	})
}

func TestS_61_2_StatusRefusals(t *testing.T) {
	f := newMDSFixture(t)
	roots := mds3test.Pool(f.mdsRoot)
	cases := []struct {
		name   string
		status string
		want   error
	}{
		{"revoked", "REVOKED", mds3.ErrEntryStatusRefused},
		{"retired", "RETIRED", mds3.ErrEntryStatusRefused},
		{"attestation key compromise", "ATTESTATION_KEY_COMPROMISE", mds3.ErrEntryStatusRefused},
		{"user key remote compromise", "USER_KEY_REMOTE_COMPROMISE", mds3.ErrEntryStatusRefused},
		{"user key physical compromise", "USER_KEY_PHYSICAL_COMPROMISE", mds3.ErrEntryStatusRefused},
		{"user verification bypass", "USER_VERIFICATION_BYPASS", mds3.ErrEntryStatusRefused},
		{"unknown status", "NOT_A_REAL_STATUS", mds3.ErrEntryStatusUnknown},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			blob := mds3test.SignBlob(t, mds3test.BlobSpec{
				NextUpdate: testNow.AddDate(0, 1, 0).Format("2006-01-02"),
				Entries: []mds3test.EntrySpec{{
					AAGUID: mds3test.UUID(testAAGUID), RootCerts: [][]byte{f.attRoot.DER},
					StatusReports: []mds3test.StatusReport{{Status: tc.status, EffectiveDate: "2026-01-01"}},
				}},
			}, f.mdsSigner, "ES256")
			v := mds3.NewVerifier(writeBlob(t, blob), roots)
			att, authData, client := f.validAttestation(t)
			known, err := v.VerifyRegistration(testNow, aaguidHex(testAAGUID), att, authData, client)
			if !known || !errors.Is(err, tc.want) {
				t.Errorf("status %s = known=%v err=%v, want known true %v", tc.status, known, err, tc.want)
			}
		})
	}
	t.Run("missing status reports", func(t *testing.T) {
		blob := mds3test.SignBlob(t, mds3test.BlobSpec{
			NextUpdate: testNow.AddDate(0, 1, 0).Format("2006-01-02"),
			Entries: []mds3test.EntrySpec{{
				AAGUID: mds3test.UUID(testAAGUID), RootCerts: [][]byte{f.attRoot.DER},
				OmitStatusReports: true,
			}},
		}, f.mdsSigner, "ES256")
		v := mds3.NewVerifier(writeBlob(t, blob), roots)
		att, authData, client := f.validAttestation(t)
		known, err := v.VerifyRegistration(testNow, aaguidHex(testAAGUID), att, authData, client)
		if !known || !errors.Is(err, mds3.ErrEntryStatusMissing) {
			t.Errorf("missing status = known=%v err=%v, want known true ErrEntryStatusMissing", known, err)
		}
	})
	t.Run("latest report refused", func(t *testing.T) {
		blob := mds3test.SignBlob(t, mds3test.BlobSpec{
			NextUpdate: testNow.AddDate(0, 1, 0).Format("2006-01-02"),
			Entries: []mds3test.EntrySpec{{
				AAGUID: mds3test.UUID(testAAGUID), RootCerts: [][]byte{f.attRoot.DER},
				StatusReports: []mds3test.StatusReport{
					{Status: "FIDO_CERTIFIED", EffectiveDate: "2026-01-01"},
					{Status: "REVOKED", EffectiveDate: "2026-02-01"},
				},
			}},
		}, f.mdsSigner, "ES256")
		v := mds3.NewVerifier(writeBlob(t, blob), roots)
		att, authData, client := f.validAttestation(t)
		known, err := v.VerifyRegistration(testNow, aaguidHex(testAAGUID), att, authData, client)
		if !known || !errors.Is(err, mds3.ErrEntryStatusRefused) {
			t.Errorf("latest revoked = known=%v err=%v, want known true ErrEntryStatusRefused", known, err)
		}
	})
	t.Run("undated report never overrides refused", func(t *testing.T) {
		for _, tc := range []struct {
			name    string
			reports []mds3test.StatusReport
		}{
			{
				name: "dated revoked then undated certified",
				reports: []mds3test.StatusReport{
					{Status: "REVOKED", EffectiveDate: "2026-01-01"},
					{Status: "FIDO_CERTIFIED"},
				},
			},
			{
				name: "undated revoked then dated certified",
				reports: []mds3test.StatusReport{
					{Status: "REVOKED"},
					{Status: "FIDO_CERTIFIED", EffectiveDate: "2026-01-01"},
				},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				blob := mds3test.SignBlob(t, mds3test.BlobSpec{
					NextUpdate: testNow.AddDate(0, 1, 0).Format("2006-01-02"),
					Entries: []mds3test.EntrySpec{{
						AAGUID: mds3test.UUID(testAAGUID), RootCerts: [][]byte{f.attRoot.DER},
						StatusReports: tc.reports,
					}},
				}, f.mdsSigner, "ES256")
				_, err := mds3.NewVerifier(writeBlob(t, blob), roots).Load(testNow)
				if !errors.Is(err, mds3.ErrMetadataMalformed) {
					t.Errorf("mixed undated status reports = %v, want ErrMetadataMalformed", err)
				}
			})
		}
	})
	t.Run("single undated report", func(t *testing.T) {
		for _, tc := range []struct {
			status string
			want   error
		}{
			{status: "FIDO_CERTIFIED", want: nil},
			{status: "REVOKED", want: mds3.ErrEntryStatusRefused},
		} {
			blob := mds3test.SignBlob(t, mds3test.BlobSpec{
				NextUpdate: testNow.AddDate(0, 1, 0).Format("2006-01-02"),
				Entries: []mds3test.EntrySpec{{
					AAGUID: mds3test.UUID(testAAGUID), RootCerts: [][]byte{f.attRoot.DER},
					StatusReports: []mds3test.StatusReport{{Status: tc.status}},
				}},
			}, f.mdsSigner, "ES256")
			v := mds3.NewVerifier(writeBlob(t, blob), roots)
			att, authData, client := f.validAttestation(t)
			known, err := v.VerifyRegistration(testNow, aaguidHex(testAAGUID), att, authData, client)
			if !known || !errors.Is(err, tc.want) {
				t.Errorf("single undated %s = known=%v err=%v, want known true %v", tc.status, known, err, tc.want)
			}
		}
	})
}

func TestS_61_2_AttestationRefusals(t *testing.T) {
	f := newMDSFixture(t)
	baseAtt, baseAuthData, baseClient := f.validAttestation(t)
	expect := func(t *testing.T, att mds3.Attestation, authData, client []byte, want error) {
		t.Helper()
		known, err := f.verifier.VerifyRegistration(testNow, aaguidHex(testAAGUID), att, authData, client)
		if !known || !errors.Is(err, want) {
			t.Errorf("known=%v err=%v, want known true errors.Is(%v)", known, err, want)
		}
	}
	t.Run("format none and other formats", func(t *testing.T) {
		att := baseAtt
		att.Format = "none"
		expect(t, att, baseAuthData, baseClient, mds3.ErrAttestationFormat)
		att.Format = "tpm"
		expect(t, att, baseAuthData, baseClient, mds3.ErrAttestationFormat)
	})
	t.Run("missing x5c", func(t *testing.T) {
		att := baseAtt
		att.HasX5C = false
		att.X5C = nil
		expect(t, att, baseAuthData, baseClient, mds3.ErrAttestationMissing)
		att = baseAtt
		att.X5C = nil
		expect(t, att, baseAuthData, baseClient, mds3.ErrAttestationMissing)
	})
	t.Run("malformed statement", func(t *testing.T) {
		att := baseAtt
		att.Malformed = true
		expect(t, att, baseAuthData, baseClient, mds3.ErrAttestationMalformed)
	})
	t.Run("unsupported alg and key mismatch", func(t *testing.T) {
		att := baseAtt
		att.Alg = -8
		expect(t, att, baseAuthData, baseClient, mds3.ErrAttestationAlgorithm)
		att = baseAtt
		att.Alg = mds3.AlgRS256
		expect(t, att, baseAuthData, baseClient, mds3.ErrAttestationAlgorithm)
	})
	t.Run("bad signature", func(t *testing.T) {
		att := baseAtt
		att.Signature = append([]byte(nil), baseAtt.Signature...)
		att.Signature[0] ^= 0xff
		expect(t, att, baseAuthData, baseClient, mds3.ErrAttestationSignature)
		// Sign with a different key while presenting the metadata leaf cert.
		wrongKey := f.attInter.Issue(t, mds3test.IssueOptions{
			CN: "Synthetic Wrong Key Leaf", AAGUID: &testAAGUID,
			NotBefore: testNow.AddDate(0, -1, 0), NotAfter: testNow.AddDate(0, 1, 0),
		})
		otherAtt, authData, client := makeAttestation(t, mds3.AlgES256, [][]byte{f.leaf.DER, f.attInter.DER}, wrongKey.Key, testAAGUID, f.client)
		_ = otherAtt
		expect(t, mds3.Attestation{
			Format: "packed", Alg: mds3.AlgES256, HasX5C: true,
			X5C:       [][]byte{f.leaf.DER, f.attInter.DER},
			Signature: signAttestation(t, wrongKey.Key, mds3.AlgES256, authData, client),
		}, authData, client, mds3.ErrAttestationSignature)
		// Tampered authData after signing.
		tampered := append([]byte(nil), baseAuthData...)
		tampered[0] ^= 0xff
		expect(t, baseAtt, tampered, baseClient, mds3.ErrAttestationSignature)
	})
	t.Run("certificate validity and CA and key usage", func(t *testing.T) {
		expired := f.attInter.Issue(t, mds3test.IssueOptions{
			CN: "Synthetic Expired Leaf", AAGUID: &testAAGUID,
			NotBefore: testNow.Add(-2 * time.Hour), NotAfter: testNow.Add(-time.Hour),
		})
		att, authData, client := makeAttestation(t, mds3.AlgES256, [][]byte{expired.DER, f.attInter.DER}, expired.Key, testAAGUID, f.client)
		expect(t, att, authData, client, mds3.ErrAttestationCertificate)
		future := f.attInter.Issue(t, mds3test.IssueOptions{
			CN: "Synthetic Future Leaf", AAGUID: &testAAGUID,
			NotBefore: testNow.Add(time.Hour), NotAfter: testNow.Add(2 * time.Hour),
		})
		att, authData, client = makeAttestation(t, mds3.AlgES256, [][]byte{future.DER, f.attInter.DER}, future.Key, testAAGUID, f.client)
		expect(t, att, authData, client, mds3.ErrAttestationCertificate)
		caLeaf := f.attRoot.Issue(t, mds3test.IssueOptions{
			CN: "Synthetic CA Leaf", IsCA: true,
			NotBefore: testNow.AddDate(0, -1, 0), NotAfter: testNow.AddDate(0, 1, 0),
		})
		att, authData, client = makeAttestation(t, mds3.AlgES256, [][]byte{caLeaf.DER}, caLeaf.Key, testAAGUID, f.client)
		expect(t, att, authData, client, mds3.ErrAttestationCertificate)
		badUsage := f.attInter.Issue(t, mds3test.IssueOptions{
			CN: "Synthetic No Digital Signature Leaf", AAGUID: &testAAGUID,
			KeyUsage:  x509.KeyUsageCertSign,
			NotBefore: testNow.AddDate(0, -1, 0), NotAfter: testNow.AddDate(0, 1, 0),
		})
		att, authData, client = makeAttestation(t, mds3.AlgES256, [][]byte{badUsage.DER, f.attInter.DER}, badUsage.Key, testAAGUID, f.client)
		expect(t, att, authData, client, mds3.ErrAttestationCertificate)
	})
	t.Run("AAGUID extension and authData binding", func(t *testing.T) {
		wrongExt := f.attInter.Issue(t, mds3test.IssueOptions{
			CN: "Synthetic Wrong AAGUID Leaf", AAGUID: &otherAAGUID,
			NotBefore: testNow.AddDate(0, -1, 0), NotAfter: testNow.AddDate(0, 1, 0),
		})
		att, authData, client := makeAttestation(t, mds3.AlgES256, [][]byte{wrongExt.DER, f.attInter.DER}, wrongExt.Key, testAAGUID, f.client)
		expect(t, att, authData, client, mds3.ErrAttestationAAGUID)
		critical := f.attInter.Issue(t, mds3test.IssueOptions{
			CN: "Synthetic Critical AAGUID Leaf", AAGUID: &testAAGUID, AAGUIDCritical: true,
			NotBefore: testNow.AddDate(0, -1, 0), NotAfter: testNow.AddDate(0, 1, 0),
		})
		att, authData, client = makeAttestation(t, mds3.AlgES256, [][]byte{critical.DER, f.attInter.DER}, critical.Key, testAAGUID, f.client)
		expect(t, att, authData, client, mds3.ErrAttestationAAGUID)
		att, authData, client = makeAttestation(t, mds3.AlgES256, [][]byte{f.leaf.DER, f.attInter.DER}, f.leaf.Key, otherAAGUID, f.client)
		expect(t, att, authData, client, mds3.ErrAttestationAAGUID)
		shortAuthData := []byte{1, 2, 3}
		sig := signAttestation(t, f.leaf.Key, mds3.AlgES256, shortAuthData, f.client)
		expect(t, mds3.Attestation{
			Format: "packed", Alg: mds3.AlgES256, HasX5C: true,
			X5C: [][]byte{f.leaf.DER, f.attInter.DER}, Signature: sig,
		}, shortAuthData, f.client, mds3.ErrAttestationMalformed)
	})
	t.Run("chain refusals", func(t *testing.T) {
		// Untrusted root.
		otherRoot := mds3test.NewRoot(t, "Synthetic Untrusted Attestation Root", testNow.AddDate(-1, 0, 0), testNow.AddDate(1, 0, 0))
		otherLeaf := otherRoot.Issue(t, mds3test.IssueOptions{
			CN: "Synthetic Untrusted Leaf", AAGUID: &testAAGUID,
			NotBefore: testNow.AddDate(0, -1, 0), NotAfter: testNow.AddDate(0, 1, 0),
		})
		att, authData, client := makeAttestation(t, mds3.AlgES256, [][]byte{otherLeaf.DER}, otherLeaf.Key, testAAGUID, f.client)
		expect(t, att, authData, client, mds3.ErrAttestationChain)
		// Missing intermediate.
		att, authData, client = makeAttestation(t, mds3.AlgES256, [][]byte{f.leaf.DER}, f.leaf.Key, testAAGUID, f.client)
		expect(t, att, authData, client, mds3.ErrAttestationChain)
		// Wrong intermediate.
		otherInter := otherRoot.Issue(t, mds3test.IssueOptions{
			CN: "Synthetic Wrong Intermediate", IsCA: true,
			NotBefore: testNow.AddDate(0, -1, 0), NotAfter: testNow.AddDate(0, 1, 0),
		})
		att, authData, client = makeAttestation(t, mds3.AlgES256, [][]byte{f.leaf.DER, otherInter.DER}, f.leaf.Key, testAAGUID, f.client)
		expect(t, att, authData, client, mds3.ErrAttestationChain)
		// Empty certificate in x5c.
		att = baseAtt
		att.X5C = [][]byte{{}}
		expect(t, att, baseAuthData, baseClient, mds3.ErrAttestationCertificate)
	})
	// Valid attestation still passes against the same fixture.
	if known, err := f.verifier.VerifyRegistration(testNow, aaguidHex(testAAGUID), baseAtt, baseAuthData, baseClient); err != nil || !known {
		t.Fatalf("valid attestation refused: known=%v err=%v", known, err)
	}
}

func repoRootForMDS(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	return filepath.Clean(filepath.Join(filepath.Dir(file), "..", ".."))
}

func runGoListForMDS(t *testing.T, root string, args ...string) []string {
	t.Helper()
	cmd := exec.Command("go", append([]string{"list"}, args...)...)
	cmd.Dir = root
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("go list %v: %v\n%s", args, err, out)
	}
	var lines []string
	for _, line := range strings.Split(string(out), "\n") {
		if line = strings.TrimSpace(line); line != "" {
			lines = append(lines, line)
		}
	}
	return lines
}

func TestS_61_2_NoNetworkNoBypassImportGraph(t *testing.T) {
	root := repoRootForMDS(t)
	const module = "github.com/bulkhead-labs/merge-checkers/"

	for _, dep := range runGoListForMDS(t, root, "-deps", module+"internal/mds3") {
		if dep == "net/http" || strings.HasPrefix(dep, "net/http/") {
			t.Errorf("internal/mds3 depends on %s; the offline verifier must not import HTTP", dep)
		}
	}
	for _, dep := range runGoListForMDS(t, root, "-deps", module+"internal/signer") {
		for _, forbidden := range []string{
			module + "internal/mds3",
			"github.com/go-webauthn/",
			"github.com/fxamacker/cbor",
		} {
			if dep == forbidden || strings.HasPrefix(dep, forbidden) {
				t.Errorf("internal/signer depends on forbidden package %s", dep)
			}
		}
	}
	for _, dep := range runGoListForMDS(t, root, "-deps", module+"cmd/mc") {
		if dep == module+"internal/mds3/mds3test" {
			t.Errorf("cmd/mc links test-only fixture helper %s", dep)
		}
	}
	// No non-test package imports the synthetic fixture helper.
	for _, line := range runGoListForMDS(t, root, "-f", `{{.ImportPath}}|{{join .Imports " "}}`, "./...") {
		parts := strings.SplitN(line, "|", 2)
		if len(parts) < 2 {
			continue
		}
		for _, imp := range strings.Fields(parts[1]) {
			if imp == module+"internal/mds3/mds3test" {
				t.Errorf("non-test package %s imports internal/mds3/mds3test", parts[0])
			}
		}
	}
	// mds3 production sources read no environment variables, flags or network
	// packages; trust anchors and expiry have no runtime override.
	entries, err := os.ReadDir(filepath.Join(root, "internal", "mds3"))
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".go") || strings.HasSuffix(entry.Name(), "_test.go") {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(root, "internal", "mds3", entry.Name()))
		if err != nil {
			t.Fatal(err)
		}
		text := string(raw)
		for _, forbidden := range []string{"os.Getenv", "os.LookupEnv", `"flag"`, "flag.", `"net/http"`} {
			if strings.Contains(text, forbidden) {
				t.Errorf("internal/mds3/%s contains forbidden %q", entry.Name(), forbidden)
			}
		}
	}
	settingsSrc, err := os.ReadFile(filepath.Join(root, "internal", "settings", "settings.go"))
	if err != nil {
		t.Fatal(err)
	}
	envNames := regexp.MustCompile(`"MC_[A-Z0-9_]+"`).FindAllString(string(settingsSrc), -1)
	mdsNames := 0
	for _, name := range envNames {
		if strings.Contains(name, "MDS3") {
			mdsNames++
			if name != `"MC_MDS3_METADATA"` {
				t.Errorf("unexpected MDS3 setting %s", name)
			}
		}
	}
	if mdsNames != 1 {
		t.Errorf("MDS3 settings = %d, want only MC_MDS3_METADATA", mdsNames)
	}
	// Docs/spec exists and records the license rule and offline path.
	spec, err := os.ReadFile(filepath.Join(root, "docs", "spec", "mds3-attestation.md"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(spec), "FIDO Metadata Usage Terms") {
		t.Error("mds3-attestation spec missing license rule")
	}
}
