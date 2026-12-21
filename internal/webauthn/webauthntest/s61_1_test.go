package webauthntest_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/protocol/webauthncose"

	"github.com/bulkhead-labs/merge-checkers/internal/mds3/mds3test"
	"github.com/bulkhead-labs/merge-checkers/internal/webauthn/webauthntest"
)

func TestS_61_1_PackedX5CAttestation(t *testing.T) {
	now := time.Now().UTC()
	root := mds3test.NewRoot(t, "Synthetic Test Root", now.AddDate(-1, 0, 0), now.AddDate(1, 0, 0))
	aaguid := [16]byte{0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68, 0x69, 0x6a, 0x6b, 0x6c, 0x6d, 0x6e, 0x6f, 0x70}
	chal := sha256.Sum256([]byte("S-61-1 packed x5c registration"))
	for _, tc := range []struct {
		name string
		rsa  bool
		want int64
	}{
		{name: "ES256", rsa: false, want: int64(webauthncose.AlgES256)},
		{name: "RS256", rsa: true, want: int64(webauthncose.AlgRS256)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			leaf := root.Issue(t, mds3test.IssueOptions{
				CN: "Synthetic Attestation Leaf", AAGUID: &aaguid, RSA: tc.rsa,
				NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
			})
			auth, err := webauthntest.New(webauthntest.Options{
				AAGUID: aaguid, UV: true, UP: true, Counter: 1, CounterStep: 1,
				Format: webauthntest.FormatPacked,
				X5C:    &webauthntest.X5C{Chain: [][]byte{leaf.DER}, Signer: leaf.Key},
			})
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			reg, err := auth.MakeCredential(rpID, origin, chal[:], []byte(userH))
			if err != nil {
				t.Fatalf("MakeCredential: %v", err)
			}
			payload, err := reg.PublicKeyCredentialJSON()
			if err != nil {
				t.Fatal(err)
			}
			parsed, err := protocol.ParseCredentialCreationResponseBytes(payload)
			if err != nil {
				t.Fatalf("parse registration: %v", err)
			}
			att := parsed.Response.AttestationObject
			if att.Format != "packed" {
				t.Fatalf("format = %q, want packed", att.Format)
			}
			if alg, ok := att.AttStatement["alg"].(int64); !ok || alg != tc.want {
				t.Errorf("attStmt alg = %v, want %d", att.AttStatement["alg"], tc.want)
			}
			x5c, ok := att.AttStatement["x5c"].([]any)
			if !ok || len(x5c) != 1 {
				t.Fatalf("attStmt x5c = %#v, want one cert", att.AttStatement["x5c"])
			}
			certBytes, ok := x5c[0].([]byte)
			if !ok || !bytes.Equal(certBytes, leaf.DER) {
				t.Errorf("attStmt x5c cert mismatch")
			}
			credParams := []protocol.CredentialParameter{{
				Type: protocol.PublicKeyCredentialType, Algorithm: webauthncose.AlgES256,
			}}
			if _, err := parsed.Verify(base64.RawURLEncoding.EncodeToString(chal[:]), rpID, []string{origin}, nil, nil,
				protocol.TopOriginExplicitVerificationMode, false, true, true, nil,
				credParams, protocol.AttestationPolicy{}, protocol.SignaturePolicy{}); err != nil {
				t.Fatalf("go-webauthn Verify packed x5c: %v", err)
			}
		})
	}
}
