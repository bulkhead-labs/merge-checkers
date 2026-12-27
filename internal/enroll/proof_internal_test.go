package enroll

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/store/queries"
)

func TestValidOrgAllowsSurroundingSpacesForExistingProofs(t *testing.T) {
	// Bootstrap rejects surrounding spaces on the first run, but the shared
	// proof validation keeps accepting them so existing proofs still open.
	for _, org := range []string{" acme", "acme ", " acme "} {
		if !validOrg(org) {
			t.Errorf("validOrg(%q) = false, want true for existing proofs", org)
		}
	}
}

func TestProofCookieBindingAndKeySeparation(t *testing.T) {
	at := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 1)
	}
	svc := &Service{proofKey: key, proofCookieTTL: 10 * time.Minute}
	otherKey := make([]byte, 32)
	copy(otherKey, key)
	otherKey[0] ^= 0xff
	otherSvc := &Service{proofKey: otherKey, proofCookieTTL: 10 * time.Minute}

	token := strings.Repeat("t", 43)
	tokenHash := hashInviteToken(token)
	inv := queries.EnrollInvite{
		OrgID:     "acme",
		InviteID:  "inv_" + strings.Repeat("a", 32),
		PersonID:  "per_" + strings.Repeat("b", 32),
		ExpiresAt: at.Add(15 * time.Minute),
		TokenHash: tokenHash[:],
	}
	link := &facts.PersonGitHubLinked{
		PersonID:    inv.PersonID,
		GitHubLogin: "bob",
		GitHubID:    4242,
	}
	proof, _, err := svc.issueProof(inv, tokenHash, link.GitHubID, at)
	if err != nil {
		t.Fatalf("issueProof: %v", err)
	}
	if err := svc.verifyProof(proof, token, inv, link, at); err != nil {
		t.Fatalf("verifyProof valid = %v", err)
	}

	// Every bound field is checked.
	badInv := inv
	badInv.PersonID = "per_" + strings.Repeat("c", 32)
	if err := svc.verifyProof(proof, token, badInv, &facts.PersonGitHubLinked{PersonID: badInv.PersonID, GitHubLogin: "bob", GitHubID: 4242}, at); !errors.Is(err, ErrEnrollmentProof) {
		t.Errorf("wrong person = %v, want ErrEnrollmentProof", err)
	}
	badInv = inv
	badInv.OrgID = "other"
	if err := svc.verifyProof(proof, token, badInv, link, at); !errors.Is(err, ErrEnrollmentProof) {
		t.Errorf("wrong org = %v, want ErrEnrollmentProof", err)
	}
	badLink := *link
	badLink.GitHubID = 9999
	if err := svc.verifyProof(proof, token, inv, &badLink, at); !errors.Is(err, ErrEnrollmentProof) {
		t.Errorf("wrong github id = %v, want ErrEnrollmentProof", err)
	}
	if err := svc.verifyProof(proof, token, inv, nil, at); !errors.Is(err, ErrEnrollmentProof) {
		t.Errorf("missing link = %v, want ErrEnrollmentProof", err)
	}
	otherToken := strings.Repeat("u", 43)
	if err := svc.verifyProof(proof, otherToken, inv, link, at); !errors.Is(err, ErrEnrollmentProof) {
		t.Errorf("wrong invite = %v, want ErrEnrollmentProof", err)
	}
	if err := svc.verifyProof(proof, token, inv, link, at.Add(10*time.Minute)); !errors.Is(err, ErrEnrollmentProof) {
		t.Errorf("expired proof = %v, want ErrEnrollmentProof", err)
	}
	if err := otherSvc.verifyProof(proof, token, inv, link, at); !errors.Is(err, ErrEnrollmentProof) {
		t.Errorf("proof sealed with another key = %v, want ErrEnrollmentProof", err)
	}
	if err := svc.verifyProof("", token, inv, link, at); !errors.Is(err, ErrEnrollmentProof) {
		t.Errorf("missing proof = %v, want ErrEnrollmentProof", err)
	}
	if err := svc.verifyProof("not-base64!", token, inv, link, at); !errors.Is(err, ErrEnrollmentProof) {
		t.Errorf("malformed proof = %v, want ErrEnrollmentProof", err)
	}
	if err := svc.verifyProof(proof+"x", token, inv, link, at); !errors.Is(err, ErrEnrollmentProof) {
		t.Errorf("tampered proof = %v, want ErrEnrollmentProof", err)
	}
}
