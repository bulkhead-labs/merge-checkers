package facts_test

import (
	"crypto/sha256"
	"encoding/base64"
	"strings"
	"testing"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/jcs"
)

func decodePersonAddCreated(t *testing.T, payload map[string]any) (facts.ProposalCreated, error) {
	t.Helper()
	at := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	env := events.Envelope{
		V: events.Version, Org: org, Seq: 1, At: at.Format(events.AtLayout),
		Type: facts.TypeProposalCreated, Actor: "app", Subject: "prp_" + strings.Repeat("a", 32),
		Writer:  facts.WriterApp,
		Payload: payload,
	}
	body, err := events.CanonicalBody(env)
	if err != nil {
		t.Fatalf("CanonicalBody: %v", err)
	}
	return facts.DecodeProposalCreated(body)
}

func TestS_201_14_FirstKeyStrictDecodeDigestAndBasePolicy(t *testing.T) {
	baseHash := strings.Repeat("b", 64)
	at := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	nonce := testProposalNonce()
	oldActionMap := map[string]any{
		"action":           "person.add",
		"org":              org,
		"base_policy_hash": baseHash,
		"applies_at":       at.Unix(),
		"nonce":            nonce,
		"expires":          at.Unix() + facts.DefaultProposalLifetime,
		"github_login":     "bob",
		"roles":            []string{"admin", "member"},
	}
	oldPayload := map[string]any{
		"proposal_id":        "prp_" + strings.Repeat("a", 32),
		"action":             oldActionMap,
		"proposer_person_id": "",
	}
	decoded, err := decodePersonAddCreated(t, oldPayload)
	if err != nil {
		t.Fatalf("old person.add without first_key refused: %v", err)
	}
	if decoded.Action.FirstKey {
		t.Fatal("old person.add decoded FirstKey=true")
	}
	rawOld, err := jcs.Marshal(oldActionMap)
	if err != nil {
		t.Fatal(err)
	}
	digestOf := func(raw []byte) string {
		sum := sha256.Sum256(raw)
		return base64.RawURLEncoding.EncodeToString(sum[:])
	}
	gotDigest, err := decoded.Action.Digest()
	if err != nil {
		t.Fatal(err)
	}
	gotDigestStr := base64.RawURLEncoding.EncodeToString(gotDigest[:])
	if gotDigestStr != digestOf(rawOld) {
		t.Errorf("old action digest = %s, want %s (bytes must not gain first_key)", gotDigestStr, digestOf(rawOld))
	}
	rawDecoded, err := jcs.Marshal(decoded.Action)
	if err != nil {
		t.Fatal(err)
	}
	if string(rawDecoded) != string(rawOld) {
		t.Errorf("old action bytes changed:\n got %s\nwant %s", rawDecoded, rawOld)
	}
	if strings.Contains(string(rawDecoded), "first_key") {
		t.Errorf("absent first_key appears in canonical action: %s", rawDecoded)
	}

	// Explicit true is accepted and changes the digest.
	withTrue := make(map[string]any, len(oldActionMap)+1)
	for k, v := range oldActionMap {
		withTrue[k] = v
	}
	withTrue["first_key"] = true
	decodedTrue, err := decodePersonAddCreated(t, map[string]any{
		"proposal_id": "prp_" + strings.Repeat("a", 32), "action": withTrue, "proposer_person_id": "",
	})
	if err != nil {
		t.Fatalf("first_key true refused: %v", err)
	}
	if !decodedTrue.Action.FirstKey {
		t.Fatal("first_key true did not decode")
	}
	sum, err := decodedTrue.Action.Digest()
	if err != nil {
		t.Fatal(err)
	}
	if got := base64.RawURLEncoding.EncodeToString(sum[:]); got == gotDigestStr {
		t.Error("first_key true digest equals absent digest")
	}

	// Explicit false and non-boolean values are refused; first_key on another
	// action is refused as an unknown field.
	falseAction := make(map[string]any, len(oldActionMap)+1)
	for k, v := range oldActionMap {
		falseAction[k] = v
	}
	falseAction["first_key"] = false
	for name, bad := range map[string]map[string]any{
		"false":  falseAction,
		"null":   withKey(oldActionMap, "first_key", nil),
		"string": withKey(oldActionMap, "first_key", "true"),
		"number": withKey(oldActionMap, "first_key", 1),
	} {
		if _, err := decodePersonAddCreated(t, map[string]any{
			"proposal_id": "prp_" + strings.Repeat("a", 32), "action": bad, "proposer_person_id": "",
		}); err == nil {
			t.Errorf("first_key %s was accepted", name)
		}
	}
	enrollAction := map[string]any{
		"action":           "key.enroll",
		"org":              org,
		"base_policy_hash": baseHash,
		"applies_at":       at.Unix(),
		"nonce":            nonce,
		"expires":          at.Unix() + facts.DefaultProposalLifetime,
		"person_id":        "per_" + strings.Repeat("c", 32),
		"first_key":        true,
	}
	if _, err := decodePersonAddCreated(t, map[string]any{
		"proposal_id": "prp_" + strings.Repeat("a", 32), "action": enrollAction, "proposer_person_id": "",
	}); err == nil {
		t.Error("first_key on key.enroll was accepted")
	}

	// ValidateProposalAction rejects FirstKey on other actions.
	ea := validProposalAction("key.enroll", baseHash, at)
	ea.FirstKey = true
	if err := facts.ValidateProposalAction(ea); err == nil {
		t.Error("ValidateProposalAction accepted FirstKey on key.enroll")
	}

	// ValidateProposalClock enforces first_key against the base policy.
	basePolicy := testPolicy()
	created := facts.ProposalCreated{ProposalID: "prp_" + strings.Repeat("a", 32), Action: decodedTrue.Action}
	if err := facts.ValidateProposalClock(created, basePolicy, at); err != nil {
		t.Errorf("first_key under one-round default base refused: %v", err)
	}
	two := testPolicy()
	two.Governance = &engine.Governance{PersonAddRounds: intPtrFact(2)}
	if err := facts.ValidateProposalClock(created, two, at); err == nil {
		t.Error("first_key under two-round base policy was accepted")
	}
	oldCreated := facts.ProposalCreated{ProposalID: "prp_" + strings.Repeat("a", 32), Action: decoded.Action}
	if err := facts.ValidateProposalClock(oldCreated, two, at); err != nil {
		t.Errorf("absent first_key under two-round base refused: %v", err)
	}
	one := testPolicy()
	one.Governance = &engine.Governance{PersonAddRounds: intPtrFact(1)}
	if err := facts.ValidateProposalClock(created, one, at); err != nil {
		t.Errorf("first_key under explicit one-round base refused: %v", err)
	}
}

func withKey(src map[string]any, key string, value any) map[string]any {
	out := make(map[string]any, len(src)+1)
	for k, v := range src {
		out[k] = v
	}
	out[key] = value
	return out
}

func intPtrFact(v int) *int { return &v }
