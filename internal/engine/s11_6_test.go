package engine_test

import (
	"bytes"
	"encoding/json"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/bulkhead-labs/merge-checkers/internal/engine"
)

type goldenVector struct {
	Name       string          `json:"name"`
	Input      engine.Input    `json:"input"`
	DecisionID string          `json:"decision_id"`
	Passes     bool            `json:"passes"`
	Decision   engine.Decision `json:"decision"`
}

func TestS_11_6_RecomputeFromSerializedInput(t *testing.T) {
	files, err := filepath.Glob(filepath.Join("testdata", "golden", "*.json"))
	if err != nil {
		t.Fatalf("glob golden vectors: %v", err)
	}
	if len(files) < 6 {
		t.Fatalf("golden vectors = %d, want at least 6", len(files))
	}
	seen := make(map[string]bool)
	for _, path := range files {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read %s: %v", path, err)
		}
		var gv goldenVector
		if err := json.Unmarshal(data, &gv); err != nil {
			t.Fatalf("unmarshal %s: %v", path, err)
		}
		seen[gv.Name] = true
		got := engine.Decide(gv.Input.Policy, gv.Input.Verdicts, gv.Input.Releases, gv.Input.Subject)
		if got.ID != gv.DecisionID {
			t.Errorf("%s: decision id = %q, want %q", path, got.ID, gv.DecisionID)
		}
		if got.Passes() != gv.Passes {
			t.Errorf("%s: Passes() = %v, want %v", path, got.Passes(), gv.Passes)
		}
		if gv.Decision.Passes() {
			t.Errorf("%s: unmarshaled decision claims a pass", path)
		}
		gotJSON, err := json.Marshal(got)
		if err != nil {
			t.Fatalf("%s: marshal decision: %v", path, err)
		}
		wantJSON, err := json.Marshal(gv.Decision)
		if err != nil {
			t.Fatalf("%s: marshal golden decision: %v", path, err)
		}
		if !bytes.Equal(gotJSON, wantJSON) {
			t.Errorf("%s: decision mismatch:\n got %s\nwant %s", path, gotJSON, wantJSON)
		}
		// Re-encoding the serialized input and deciding again is stable.
		raw, err := json.Marshal(gv.Input)
		if err != nil {
			t.Fatalf("%s: marshal input: %v", path, err)
		}
		var in2 engine.Input
		if err := json.Unmarshal(raw, &in2); err != nil {
			t.Fatalf("%s: unmarshal input: %v", path, err)
		}
		got2 := engine.Decide(in2.Policy, in2.Verdicts, in2.Releases, in2.Subject)
		if !reflect.DeepEqual(got, got2) {
			t.Errorf("%s: decision not stable across input round-trip", path)
		}
	}
	for _, name := range []string{"approved", "held_by_deny", "held_by_error", "needs_person", "released", "release_refused", "release_refused_initiators_incomplete"} {
		if !seen[name] {
			t.Errorf("missing golden vector %q", name)
		}
	}
}

func TestS_11_6_ReleaseDigestVector(t *testing.T) {
	p := engine.Policy{
		Checks: []engine.Check{
			{ID: "secrets", Mode: engine.ModeRequired, Weight: 2, ClassWeights: map[engine.ChangeClass]int{engine.ClassSensitive: 3}},
			{ID: "tests", Mode: engine.ModeAdvisory, Weight: 1},
		},
		Thresholds: map[engine.ChangeClass]engine.Thresholds{
			engine.ClassOrdinary:   {Hold: 2, Pass: 2},
			engine.ClassSensitive:  {Hold: 3, Pass: 3},
			engine.ClassPrivileged: {Hold: 1, Pass: 2},
		},
		Release: engine.ReleaseRule{
			Required:  1,
			Approvers: []string{"alice"},
		},
	}
	if err := engine.ValidatePolicy(p); err != nil {
		t.Fatalf("ValidatePolicy: %v", err)
	}
	const (
		wantPolicyHash = "21b8b9dd0c99865573e63845febb06a0c03425ef933dcb1737f3e8138fa165aa"
		wantDecisionID = "c4cff0291651f47fa1d576011f4beb9eedca0d54facb630e5cda8cbb40d0411d"
		wantDigest     = "bd661352f0b198606869425cce3515a19e48426e1bb34e0f06761a9c0319d0e3"
	)
	hash := engine.HashPolicy(p)
	if hash != wantPolicyHash {
		t.Errorf("HashPolicy = %s, want %s", hash, wantPolicyHash)
	}
	key := engine.Key{
		Org:        "acme",
		Repo:       "app",
		Head:       strings.Repeat("a", 40),
		Base:       strings.Repeat("b", 40),
		BaseRef:    "main",
		PolicyHash: wantPolicyHash,
	}
	if id := engine.DecisionID(key); id != wantDecisionID {
		t.Errorf("DecisionID = %s, want %s", id, wantDecisionID)
	}
	action := engine.ReleaseAction{
		Action:     "release",
		Org:        "acme",
		Repo:       "app",
		PR:         7,
		Head:       strings.Repeat("a", 40),
		Base:       strings.Repeat("b", 40),
		BaseRef:    "main",
		Decision:   wantDecisionID,
		PolicyHash: wantPolicyHash,
		Nonce:      "nonce-1",
		Expires:    1700000000,
	}
	digest, err := action.Digest()
	if err != nil {
		t.Fatalf("ReleaseAction.Digest: %v", err)
	}
	gotDigest := make([]byte, 0, 64)
	for _, b := range digest {
		const hex = "0123456789abcdef"
		gotDigest = append(gotDigest, hex[b>>4], hex[b&0x0f])
	}
	if string(gotDigest) != wantDigest {
		t.Errorf("ReleaseAction.Digest = %s, want %s", gotDigest, wantDigest)
	}
}

func TestS_11_6_DecisionPassesRequiresDecide(t *testing.T) {
	forged := []engine.Decision{
		{},
		{Outcome: engine.OutcomeApproved},
		{Outcome: engine.OutcomeApproved, Valid: true, Complete: true},
		{Outcome: engine.OutcomeHeld, Valid: true, Complete: true, Releasable: true, Released: true},
		{Outcome: engine.OutcomePending, Valid: true, Complete: true, Releasable: true, Released: true},
	}
	for i, d := range forged {
		if d.Passes() {
			t.Errorf("forged decision %d passes: %+v", i, d)
		}
	}
	var decoded engine.Decision
	if err := json.Unmarshal([]byte(`{"outcome":"approved","valid":true,"complete":true}`), &decoded); err != nil {
		t.Fatalf("unmarshal approved decision: %v", err)
	}
	if decoded.Passes() {
		t.Error("unmarshaled approved decision passes")
	}
	if err := json.Unmarshal([]byte(`{"outcome":"held","valid":true,"complete":true,"releasable":true,"released":true}`), &decoded); err != nil {
		t.Fatalf("unmarshal released decision: %v", err)
	}
	if decoded.Passes() {
		t.Error("unmarshaled released decision passes")
	}

	// Editing public fields on a non-passing Decide result cannot make it pass.
	pEdit := engine.DefaultPolicy([]engine.Check{{ID: "secrets"}})
	pEdit.Release.Approvers = []string{"alice"}
	keyEdit := engine.Key{
		Org:        "acme",
		Repo:       "app",
		Head:       strings.Repeat("a", 40),
		Base:       strings.Repeat("b", 40),
		BaseRef:    "main",
		PolicyHash: engine.HashPolicy(pEdit),
	}
	sEdit := engine.Subject{Key: keyEdit, PR: 7, Class: engine.ClassOrdinary, DeniesKnown: true}
	vEdit := engine.Verdict{Check: "secrets", Decision: engine.DecisionID(keyEdit), Kind: engine.VerdictDeny, At: 10, Run: "run-1"}
	dEdit := engine.Decide(pEdit, []engine.Verdict{vEdit}, nil, sEdit)
	if dEdit.Passes() {
		t.Fatalf("denied decision passes: %+v", dEdit)
	}
	dEdit.Outcome = engine.OutcomeApproved
	dEdit.Releasable = true
	dEdit.Released = true
	if dEdit.Passes() {
		t.Error("edited non-passing decision passes")
	}

	p := engine.DefaultPolicy([]engine.Check{{ID: "secrets"}})
	p.Release.Approvers = []string{"alice"}
	key := engine.Key{
		Org:        "acme",
		Repo:       "app",
		Head:       strings.Repeat("a", 40),
		Base:       strings.Repeat("b", 40),
		BaseRef:    "main",
		PolicyHash: engine.HashPolicy(p),
	}
	s := engine.Subject{Key: key, PR: 7, Class: engine.ClassOrdinary, DeniesKnown: true}
	v := engine.Verdict{Check: "secrets", Decision: engine.DecisionID(key), Kind: engine.VerdictPass, At: 10, Run: "run-1"}
	d := engine.Decide(p, []engine.Verdict{v}, nil, s)
	if !d.Passes() {
		t.Fatalf("Decide approved decision does not pass: %+v", d)
	}
	raw, err := json.Marshal(d)
	if err != nil {
		t.Fatalf("marshal decision: %v", err)
	}
	var roundTrip engine.Decision
	if err := json.Unmarshal(raw, &roundTrip); err != nil {
		t.Fatalf("unmarshal decision: %v", err)
	}
	if roundTrip.Passes() {
		t.Error("unmarshaled Decide decision passes without recomputation")
	}
	raw2, err := json.Marshal(roundTrip)
	if err != nil {
		t.Fatalf("marshal round-trip decision: %v", err)
	}
	if !bytes.Equal(raw, raw2) {
		t.Errorf("round-trip decision JSON changed:\n%s\n%s", raw, raw2)
	}
}

func TestS_11_6_EngineImportableByAppAndSigner(t *testing.T) {
	// This test lives in the external engine_test package and imports engine,
	// proving app and signer packages can import it the same way.
	p := engine.DefaultPolicy([]engine.Check{{ID: "secrets"}})
	p.Release.Approvers = []string{"alice"}
	key := engine.Key{
		Org:        "acme",
		Repo:       "app",
		Head:       strings.Repeat("a", 40),
		Base:       strings.Repeat("b", 40),
		BaseRef:    "main",
		PolicyHash: engine.HashPolicy(p),
	}
	d := engine.Decide(p, nil, nil, engine.Subject{Key: key, PR: 1, Class: engine.ClassOrdinary, DeniesKnown: true})
	if !d.Valid || d.Outcome != engine.OutcomePending || d.Complete || d.Passes() {
		t.Fatalf("external package decision = %+v, want valid incomplete pending and not passing", d)
	}

	fset := token.NewFileSet()
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatalf("read engine dir: %v", err)
	}
	parsed := 0
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, name, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		parsed++
		for _, imp := range f.Imports {
			path, err := strconv.Unquote(imp.Path.Value)
			if err != nil {
				t.Fatalf("%s: import path %s: %v", name, imp.Path.Value, err)
			}
			if strings.Contains(path, "/internal/") && path != "github.com/bulkhead-labs/merge-checkers/internal/jcs" {
				t.Errorf("%s imports %q; engine may depend only on internal/jcs", name, path)
			}
		}
	}
	if parsed == 0 {
		t.Fatal("no engine source files parsed")
	}
}
