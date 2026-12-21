package engine_test

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/bulkhead-labs/merge-checkers/internal/checks"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/jcs"
)

func TestS_58_1_ProposalActionDigestGoldenVectors(t *testing.T) {
	nonce := "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	base := strings.Repeat("b", 64)
	policyHash := strings.Repeat("a", 64)
	cases := []struct {
		name   string
		action engine.ProposalAction
		json   string
	}{
		{
			name: "policy.change",
			action: engine.ProposalAction{
				Action: "policy.change", Org: "acme", BasePolicyHash: base,
				AppliesAt: 1000, Nonce: nonce, Expires: 87400, PolicyHash: policyHash,
			},
			json: `{"action":"policy.change","applies_at":1000,"base_policy_hash":"` + base + `","expires":87400,"nonce":"` + nonce + `","org":"acme","policy_hash":"` + policyHash + `"}`,
		},
		{
			name: "person.add",
			action: engine.ProposalAction{
				Action: "person.add", Org: "acme", BasePolicyHash: base,
				AppliesAt: 1000, Nonce: nonce, Expires: 87400,
				GitHubLogin: "bob", Roles: []string{"admin", "member"},
			},
			json: `{"action":"person.add","applies_at":1000,"base_policy_hash":"` + base + `","expires":87400,"github_login":"bob","nonce":"` + nonce + `","org":"acme","roles":["admin","member"]}`,
		},
		{
			name: "key.enroll",
			action: engine.ProposalAction{
				Action: "key.enroll", Org: "acme", BasePolicyHash: base,
				AppliesAt: 1000, Nonce: nonce, Expires: 87400,
				PersonID: "per_" + strings.Repeat("c", 32),
			},
			json: `{"action":"key.enroll","applies_at":1000,"base_policy_hash":"` + base + `","expires":87400,"nonce":"` + nonce + `","org":"acme","person_id":"per_` + strings.Repeat("c", 32) + `"}`,
		},
		{
			name: "key.revoke",
			action: engine.ProposalAction{
				Action: "key.revoke", Org: "acme", BasePolicyHash: base,
				AppliesAt: 1000, Nonce: nonce, Expires: 87400,
				CredentialID: "AQID",
			},
			json: `{"action":"key.revoke","applies_at":1000,"base_policy_hash":"` + base + `","credential_id":"AQID","expires":87400,"nonce":"` + nonce + `","org":"acme"}`,
		},
	}
	seen := map[[32]byte]string{}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw, err := jcs.Marshal(tc.action)
			if err != nil {
				t.Fatal(err)
			}
			if string(raw) != tc.json {
				t.Errorf("canonical action = %s\nwant %s", raw, tc.json)
			}
			got, err := tc.action.Digest()
			if err != nil {
				t.Fatal(err)
			}
			want := sha256.Sum256([]byte(tc.json))
			if got != want {
				t.Errorf("digest = %s, want %s", hex.EncodeToString(got[:]), hex.EncodeToString(want[:]))
			}
			if prev, ok := seen[got]; ok {
				t.Errorf("action %s collided with %s", tc.name, prev)
			}
			seen[got] = tc.name
		})
	}

	// Every signed field changes the digest.
	baseAction := cases[0].action
	baseDigest, _ := baseAction.Digest()
	mutations := []func(*engine.ProposalAction){
		func(a *engine.ProposalAction) { a.Action = "key.revoke" },
		func(a *engine.ProposalAction) { a.Org = "other" },
		func(a *engine.ProposalAction) { a.BasePolicyHash = strings.Repeat("c", 64) },
		func(a *engine.ProposalAction) { a.AppliesAt++ },
		func(a *engine.ProposalAction) { a.Expires++ },
		func(a *engine.ProposalAction) { a.Nonce = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB" },
		func(a *engine.ProposalAction) { a.PolicyHash = strings.Repeat("d", 64) },
	}
	for i, mutate := range mutations {
		a := baseAction
		mutate(&a)
		d, err := a.Digest()
		if err != nil {
			t.Fatalf("mutation %d digest: %v", i, err)
		}
		if d == baseDigest {
			t.Errorf("mutation %d did not change the digest", i)
		}
	}

	// Digest fails closed on invalid UTF-8 and out-of-range integers.
	badUTF8 := baseAction
	badUTF8.Org = "acme\xff"
	if _, err := badUTF8.Digest(); err == nil {
		t.Error("Digest accepted invalid UTF-8")
	}
	badInt := baseAction
	badInt.Expires = (1 << 53) + 1
	if _, err := badInt.Digest(); err == nil {
		t.Error("Digest accepted an integer outside +/-2^53")
	}
}

func TestS_58_1_GovernanceChangeDelayAndHashPreservation(t *testing.T) {
	base := checks.M1Policy([]string{"alice"}, []string{"acme/app"})
	if base.ChangeDelay() != 0 {
		t.Errorf("omitted change delay = %d, want 0", base.ChangeDelay())
	}
	baseHash := engine.HashPolicy(base)
	zero := base
	zero.Governance = &engine.Governance{ChangeDelaySeconds: intPtr(0)}
	if zero.ChangeDelay() != 0 {
		t.Errorf("explicit zero change delay = %d, want 0", zero.ChangeDelay())
	}
	if engine.HashPolicy(zero) == baseHash {
		t.Error("explicit zero governance block did not change the policy hash")
	}
	delayed := base
	delayed.Governance = &engine.Governance{ChangeDelaySeconds: intPtr(3600)}
	if delayed.ChangeDelay() != 3600 {
		t.Errorf("explicit change delay = %d, want 3600", delayed.ChangeDelay())
	}
	if err := engine.ValidatePolicy(delayed); err != nil {
		t.Errorf("valid change delay refused: %v", err)
	}
	if engine.HashPolicy(delayed) == baseHash || engine.HashPolicy(delayed) == engine.HashPolicy(zero) {
		t.Error("change delay did not distinguish policy hashes")
	}
	raw, _ := jcs.Marshal(delayed)
	if !strings.Contains(string(raw), `"change_delay_seconds":3600`) {
		t.Errorf("change_delay_seconds missing from policy bytes: %s", raw)
	}
}
