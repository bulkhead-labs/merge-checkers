package engine

import (
	"crypto/sha256"
	"slices"
	"strings"

	"github.com/bulkhead-labs/merge-checkers/internal/jcs"
)

// ReleaseAction is exactly what a release signs:
// sha256(JCS(action, org, repo, pr, head, base, decision, policy_hash, nonce,
// expires)).
type ReleaseAction struct {
	Action     string `json:"action"`
	Org        string `json:"org"`
	Repo       string `json:"repo"`
	PR         int64  `json:"pr"`
	Head       string `json:"head"`
	Base       string `json:"base"`
	Decision   string `json:"decision"`
	PolicyHash string `json:"policy_hash"`
	Nonce      string `json:"nonce"`
	Expires    int64  `json:"expires"`
}

// Digest returns sha256(JCS(a)): the WebAuthn challenge. App, signer and the
// UI's confirmation text all use this one function.
func (a ReleaseAction) Digest() [32]byte {
	b, err := jcs.Marshal(a)
	if err != nil {
		return [32]byte{}
	}
	return sha256.Sum256(b)
}

// Release is one release action and the signatures collected for it.
type Release struct {
	Action     ReleaseAction `json:"action"`
	Signatures []Signature   `json:"signatures"`
}

// Signature is filled by the caller after it verified the WebAuthn assertion.
type Signature struct {
	Person         string   `json:"person"`
	GitHubID       int64    `json:"github_id"`
	Credential     string   `json:"credential"`
	Digest         [32]byte `json:"digest"`
	UserVerified   bool     `json:"user_verified"`
	BackupEligible bool     `json:"backup_eligible"`
	AAGUID         string   `json:"aaguid"`
	UsableAfter    int64    `json:"usable_after"`
	SignedAt       int64    `json:"signed_at"`
}

func releaseSortKey(r Release) string {
	cp := r
	cp.Signatures = make([]Signature, len(r.Signatures))
	copy(cp.Signatures, r.Signatures)
	slices.SortFunc(cp.Signatures, func(a, b Signature) int {
		ka, _ := jcs.Marshal(a)
		kb, _ := jcs.Marshal(b)
		return strings.Compare(string(ka), string(kb))
	})
	b, err := jcs.Marshal(cp)
	if err != nil {
		return ""
	}
	return string(b)
}

func evaluateReleases(p Policy, s Subject, id string, maxVerdictAt int64, rs []Release) []ReleaseResult {
	results := make([]ReleaseResult, 0, len(rs))
	if len(rs) == 0 {
		return results
	}
	rlist := make([]Release, len(rs))
	copy(rlist, rs)
	slices.SortFunc(rlist, func(a, b Release) int {
		if c := strings.Compare(a.Action.Nonce, b.Action.Nonce); c != 0 {
			return c
		}
		return strings.Compare(releaseSortKey(a), releaseSortKey(b))
	})

	approvers := make(map[string]bool, len(p.Release.Approvers))
	for _, a := range p.Release.Approvers {
		approvers[a] = true
	}
	aaguids := make(map[string]bool, len(p.Release.AAGUIDs))
	for _, a := range p.Release.AAGUIDs {
		aaguids[a] = true
	}
	initiators := make(map[int64]bool, len(s.Initiators))
	for _, init := range s.Initiators {
		initiators[init] = true
	}

	for i, r := range rlist {
		reasons := make([]Reason, 0)
		actionOK := true

		if r.Action.Action != "release" {
			reasons = append(reasons, Reason{Code: "wrong_action"})
			actionOK = false
		}
		keyOK := s.Key.Org == r.Action.Org &&
			s.Key.Repo == r.Action.Repo &&
			s.Key.Head == r.Action.Head &&
			s.Key.Base == r.Action.Base &&
			s.Key.PolicyHash == r.Action.PolicyHash &&
			s.PR > 0 && r.Action.PR == s.PR
		if !keyOK {
			reasons = append(reasons, Reason{Code: "key_mismatch"})
			actionOK = false
		}
		if r.Action.Decision != id {
			reasons = append(reasons, Reason{Code: "decision_mismatch"})
			actionOK = false
		}
		nonceBad := r.Action.Nonce == ""
		if !nonceBad {
			for j := range rlist {
				if j != i && rlist[j].Action.Nonce == r.Action.Nonce && rlist[j].Action != r.Action {
					nonceBad = true
					break
				}
			}
		}
		if nonceBad {
			reasons = append(reasons, Reason{Code: "nonce_reused"})
			actionOK = false
		}

		digest := r.Action.Digest()
		sigs := make([]Signature, len(r.Signatures))
		copy(sigs, r.Signatures)
		slices.SortFunc(sigs, func(a, b Signature) int {
			if c := strings.Compare(a.Person, b.Person); c != 0 {
				return c
			}
			if c := strings.Compare(a.Credential, b.Credential); c != 0 {
				return c
			}
			ka, _ := jcs.Marshal(a)
			kb, _ := jcs.Marshal(b)
			return strings.Compare(string(ka), string(kb))
		})
		peopleSet := make(map[string]bool, len(sigs))
		for _, sig := range sigs {
			passing := true
			fail := func(code string) {
				reasons = append(reasons, Reason{Code: code, Subject: sig.Person})
				passing = false
			}
			if sig.Digest != digest {
				fail("digest_mismatch")
			}
			if sig.SignedAt > r.Action.Expires {
				fail("expired")
			}
			if sig.SignedAt < sig.UsableAfter {
				fail("not_yet_usable")
			}
			if sig.SignedAt < maxVerdictAt {
				fail("signed_before_complete")
			}
			if !sig.UserVerified {
				fail("user_not_verified")
			}
			if sig.BackupEligible && !p.Release.AllowSyncedPasskeys {
				fail("synced_passkey_not_allowed")
			}
			if len(aaguids) > 0 && !aaguids[sig.AAGUID] {
				fail("aaguid_not_allowed")
			}
			if !approvers[sig.Person] {
				fail("not_an_approver")
			}
			if !p.Release.AllowInitiators {
				if sig.GitHubID == 0 || initiators[sig.GitHubID] {
					fail("initiator")
				}
			}
			if passing {
				peopleSet[sig.Person] = true
			}
		}
		people := make([]string, 0, len(peopleSet))
		for person := range peopleSet {
			people = append(people, person)
		}
		slices.Sort(people)
		if len(people) < p.Release.Required {
			reasons = append(reasons, Reason{Code: "too_few_people"})
		}
		counted := actionOK && len(people) >= p.Release.Required
		results = append(results, ReleaseResult{
			Nonce:   r.Action.Nonce,
			Counted: counted,
			People:  people,
			Reasons: normalizeReasons(reasons),
		})
	}
	return results
}
