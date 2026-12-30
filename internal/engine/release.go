package engine

import (
	"crypto/sha256"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/bulkhead-labs/merge-checkers/internal/jcs"
)

// ReleaseAction is exactly what a release signs:
// sha256(JCS(action, org, repo, pr, head, base, base_ref, decision,
// policy_hash, nonce, expires, overrules)). BaseRef is omitted when empty so
// pre-#187 action digests still verify. Overrules lists the deny ids this
// release overrules, sorted and joined by ","; it is a string because the
// struct is a map key, and it is omitted when empty so an ordinary release
// keeps its exact bytes.
type ReleaseAction struct {
	Action     string `json:"action"`
	Org        string `json:"org"`
	Repo       string `json:"repo"`
	PR         int64  `json:"pr"`
	Head       string `json:"head"`
	Base       string `json:"base"`
	BaseRef    string `json:"base_ref,omitempty"`
	Decision   string `json:"decision"`
	PolicyHash string `json:"policy_hash"`
	Nonce      string `json:"nonce"`
	Expires    int64  `json:"expires"`
	Overrules  string `json:"overrules,omitempty"`
}

// Digest returns sha256(JCS(a)): the WebAuthn challenge. App, signer and the
// UI's confirmation text all use this one function. It returns an error when
// the action cannot be canonicalized (invalid UTF-8 or an integer outside
// +/-2^53); callers must fail closed and never treat the zero digest as valid.
func (a ReleaseAction) Digest() ([32]byte, error) {
	b, err := jcs.Marshal(a)
	if err != nil {
		return [32]byte{}, err
	}
	return sha256.Sum256(b), nil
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

func compareInt64(a, b int64) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	default:
		return 0
	}
}

func compareBool(a, b bool) int {
	switch {
	case a == b:
		return 0
	case !a:
		return -1
	default:
		return 1
	}
}

// compareRelease compares two releases in a total, deterministic order without
// serializing them, so hostile values (invalid UTF-8 or out-of-range integers)
// cannot collapse sort keys or make release ordering depend on input order.
func compareRelease(a, b Release) int {
	sa := append([]Signature(nil), a.Signatures...)
	sb := append([]Signature(nil), b.Signatures...)
	slices.SortFunc(sa, compareSignature)
	slices.SortFunc(sb, compareSignature)
	if len(sa) != len(sb) {
		if len(sa) < len(sb) {
			return -1
		}
		return 1
	}
	for i := range sa {
		if c := compareSignature(sa[i], sb[i]); c != 0 {
			return c
		}
	}
	return compareAction(a.Action, b.Action)
}

func compareAction(a, b ReleaseAction) int {
	if c := strings.Compare(a.Action, b.Action); c != 0 {
		return c
	}
	if c := strings.Compare(a.Org, b.Org); c != 0 {
		return c
	}
	if c := strings.Compare(a.Repo, b.Repo); c != 0 {
		return c
	}
	if c := compareInt64(a.PR, b.PR); c != 0 {
		return c
	}
	if c := strings.Compare(a.Head, b.Head); c != 0 {
		return c
	}
	if c := strings.Compare(a.Base, b.Base); c != 0 {
		return c
	}
	if c := strings.Compare(a.BaseRef, b.BaseRef); c != 0 {
		return c
	}
	if c := strings.Compare(a.Decision, b.Decision); c != 0 {
		return c
	}
	if c := strings.Compare(a.PolicyHash, b.PolicyHash); c != 0 {
		return c
	}
	if c := strings.Compare(a.Nonce, b.Nonce); c != 0 {
		return c
	}
	if c := compareInt64(a.Expires, b.Expires); c != 0 {
		return c
	}
	return strings.Compare(a.Overrules, b.Overrules)
}

func compareSignature(a, b Signature) int {
	if c := strings.Compare(a.Person, b.Person); c != 0 {
		return c
	}
	if c := strings.Compare(a.Credential, b.Credential); c != 0 {
		return c
	}
	if c := strings.Compare(string(a.Digest[:]), string(b.Digest[:])); c != 0 {
		return c
	}
	if c := compareBool(a.UserVerified, b.UserVerified); c != 0 {
		return c
	}
	if c := compareBool(a.BackupEligible, b.BackupEligible); c != 0 {
		return c
	}
	if c := strings.Compare(a.AAGUID, b.AAGUID); c != 0 {
		return c
	}
	if c := compareInt64(a.GitHubID, b.GitHubID); c != 0 {
		return c
	}
	if c := compareInt64(a.UsableAfter, b.UsableAfter); c != 0 {
		return c
	}
	return compareInt64(a.SignedAt, b.SignedAt)
}

func validSignature(sig Signature) bool {
	if !utf8.ValidString(sig.Person) || !utf8.ValidString(sig.Credential) || !utf8.ValidString(sig.AAGUID) {
		return false
	}
	return inJCSRange(sig.GitHubID) && inJCSRange(sig.UsableAfter) && inJCSRange(sig.SignedAt)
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
		return compareRelease(a, b)
	})

	// An incomplete initiator list cannot prove a releaser is not an
	// initiator, so with the default initiator rule every release is refused.
	if !p.Release.AllowInitiators && !s.InitiatorsComplete {
		for _, r := range rlist {
			results = append(results, ReleaseResult{
				Nonce:   r.Action.Nonce,
				Counted: false,
				People:  make([]string, 0),
				Reasons: normalizeReasons([]Reason{{Code: "initiators_incomplete"}}),
			})
		}
		return results
	}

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
			s.Key.BaseRef == r.Action.BaseRef &&
			s.Key.PolicyHash == r.Action.PolicyHash &&
			s.PR > 0 && s.PR <= maxJCSInteger && r.Action.PR == s.PR
		if !keyOK {
			reasons = append(reasons, Reason{Code: "key_mismatch"})
			actionOK = false
		}
		if r.Action.Decision != id {
			reasons = append(reasons, Reason{Code: "decision_mismatch"})
			actionOK = false
		}
		if !overrulesDenies(s.Denies, r.Action.Overrules) {
			reasons = append(reasons, Reason{Code: "deny_not_overruled"})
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

		digest, digestErr := r.Action.Digest()
		if digestErr != nil {
			reasons = append(reasons, Reason{Code: "invalid_action"})
			actionOK = false
		}
		sigs := make([]Signature, len(r.Signatures))
		copy(sigs, r.Signatures)
		slices.SortFunc(sigs, compareSignature)
		peopleSet := make(map[string]bool, len(sigs))
		for _, sig := range sigs {
			passing := true
			fail := func(code string) {
				reasons = append(reasons, Reason{Code: code, Subject: sig.Person})
				passing = false
			}
			if !validSignature(sig) {
				fail("invalid_signature")
			}
			if digestErr != nil {
				fail("invalid_action")
			} else if sig.Digest != digest {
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
		counted := actionOK && digestErr == nil && len(people) >= p.Release.Required
		results = append(results, ReleaseResult{
			Nonce:   r.Action.Nonce,
			Counted: counted,
			People:  people,
			Reasons: normalizeReasons(reasons),
		})
	}
	return results
}
