package release

import (
	"encoding/base64"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/engine"
)

// ApproveURL returns the origin-relative UI approval route for requestID.
func ApproveURL(requestID string) string {
	return "/release-requests/" + requestID
}

// Digest returns the unpadded base64url encoding of action.Digest(): the
// WebAuthn challenge and API digest string. It fails closed when the action
// cannot be canonicalized.
func Digest(action engine.ReleaseAction) (string, error) {
	sum, err := action.Digest()
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(sum[:]), nil
}

// RequestTTL returns the policy's release request lifetime in seconds (the
// 1-hour default when release.request_ttl_seconds is omitted or zero).
func RequestTTL(p engine.Policy) int64 {
	return p.ReleaseRequestTTL()
}

// ExpiresAt returns the action expiry Unix second for an event at at:
// at.Unix() + the policy's request TTL.
func ExpiresAt(p engine.Policy, at time.Time) int64 {
	return at.Unix() + RequestTTL(p)
}

// Display renders the defensive confirmation text for action. Every string
// value is quoted with strconv.Quote so hostile repository names or other
// untrusted text cannot inject lines or control characters; expires is
// rendered as RFC3339 UTC. A release that overrules denies says how many and
// names each one by its id, which is the hash of the signed deny, its reason
// included; the reason itself is not in this text.
func Display(action engine.ReleaseAction) string {
	var b strings.Builder
	var overrules []string
	if action.Overrules != "" {
		overrules = strings.Split(action.Overrules, ",")
		denies := "denies"
		if len(overrules) == 1 {
			denies = "deny"
		}
		b.WriteString("Release denied decision for one commit only.\n")
		fmt.Fprintf(&b, "This overrules %d %s.\n", len(overrules), denies)
	} else {
		b.WriteString("Release held decision for one commit only.\n")
	}
	b.WriteString("A new push, moved base or new policy holds again and needs a new release.\n")
	b.WriteString("\n")
	fmt.Fprintf(&b, "action: %s\n", strconv.Quote(action.Action))
	fmt.Fprintf(&b, "org: %s\n", strconv.Quote(action.Org))
	fmt.Fprintf(&b, "repo: %s\n", strconv.Quote(action.Repo))
	fmt.Fprintf(&b, "pr: %d\n", action.PR)
	fmt.Fprintf(&b, "head: %s\n", strconv.Quote(action.Head))
	fmt.Fprintf(&b, "base: %s\n", strconv.Quote(action.Base))
	if action.BaseRef != "" {
		fmt.Fprintf(&b, "base_ref: %s\n", strconv.Quote(action.BaseRef))
	}
	fmt.Fprintf(&b, "decision: %s\n", strconv.Quote(action.Decision))
	fmt.Fprintf(&b, "policy_hash: %s\n", strconv.Quote(action.PolicyHash))
	fmt.Fprintf(&b, "nonce: %s\n", strconv.Quote(action.Nonce))
	fmt.Fprintf(&b, "expires: %s\n", time.Unix(action.Expires, 0).UTC().Format(time.RFC3339))
	for _, id := range overrules {
		fmt.Fprintf(&b, "overrules: %s\n", strconv.Quote(id))
	}
	return b.String()
}

// DisplayDeny renders the confirmation text for a deny. Every string value is
// quoted like in Display; the reason is untrusted text too.
func DisplayDeny(action engine.DenyAction) string {
	var b strings.Builder
	b.WriteString("Deny one pull request.\n")
	b.WriteString("The deny stays after a new push. Only a release that names it overrules it, for one commit. It doesn't undo a merge.\n")
	b.WriteString("\n")
	fmt.Fprintf(&b, "action: %s\n", strconv.Quote(action.Action))
	fmt.Fprintf(&b, "org: %s\n", strconv.Quote(action.Org))
	fmt.Fprintf(&b, "repo: %s\n", strconv.Quote(action.Repo))
	fmt.Fprintf(&b, "pr: %d\n", action.PR)
	fmt.Fprintf(&b, "head: %s\n", strconv.Quote(action.Head))
	fmt.Fprintf(&b, "base: %s\n", strconv.Quote(action.Base))
	fmt.Fprintf(&b, "base_ref: %s\n", strconv.Quote(action.BaseRef))
	fmt.Fprintf(&b, "decision: %s\n", strconv.Quote(action.Decision))
	fmt.Fprintf(&b, "policy_hash: %s\n", strconv.Quote(action.PolicyHash))
	fmt.Fprintf(&b, "reason: %s\n", strconv.Quote(action.Reason))
	fmt.Fprintf(&b, "nonce: %s\n", strconv.Quote(action.Nonce))
	fmt.Fprintf(&b, "expires: %s\n", time.Unix(action.Expires, 0).UTC().Format(time.RFC3339))
	return b.String()
}
