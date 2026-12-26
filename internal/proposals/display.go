package proposals

import (
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/bulkhead-labs/merge-checkers/internal/engine"
)

const maxDisplayBytes = 8192

// Display renders the deterministic defensive confirmation text for a stored
// proposal action. Every string is quoted with QuoteDisplay; timestamps are
// RFC3339 UTC. The output is plain text, valid UTF-8 and capped in length.
func Display(action engine.ProposalAction) string {
	var b strings.Builder
	b.WriteString("Settings or key change proposal.\n")
	b.WriteString("\n")
	fmt.Fprintf(&b, "action: %s\n", QuoteDisplay(action.Action))
	fmt.Fprintf(&b, "org: %s\n", QuoteDisplay(action.Org))
	fmt.Fprintf(&b, "base_policy_hash: %s\n", QuoteDisplay(action.BasePolicyHash))
	if action.PolicyHash != "" {
		fmt.Fprintf(&b, "policy_hash: %s\n", QuoteDisplay(action.PolicyHash))
	}
	if action.GitHubLogin != "" {
		fmt.Fprintf(&b, "github_login: %s\n", QuoteDisplay(action.GitHubLogin))
	}
	if len(action.Roles) > 0 {
		quoted := make([]string, len(action.Roles))
		for i, role := range action.Roles {
			quoted[i] = QuoteDisplay(role)
		}
		fmt.Fprintf(&b, "roles: [%s]\n", strings.Join(quoted, ", "))
	}
	if action.FirstKey {
		b.WriteString("first_key: true\n")
	}
	if action.PersonID != "" {
		fmt.Fprintf(&b, "person_id: %s\n", QuoteDisplay(action.PersonID))
	}
	if action.CredentialID != "" {
		fmt.Fprintf(&b, "credential_id: %s\n", QuoteDisplay(action.CredentialID))
	}
	fmt.Fprintf(&b, "applies_at: %s\n", time.Unix(action.AppliesAt, 0).UTC().Format(time.RFC3339))
	fmt.Fprintf(&b, "expires: %s\n", time.Unix(action.Expires, 0).UTC().Format(time.RFC3339))
	fmt.Fprintf(&b, "nonce: %s\n", QuoteDisplay(action.Nonce))
	out := b.String()
	if len(out) > maxDisplayBytes {
		cut := maxDisplayBytes
		for cut > 0 && !utf8.RuneStart(out[cut]) {
			cut--
		}
		out = out[:cut] + "\n(truncated)\n"
	}
	return out
}
