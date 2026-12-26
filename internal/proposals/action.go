package proposals

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/bulkhead-labs/merge-checkers/internal/checks"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/jcs"
)

// DefaultProposalLifetime is how long a proposal stays open for approvals
// (24 hours). The clock is the injected policy/API clock, never a request.
const DefaultProposalLifetime = facts.DefaultProposalLifetime

// ApproveURL returns the origin-relative UI approval route for proposalID.
func ApproveURL(proposalID string) string {
	return "/proposals/" + proposalID
}

// Digest returns the unpadded base64url encoding of action.Digest(): the
// WebAuthn challenge and API digest string.
func Digest(action engine.ProposalAction) (string, error) {
	sum, err := action.Digest()
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(sum[:]), nil
}

// AppliesAt returns the action applies_at Unix second for an event at at: at
// plus the base policy's governance change delay (zero/omitted = no delay).
// It returns 0 when the value is outside the safe integer range.
func AppliesAt(p engine.Policy, at time.Time) int64 {
	delay := p.ChangeDelay()
	if delay < 0 || delay > engine.MaxDelaySeconds || at.Unix() > facts.MaxSafeInteger-delay {
		return 0
	}
	if at.Unix()+delay < 1 {
		return 0
	}
	return at.Unix() + delay
}

// ExpiresAt returns the action expiry Unix second for an event at at.
func ExpiresAt(at time.Time) int64 {
	if at.Unix() > facts.MaxSafeInteger-DefaultProposalLifetime {
		return 0
	}
	return at.Unix() + DefaultProposalLifetime
}

// ActionRequest is the validated client action from a createProposal request.
// Only client-controlled fields are present; org, base hash, applies_at,
// expires and nonce are always server-computed.
type ActionRequest struct {
	Type         string
	Policy       *engine.Policy
	GitHubLogin  string
	Roles        []string
	PersonID     string
	CredentialID string
}

// DecodeActionRequest strictly decodes the action object of a createProposal
// body. Server fields (org, base_policy_hash, applies_at, nonce, expires,
// policy_hash, digest) are unknown fields and refused.
func DecodeActionRequest(raw []byte) (ActionRequest, error) {
	v, err := parseStrictJSON(raw)
	if err != nil {
		return ActionRequest{}, err
	}
	obj, ok := v.(map[string]any)
	if !ok {
		return ActionRequest{}, errors.New("action must be a JSON object")
	}
	typVal, ok := obj["type"]
	if !ok {
		return ActionRequest{}, errors.New("action missing field \"type\"")
	}
	typ, ok := typVal.(string)
	if !ok {
		return ActionRequest{}, errors.New("action.type must be a string")
	}
	allowed := map[string]bool{"type": true}
	var out ActionRequest
	out.Type = typ
	switch typ {
	case "policy.change":
		allowed["policy"] = true
		rawPolicy, ok := obj["policy"]
		if !ok {
			return ActionRequest{}, errors.New("policy.change missing field \"policy\"")
		}
		policyObj, ok := rawPolicy.(map[string]any)
		if !ok {
			return ActionRequest{}, errors.New("policy.change policy must be a JSON object")
		}
		policy, err := decodePolicy(policyObj)
		if err != nil {
			return ActionRequest{}, err
		}
		if err := checks.ValidateNewPolicy(policy); err != nil {
			return ActionRequest{}, err
		}
		out.Policy = &policy
	case "person.add":
		allowed["github_login"] = true
		allowed["roles"] = true
		loginVal, ok := obj["github_login"]
		if !ok {
			return ActionRequest{}, errors.New("person.add missing field \"github_login\"")
		}
		login, ok := loginVal.(string)
		if !ok {
			return ActionRequest{}, errors.New("person.add github_login must be a string")
		}
		if err := facts.ValidateGitHubLogin(login); err != nil {
			return ActionRequest{}, err
		}
		rolesVal, ok := obj["roles"]
		if !ok {
			return ActionRequest{}, errors.New("person.add missing field \"roles\"")
		}
		arr, ok := rolesVal.([]any)
		if !ok || len(arr) == 0 {
			return ActionRequest{}, errors.New("person.add roles must be a non-empty array")
		}
		roles := make([]string, 0, len(arr))
		seen := map[string]bool{}
		for _, item := range arr {
			role, ok := item.(string)
			if !ok || (role != facts.RoleAdmin && role != facts.RoleMember) {
				return ActionRequest{}, errors.New("person.add roles must be admin or member")
			}
			if seen[role] {
				return ActionRequest{}, errors.New("person.add roles must be unique")
			}
			seen[role] = true
			roles = append(roles, role)
		}
		slices.Sort(roles)
		out.GitHubLogin = login
		out.Roles = roles
	case "key.enroll":
		allowed["person_id"] = true
		pidVal, ok := obj["person_id"]
		if !ok {
			return ActionRequest{}, errors.New("key.enroll missing field \"person_id\"")
		}
		pid, ok := pidVal.(string)
		if !ok {
			return ActionRequest{}, errors.New("key.enroll person_id must be a string")
		}
		if err := facts.ValidatePersonID(pid); err != nil {
			return ActionRequest{}, err
		}
		out.PersonID = pid
	case "key.revoke":
		allowed["credential_id"] = true
		cidVal, ok := obj["credential_id"]
		if !ok {
			return ActionRequest{}, errors.New("key.revoke missing field \"credential_id\"")
		}
		cid, ok := cidVal.(string)
		if !ok {
			return ActionRequest{}, errors.New("key.revoke credential_id must be a string")
		}
		if _, err := facts.ValidateCredentialID(cid); err != nil {
			return ActionRequest{}, err
		}
		out.CredentialID = cid
	default:
		return ActionRequest{}, fmt.Errorf("unknown proposal action %q", typ)
	}
	for key := range obj {
		if !allowed[key] {
			return ActionRequest{}, fmt.Errorf("unknown action field %q", key)
		}
	}
	return out, nil
}

func decodePolicy(obj map[string]any) (engine.Policy, error) {
	raw, err := jcs.Marshal(obj)
	if err != nil {
		return engine.Policy{}, err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var p engine.Policy
	if err := dec.Decode(&p); err != nil {
		return engine.Policy{}, err
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return engine.Policy{}, errors.New("trailing data after policy")
	}
	return p, nil
}

// parseStrictJSON parses exactly one JSON value with no duplicate object keys,
// no trailing data, no floats and no nulls.
func parseStrictJSON(raw []byte) (any, error) {
	if len(raw) == 0 || len(raw) > 1<<20 {
		return nil, errors.New("JSON body is empty or too large")
	}
	if !utf8.Valid(raw) {
		return nil, errors.New("JSON body is not valid UTF-8")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	v, err := parseStrictValue(dec, 0)
	if err != nil {
		return nil, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("trailing data after JSON value")
	}
	return v, nil
}

func parseStrictValue(dec *json.Decoder, depth int) (any, error) {
	if depth > 64 {
		return nil, errors.New("JSON nesting is too deep")
	}
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	switch v := tok.(type) {
	case nil:
		return nil, nil
	case bool, string:
		return v, nil
	case json.Number:
		if _, err := v.Int64(); err != nil {
			return nil, errors.New("JSON number must be an integer")
		}
		return v, nil
	case json.Delim:
		switch v {
		case '[':
			arr := []any{}
			for dec.More() {
				item, err := parseStrictValue(dec, depth+1)
				if err != nil {
					return nil, err
				}
				arr = append(arr, item)
			}
			end, err := dec.Token()
			if err != nil || end != json.Delim(']') {
				return nil, errors.New("malformed JSON array")
			}
			return arr, nil
		case '{':
			obj := map[string]any{}
			for dec.More() {
				keyTok, err := dec.Token()
				if err != nil {
					return nil, err
				}
				key, ok := keyTok.(string)
				if !ok {
					return nil, errors.New("JSON object key must be a string")
				}
				if _, dup := obj[key]; dup {
					return nil, fmt.Errorf("duplicate JSON field %q", key)
				}
				val, err := parseStrictValue(dec, depth+1)
				if err != nil {
					return nil, err
				}
				obj[key] = val
			}
			end, err := dec.Token()
			if err != nil || end != json.Delim('}') {
				return nil, errors.New("malformed JSON object")
			}
			return obj, nil
		default:
			return nil, errors.New("unexpected JSON delimiter")
		}
	default:
		return nil, errors.New("unexpected JSON token")
	}
}

// QuoteDisplay renders s defensively as a quoted plain-text string: control
// characters are escaped, and <, > and & are escaped so the text cannot be
// mistaken for HTML.
func QuoteDisplay(s string) string {
	q := strconv.Quote(s)
	q = strings.ReplaceAll(q, "<", `\u003c`)
	q = strings.ReplaceAll(q, ">", `\u003e`)
	q = strings.ReplaceAll(q, "&", `\u0026`)
	return q
}
