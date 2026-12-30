package engine

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/bulkhead-labs/merge-checkers/internal/jcs"
)

const maxChecks = 256

const (
	// DefaultEnrollmentDelaySeconds is the enrollment delay for a later key
	// when the policy omits governance.enrollment_delay_seconds (24 hours).
	DefaultEnrollmentDelaySeconds int64 = 24 * 60 * 60
	// MaxDelaySeconds is the largest configurable enrollment or change delay
	// (30 days).
	MaxDelaySeconds int64 = 30 * 24 * 60 * 60
	// DefaultReleaseRequestTTLSeconds is the release request lifetime when
	// release.request_ttl_seconds is omitted or zero (1 hour).
	DefaultReleaseRequestTTLSeconds int64 = 60 * 60
	// MaxReleaseRequestTTLSeconds is the largest configurable release request
	// lifetime (7 days).
	MaxReleaseRequestTTLSeconds int64 = 7 * 24 * 60 * 60
)

var checkIDPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
var personIDPattern = regexp.MustCompile(`^per_[0-9a-f]{32}$`)

// Governance is the optional policy governance block. Pointer numeric fields
// distinguish an omitted field from an explicit zero. An omitted block or
// field leaves existing policy bytes and hashes unchanged.
type Governance struct {
	// Admins names the people who form the admin quorum, as person ids. When
	// omitted or empty, people with the admin role are the effective admins.
	Admins []string `json:"admins,omitempty"`
	// AdminQuorum is the number of distinct admins that must sign a governance
	// or enrollment action. Nil or 0 means all effective admins.
	AdminQuorum *int `json:"admin_quorum,omitempty"`
	// EnrollmentDelaySeconds is how long a later key waits before it can
	// release. Nil means the 24-hour default; explicit 0 disables the delay.
	EnrollmentDelaySeconds *int `json:"enrollment_delay_seconds,omitempty"`
	// ChangeDelaySeconds is the loosening delay for governance changes.
	ChangeDelaySeconds *int `json:"change_delay_seconds,omitempty"`
	// PersonAddRounds is 1 (one approval round covers the person, roles and
	// one first-key invite) or 2 (a separate key.enroll approval). Nil is 1.
	PersonAddRounds *int `json:"person_add_rounds,omitempty"`
}

// CheckMode is required or advisory. The zero value is required.
type CheckMode uint8

const (
	ModeRequired CheckMode = iota
	ModeAdvisory
)

// Rule types known to the engine and check registry. Unknown rule types are
// refused at validation time and fail closed at check-run time.
const (
	RuleTypeProtectedPaths = "protected_paths"
)

// RuleCheck configures a rule check. Type names the rule implementation;
// protected_paths protects every path listed in Policy.ClassPaths for the
// chosen (sorted, unique) sensitive and/or privileged classes.
type RuleCheck struct {
	Type    string        `json:"type"`
	Classes []ChangeClass `json:"classes"`
}

// Check is one named judgment in a policy.
type Check struct {
	ID           string              `json:"id"`
	Mode         CheckMode           `json:"mode"`
	Weight       int                 `json:"weight"`
	ClassWeights map[ChangeClass]int `json:"class_weights"`
	// Kind is "" or "rule" for a rule check and "llm" for a model check. It is
	// omitted when empty so existing policy bytes and hashes stay identical.
	Kind CheckKind `json:"kind,omitempty"`
	// Rule holds the rule-check configuration. It is optional and omitted when
	// nil so existing policy bytes and hashes stay identical; a legacy
	// ci-workflow-edits check without Rule keeps its original behavior.
	Rule *RuleCheck `json:"rule,omitempty"`
	// LLM holds the model-check configuration only when Kind == "llm"; it is
	// omitted when nil so existing policy bytes and hashes stay identical.
	LLM *LLMCheck `json:"llm,omitempty"`
}

// Thresholds are the hold and pass weights for one change class.
type Thresholds struct {
	Hold int `json:"hold"`
	Pass int `json:"pass"`
}

// ReleaseRule configures who and how many distinct people can release a
// decision. Zero values are the strict defaults: initiator rule on, synced
// passkeys refused.
type ReleaseRule struct {
	Required            int      `json:"required"`
	Approvers           []string `json:"approvers"`
	AllowInitiators     bool     `json:"allow_initiators"`
	AllowSyncedPasskeys bool     `json:"allow_synced_passkeys"`
	AAGUIDs             []string `json:"aaguids"`
	// RequestTTLSeconds is the release request lifetime in seconds. Zero or
	// omitted uses DefaultReleaseRequestTTLSeconds (3600); it is omitted from
	// the policy JSON when zero so existing policy bytes and hashes stay
	// identical.
	RequestTTLSeconds int64 `json:"request_ttl_seconds,omitempty"`
	// DeniesRequired is how many distinct people must deny a change to stop
	// it. Zero or omitted means 1; it is omitted from the policy JSON when zero
	// so existing policy bytes and hashes stay identical.
	DeniesRequired int `json:"denies_required,omitempty"`
}

// Policy is the complete policy document hashed by HashPolicy. ClassPaths
// maps sensitive and privileged change classes to root-anchored path prefixes.
// It is omitted when empty so existing policy documents and hashes stay
// byte-identical.
type Policy struct {
	Checks     []Check                    `json:"checks"`
	Thresholds map[ChangeClass]Thresholds `json:"thresholds"`
	Release    ReleaseRule                `json:"release"`
	ClassPaths map[ChangeClass][]string   `json:"class_paths,omitempty"`
	// Repos lists the gated repositories as "owner/name". It is part of the
	// policy document and its hash, and omitted when empty so older policy
	// documents and hashes stay byte-identical.
	Repos []string `json:"repos,omitempty"`
	// Governance is the optional governance block. It is omitted when nil so
	// existing policy documents and hashes stay byte-identical.
	Governance *Governance `json:"governance,omitempty"`
	// Models is the optional model endpoint map for LLM checks. It is omitted
	// when empty so existing policy documents and hashes stay byte-identical.
	Models map[string]ModelEndpoint `json:"models,omitempty"`
}

// EnrollmentDelay returns the effective enrollment delay in seconds: the
// 24-hour default when the block or field is omitted, and the explicit value
// otherwise (0 disables the delay).
func (p Policy) EnrollmentDelay() int64 {
	if p.Governance == nil || p.Governance.EnrollmentDelaySeconds == nil {
		return DefaultEnrollmentDelaySeconds
	}
	return int64(*p.Governance.EnrollmentDelaySeconds)
}

// ChangeDelay returns the effective governance change delay in seconds: 0
// (no delay) when the block or field is omitted, and the explicit value
// otherwise.
func (p Policy) ChangeDelay() int64 {
	if p.Governance == nil || p.Governance.ChangeDelaySeconds == nil {
		return 0
	}
	return int64(*p.Governance.ChangeDelaySeconds)
}

// AddRounds returns the effective number of approval rounds to add someone:
// 1 (the default when the governance block or field is omitted) or the
// configured value.
func (p Policy) AddRounds() int {
	if p.Governance == nil || p.Governance.PersonAddRounds == nil {
		return 1
	}
	return *p.Governance.PersonAddRounds
}

// ReleaseRequestTTL returns the effective release request lifetime in
// seconds: the 1-hour default when release.request_ttl_seconds is omitted or
// zero, and the configured value otherwise.
func (p Policy) ReleaseRequestTTL() int64 {
	if p.Release.RequestTTLSeconds == 0 {
		return DefaultReleaseRequestTTLSeconds
	}
	return p.Release.RequestTTLSeconds
}

// DeniesNeeded returns how many distinct people must deny a change to stop it:
// 1 when release.denies_required is omitted or zero.
func (p Policy) DeniesNeeded() int {
	if p.Release.DeniesRequired == 0 {
		return 1
	}
	return p.Release.DeniesRequired
}

// DefaultPolicy returns a policy with weight 1 on every check, Hold=1 and
// Pass equal to the total required weight in every class, and
// Release.Required=1. The caller fills in Release.Approvers (and any other
// team settings) before the policy is valid.
func DefaultPolicy(checks []Check) Policy {
	out := make([]Check, len(checks))
	required := 0
	for i, c := range checks {
		c.Weight = 1
		c.ClassWeights = nil
		if c.Mode == ModeRequired {
			required++
		}
		out[i] = c
	}
	th := Thresholds{Hold: 1, Pass: required}
	return Policy{
		Checks: out,
		Thresholds: map[ChangeClass]Thresholds{
			ClassOrdinary:   th,
			ClassSensitive:  th,
			ClassPrivileged: th,
		},
		Release: ReleaseRule{Required: 1},
	}
}

// weightFor returns the effective weight of a check for a change class.
func weightFor(c Check, class ChangeClass) int {
	if w, ok := c.ClassWeights[class]; ok {
		return w
	}
	return c.Weight
}

// EffectiveWeight returns the weight Decide counts for c in class: the
// class-specific weight when set, otherwise c.Weight.
func EffectiveWeight(c Check, class ChangeClass) int {
	return weightFor(c, class)
}

func totalRequiredWeight(p Policy, class ChangeClass) int {
	total := 0
	for _, c := range p.Checks {
		if c.Mode == ModeRequired {
			total += weightFor(c, class)
		}
	}
	return total
}

// ValidatePolicy checks every policy constraint Decide enforces. It is also
// intended for config-time validation of proposals.
func ValidatePolicy(p Policy) error {
	if len(p.Checks) == 0 {
		return errors.New("engine: policy has no checks")
	}
	if len(p.Checks) > maxChecks {
		return fmt.Errorf("engine: policy has %d checks, more than %d", len(p.Checks), maxChecks)
	}
	seen := make(map[string]bool, len(p.Checks))
	requiredCount := 0
	for _, c := range p.Checks {
		if !checkIDPattern.MatchString(c.ID) {
			return fmt.Errorf("engine: malformed check id %q", c.ID)
		}
		if seen[c.ID] {
			return fmt.Errorf("engine: duplicate check id %q", c.ID)
		}
		seen[c.ID] = true
		if c.Mode != ModeRequired && c.Mode != ModeAdvisory {
			return fmt.Errorf("engine: check %q has invalid mode", c.ID)
		}
		if c.Weight < 1 || c.Weight > 1000 {
			return fmt.Errorf("engine: check %q weight %d out of range", c.ID, c.Weight)
		}
		if len(c.ClassWeights) > 0 {
			keys := make([]string, 0, len(c.ClassWeights))
			for k := range c.ClassWeights {
				keys = append(keys, string(k))
			}
			slices.Sort(keys)
			for _, raw := range keys {
				class := ChangeClass(raw)
				if !validClass(class) {
					return fmt.Errorf("engine: check %q has unknown class %q", c.ID, raw)
				}
				w := c.ClassWeights[class]
				if w < 1 || w > 1000 {
					return fmt.Errorf("engine: check %q class weight for %s is %d, out of range", c.ID, class, w)
				}
			}
		}
		if err := validateRuleCheck(p, c); err != nil {
			return err
		}
		if c.Mode == ModeRequired {
			requiredCount++
		}
	}
	if requiredCount == 0 {
		return errors.New("engine: policy has no required check")
	}
	if err := validateLLMConfig(p); err != nil {
		return err
	}

	thresholdKeys := make([]string, 0, len(p.Thresholds))
	for k := range p.Thresholds {
		thresholdKeys = append(thresholdKeys, string(k))
	}
	slices.Sort(thresholdKeys)
	for _, raw := range thresholdKeys {
		if !validClass(ChangeClass(raw)) {
			return fmt.Errorf("engine: policy has unknown change class %q", raw)
		}
	}
	for _, class := range []ChangeClass{ClassOrdinary, ClassSensitive, ClassPrivileged} {
		th, ok := p.Thresholds[class]
		if !ok {
			return fmt.Errorf("engine: policy is missing thresholds for %s", class)
		}
		total := totalRequiredWeight(p, class)
		if th.Hold < 1 || th.Hold > total {
			return fmt.Errorf("engine: %s hold threshold %d out of range 1..%d", class, th.Hold, total)
		}
		if th.Pass < 1 || th.Pass > total {
			return fmt.Errorf("engine: %s pass threshold %d out of range 1..%d", class, th.Pass, total)
		}
	}

	approvers := make(map[string]bool, len(p.Release.Approvers))
	for _, a := range p.Release.Approvers {
		if a == "" {
			return errors.New("engine: release approver id is empty")
		}
		if !utf8.ValidString(a) {
			return errors.New("engine: release approver id is not valid UTF-8")
		}
		if approvers[a] {
			return fmt.Errorf("engine: duplicate release approver %q", a)
		}
		approvers[a] = true
	}
	if p.Release.Required < 1 || p.Release.Required > len(p.Release.Approvers) {
		return fmt.Errorf("engine: release requires %d people, out of range 1..%d", p.Release.Required, len(p.Release.Approvers))
	}
	if n := p.Release.DeniesRequired; n < 0 || n > len(p.Release.Approvers) {
		return fmt.Errorf("engine: release denies_required %d out of range 0..%d", n, len(p.Release.Approvers))
	}
	for _, a := range p.Release.AAGUIDs {
		if a == "" {
			return errors.New("engine: release AAGUID allowlist contains empty value")
		}
		if !utf8.ValidString(a) {
			return errors.New("engine: release AAGUID allowlist contains invalid UTF-8")
		}
	}
	if ttl := p.Release.RequestTTLSeconds; ttl != 0 && (ttl < 1 || ttl > MaxReleaseRequestTTLSeconds) {
		return fmt.Errorf("engine: release request_ttl_seconds %d out of range 1..%d", ttl, MaxReleaseRequestTTLSeconds)
	}
	if err := validateClassPaths(p.ClassPaths); err != nil {
		return err
	}
	if err := validateRepos(p.Repos); err != nil {
		return err
	}
	if err := validateGovernance(p.Governance); err != nil {
		return err
	}
	return nil
}

// validateRuleCheck checks the optional rule field on one check. Legacy rule
// checks without Rule stay valid; a rule on an LLM check is refused.
func validateRuleCheck(p Policy, c Check) error {
	if c.Rule == nil {
		return nil
	}
	if c.Kind == CheckKindLLM {
		return fmt.Errorf("engine: llm check %q must not have rule config", c.ID)
	}
	if c.Rule.Type != RuleTypeProtectedPaths {
		return fmt.Errorf("engine: check %q has unknown rule type %q", c.ID, c.Rule.Type)
	}
	if len(c.Rule.Classes) == 0 {
		return fmt.Errorf("engine: check %q rule has no classes", c.ID)
	}
	for i, class := range c.Rule.Classes {
		if class != ClassSensitive && class != ClassPrivileged {
			return fmt.Errorf("engine: check %q rule has unknown or invalid class %q", c.ID, class)
		}
		if i > 0 && !(c.Rule.Classes[i-1] < class) {
			return fmt.Errorf("engine: check %q rule classes must be sorted and unique", c.ID)
		}
	}
	for _, class := range c.Rule.Classes {
		if len(p.ClassPaths[class]) > 0 {
			return nil
		}
	}
	return fmt.Errorf("engine: check %q rule has no class_paths in its classes", c.ID)
}

func validateGovernance(g *Governance) error {
	if g == nil {
		return nil
	}
	for i, admin := range g.Admins {
		if admin == "" {
			return errors.New("engine: governance admin id is empty")
		}
		if !utf8.ValidString(admin) {
			return errors.New("engine: governance admin id is not valid UTF-8")
		}
		if !personIDPattern.MatchString(admin) {
			return fmt.Errorf("engine: governance admin id %q is not a person id", admin)
		}
		if i > 0 && !(g.Admins[i-1] < admin) {
			return errors.New("engine: governance admins must be sorted and unique")
		}
	}
	if g.AdminQuorum != nil {
		q := *g.AdminQuorum
		if q < 0 {
			return errors.New("engine: governance admin_quorum is negative")
		}
		if q > 0 && (len(g.Admins) == 0 || q > len(g.Admins)) {
			return fmt.Errorf("engine: governance admin_quorum %d out of range 1..%d admins", q, len(g.Admins))
		}
	}
	if g.EnrollmentDelaySeconds != nil {
		if err := validateDelay("enrollment_delay_seconds", *g.EnrollmentDelaySeconds); err != nil {
			return err
		}
	}
	if g.ChangeDelaySeconds != nil {
		if err := validateDelay("change_delay_seconds", *g.ChangeDelaySeconds); err != nil {
			return err
		}
	}
	if g.PersonAddRounds != nil {
		rounds := *g.PersonAddRounds
		if rounds != 1 && rounds != 2 {
			return fmt.Errorf("engine: governance person_add_rounds %d must be 1 or 2", rounds)
		}
	}
	return nil
}

func validateDelay(name string, seconds int) error {
	if seconds < 0 || int64(seconds) > MaxDelaySeconds {
		return fmt.Errorf("engine: governance %s %d out of range 0..%d", name, seconds, MaxDelaySeconds)
	}
	return nil
}

func validateRepos(repos []string) error {
	seen := make(map[string]bool, len(repos))
	for _, full := range repos {
		if !utf8.ValidString(full) {
			return errors.New("engine: policy repo is not valid UTF-8")
		}
		if full == "" || len(full) > 255 {
			return errors.New("engine: policy repo is empty or too long")
		}
		owner, name, ok := strings.Cut(full, "/")
		if !ok || owner == "" || name == "" || strings.Contains(name, "/") ||
			owner == "." || owner == ".." || name == "." || name == ".." {
			return fmt.Errorf("engine: policy repo %q must be owner/name", full)
		}
		for _, r := range full {
			if r <= 0x20 || r == 0x7f {
				return fmt.Errorf("engine: policy repo %q contains whitespace or a control character", full)
			}
		}
		key := strings.ToLower(full)
		if seen[key] {
			return fmt.Errorf("engine: duplicate policy repo %q", full)
		}
		seen[key] = true
	}
	return nil
}

// validateClassPaths checks the class path map. Only sensitive and privileged
// are classifiable; ordinary is the absence of a match. Prefixes are
// root-anchored, normalized, non-empty paths with no dot or empty segments.
func validateClassPaths(cp map[ChangeClass][]string) error {
	if len(cp) == 0 {
		return nil
	}
	keys := make([]string, 0, len(cp))
	for k := range cp {
		keys = append(keys, string(k))
	}
	slices.Sort(keys)
	for _, raw := range keys {
		class := ChangeClass(raw)
		if class != ClassSensitive && class != ClassPrivileged {
			return fmt.Errorf("engine: class paths has unknown or invalid class %q", raw)
		}
		seen := make(map[string]bool, len(cp[class]))
		for _, prefix := range cp[class] {
			if !utf8.ValidString(prefix) {
				return fmt.Errorf("engine: %s class path is not valid UTF-8", class)
			}
			if prefix == "" {
				return fmt.Errorf("engine: %s class path is empty", class)
			}
			if len(prefix) > 64*1024 {
				return fmt.Errorf("engine: %s class path exceeds maximum length", class)
			}
			if strings.ContainsRune(prefix, 0) {
				return fmt.Errorf("engine: %s class path contains NUL", class)
			}
			for _, r := range prefix {
				if r < 0x20 || r == 0x7f {
					return fmt.Errorf("engine: %s class path contains a control character", class)
				}
			}
			if strings.HasPrefix(prefix, "/") {
				return fmt.Errorf("engine: %s class path is not root-anchored", class)
			}
			if strings.ContainsAny(prefix, "\\%") {
				return fmt.Errorf("engine: %s class path is not normalized", class)
			}
			if strings.ToLower(prefix) != prefix {
				return fmt.Errorf("engine: %s class path is not normalized; write paths in lowercase (matching ignores case)", class)
			}
			for _, seg := range strings.Split(prefix, "/") {
				if seg == "" || seg == "." || seg == ".." {
					return fmt.Errorf("engine: %s class path has an empty or dot segment", class)
				}
			}
			if seen[prefix] {
				return fmt.Errorf("engine: %s class path %q is duplicated", class, prefix)
			}
			seen[prefix] = true
		}
	}
	return nil
}

// HashPolicy returns hex(sha256(JCS(policy))). The JSON field names of Policy
// are part of this hash format. It returns "" when the policy cannot be
// canonicalized; callers must treat "" as invalid, never as a hash.
func HashPolicy(p Policy) string {
	b, err := jcs.Marshal(p)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// DecisionID returns
// hex(sha256(JCS({org, repo, head, base, base_ref, policy_hash}))). base_ref is
// omitted when empty so pre-#187 ids verify unchanged. It matches the unique
// decision(repo, head_sha, base_sha, base_ref, policy_hash) key. It returns ""
// when the key cannot be canonicalized; callers must treat "" as invalid,
// never as an id.
func DecisionID(k Key) string {
	doc := struct {
		Org        string `json:"org"`
		Repo       string `json:"repo"`
		Head       string `json:"head"`
		Base       string `json:"base"`
		BaseRef    string `json:"base_ref,omitempty"`
		PolicyHash string `json:"policy_hash"`
	}{
		Org:        k.Org,
		Repo:       k.Repo,
		Head:       k.Head,
		Base:       k.Base,
		BaseRef:    k.BaseRef,
		PolicyHash: k.PolicyHash,
	}
	b, err := jcs.Marshal(doc)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}
