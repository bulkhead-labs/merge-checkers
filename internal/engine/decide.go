package engine

import (
	"slices"
	"strings"
	"unicode/utf8"
)

// maxJCSInteger is the largest integer magnitude RFC 8785 / internal/jcs can
// represent exactly (2^53). Every integer that feeds a hash or digest must be
// inside [-maxJCSInteger, maxJCSInteger].
const maxJCSInteger int64 = 1 << 53

func inJCSRange(n int64) bool {
	return n >= -maxJCSInteger && n <= maxJCSInteger
}

// Decide evaluates a policy, verdicts and releases for a subject. It never
// returns an error: invalid input yields a held, invalid, non-releasable
// decision with reason invalid_input. It does not read a clock, do I/O, use
// randomness or mutate its inputs.
func Decide(p Policy, vs []Verdict, rs []Release, s Subject) Decision {
	if err := ValidatePolicy(p); err != nil {
		return invalidDecision(s)
	}
	id := DecisionID(s.Key)
	if id == "" || !validKey(s.Key) || s.PR < 0 || s.PR > maxJCSInteger || !validClass(s.Class) ||
		s.Key.PolicyHash != HashPolicy(p) {
		return invalidDecision(s)
	}
	if !baseRefEncodable(s.Key.BaseRef) {
		return invalidDecisionWithReason(s, "base_ref_unencodable")
	}
	for _, init := range s.Initiators {
		if !inJCSRange(init) {
			return invalidDecision(s)
		}
	}

	if !s.DeniesKnown {
		return invalidDecisionWithReason(s, "denies_unknown")
	}
	if !validDenies(s.Denies) {
		return invalidDecision(s)
	}

	checkSet := make(map[string]bool, len(p.Checks))
	for _, c := range p.Checks {
		checkSet[c.ID] = true
	}
	for _, v := range vs {
		if !checkSet[v.Check] || v.Decision != id || !utf8.ValidString(v.Run) || !inJCSRange(v.At) {
			return invalidDecision(s)
		}
	}

	checks := make([]Check, len(p.Checks))
	copy(checks, p.Checks)
	slices.SortFunc(checks, func(a, b Check) int {
		return strings.Compare(a.ID, b.ID)
	})

	verdicts := make([]Verdict, len(vs))
	copy(verdicts, vs)
	sortVerdicts(verdicts)

	type effective struct {
		present bool
		kind    VerdictKind
		run     string
		sev     int
	}
	eff := make(map[string]effective, len(checks))
	for _, v := range verdicts {
		sev := severityOf(v.Kind)
		cur := eff[v.Check]
		if !cur.present || sev > cur.sev {
			eff[v.Check] = effective{
				present: true,
				kind:    normalizedKind(v.Kind),
				run:     v.Run,
				sev:     sev,
			}
		}
	}

	th := p.Thresholds[s.Class]
	results := make([]CheckResult, 0, len(checks))
	complete := true
	denyWeight := 0
	passWeight := 0
	hasError := false
	missing := make([]string, 0)
	for _, c := range checks {
		w := weightFor(c, s.Class)
		e := eff[c.ID]
		kind := VerdictError
		if e.present {
			kind = e.kind
		} else {
			complete = false
			missing = append(missing, c.ID)
		}
		results = append(results, CheckResult{
			Check:   c.ID,
			Mode:    c.Mode,
			Present: e.present,
			Kind:    kind,
			Weight:  w,
		})
		if e.present && kind == VerdictError {
			hasError = true
		}
		if c.Mode == ModeRequired && e.present {
			switch kind {
			case VerdictDeny:
				denyWeight += w
			case VerdictPass:
				passWeight += w
			}
		}
	}

	outcome := OutcomeHeld
	reasons := make([]Reason, 0)
	switch {
	case hasError:
		for _, c := range checks {
			e := eff[c.ID]
			if e.present && e.kind == VerdictError {
				reasons = append(reasons, Reason{Code: "check_error", Subject: c.ID, Run: e.run})
			}
		}
		outcome = OutcomeHeld
	case denyWeight >= th.Hold:
		reasons = append(reasons, Reason{Code: "deny_threshold"})
		outcome = OutcomeHeld
	case !complete:
		for _, checkID := range missing {
			reasons = append(reasons, Reason{Code: "waiting_for_verdict", Subject: checkID})
		}
		outcome = OutcomePending
	case passWeight >= th.Pass:
		reasons = append(reasons, Reason{Code: "pass_threshold"})
		outcome = OutcomeApproved
	default:
		reasons = append(reasons, Reason{Code: "needs_person"})
		outcome = OutcomePending
	}

	// A deny never changes Outcome, which comes from the checks alone.
	stopped := DeniesStop(s.Denies)
	deny := DenyNone
	switch {
	case stopped:
		deny = DenyStops
		reasons = append(reasons, Reason{Code: "person_denied"})
	case len(s.Denies) > 0:
		deny = DenyBelow
	}

	releasable := complete && (outcome == OutcomeHeld || outcome == OutcomePending || stopped)

	var maxVerdictAt int64
	if len(verdicts) > 0 {
		maxVerdictAt = verdicts[0].At
		for _, v := range verdicts[1:] {
			if v.At > maxVerdictAt {
				maxVerdictAt = v.At
			}
		}
	}

	releases := make([]ReleaseResult, 0)
	if releasable {
		releases = evaluateReleases(p, s, id, maxVerdictAt, rs)
	}
	released := false
	for _, r := range releases {
		if r.Counted {
			released = true
			break
		}
	}
	if stopped && released {
		deny = DenyOverruled
	}

	return Decision{
		ID:         id,
		Key:        s.Key,
		Class:      s.Class,
		Outcome:    outcome,
		Valid:      true,
		Complete:   complete,
		DenyWeight: denyWeight,
		PassWeight: passWeight,
		Thresholds: th,
		Verdicts:   results,
		Reasons:    normalizeReasons(reasons),
		Releasable: releasable,
		Released:   released,
		Releases:   releases,
		Deny:       deny,
		decided:    true,
		pass:       complete && ((outcome == OutcomeApproved && !stopped) || (releasable && released)),
	}
}

func invalidDecision(s Subject) Decision {
	return invalidDecisionWithReason(s, "invalid_input")
}

func invalidDecisionWithReason(s Subject, code string) Decision {
	return Decision{
		ID:         DecisionID(s.Key),
		Key:        s.Key,
		Class:      s.Class,
		Outcome:    OutcomeHeld,
		Valid:      false,
		Complete:   false,
		Verdicts:   make([]CheckResult, 0),
		Reasons:    []Reason{{Code: code}},
		Releasable: false,
		Released:   false,
		Releases:   make([]ReleaseResult, 0),
		decided:    true,
	}
}

func validKey(k Key) bool {
	if k.Org == "" || k.Repo == "" {
		return false
	}
	if !utf8.ValidString(k.Org) || !utf8.ValidString(k.Repo) {
		return false
	}
	if len(k.Org) > 255 || len(k.Repo) > 255 {
		return false
	}
	if !isLowerHexLen(k.Head, 40, 64) || !isLowerHexLen(k.Base, 40, 64) {
		return false
	}
	if !validBaseRef(k.BaseRef) {
		return false
	}
	return isLowerHexLen(k.PolicyHash, 64)
}

func validBaseRef(baseRef string) bool {
	if baseRef == "" || len(baseRef) > 1024 || !utf8.ValidString(baseRef) {
		return false
	}
	for _, r := range baseRef {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

// baseRefEncodable mirrors checkname.ContextFor's check-name length check
// without importing internal/checkname (the engine stays pure). keep it in
// sync with checkname.ContextFor: a byte outside [a-z0-9._/-] encodes as %xx.
func baseRefEncodable(baseRef string) bool {
	const prefix = "merge-checkers/"
	const maxLen = 100
	n := len(prefix)
	for i := 0; i < len(baseRef); i++ {
		c := baseRef[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '/' || c == '-' {
			n++
		} else {
			n += 3
		}
		if n > maxLen {
			return false
		}
	}
	return n <= maxLen
}

func isLowerHexLen(s string, allowed ...int) bool {
	okLen := false
	for _, n := range allowed {
		if len(s) == n {
			okLen = true
			break
		}
	}
	if !okLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func severityOf(k VerdictKind) int {
	switch k {
	case VerdictPass:
		return 0
	case VerdictGrey:
		return 1
	case VerdictDeny:
		return 2
	case VerdictError:
		return 3
	default:
		return 3
	}
}

func normalizedKind(k VerdictKind) VerdictKind {
	switch k {
	case VerdictPass, VerdictGrey, VerdictDeny:
		return k
	default:
		return VerdictError
	}
}

func sortVerdicts(vs []Verdict) {
	slices.SortFunc(vs, func(a, b Verdict) int {
		if c := strings.Compare(a.Check, b.Check); c != 0 {
			return c
		}
		if a.Kind != b.Kind {
			if a.Kind < b.Kind {
				return -1
			}
			return 1
		}
		if c := strings.Compare(a.Run, b.Run); c != 0 {
			return c
		}
		if a.At != b.At {
			if a.At < b.At {
				return -1
			}
			return 1
		}
		return strings.Compare(a.Decision, b.Decision)
	})
}

func normalizeReasons(in []Reason) []Reason {
	if len(in) == 0 {
		return make([]Reason, 0)
	}
	out := make([]Reason, len(in))
	copy(out, in)
	slices.SortFunc(out, func(a, b Reason) int {
		if c := strings.Compare(a.Code, b.Code); c != 0 {
			return c
		}
		if c := strings.Compare(a.Subject, b.Subject); c != 0 {
			return c
		}
		return strings.Compare(a.Run, b.Run)
	})
	dedup := out[:0]
	for _, r := range out {
		if len(dedup) == 0 || dedup[len(dedup)-1] != r {
			dedup = append(dedup, r)
		}
	}
	return dedup
}
