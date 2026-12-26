package engine

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"reflect"
	"testing"
	"unicode/utf8"
)

func outcomeRank(o Outcome) int {
	switch o {
	case OutcomeHeld:
		return 0
	case OutcomePending:
		return 1
	case OutcomeApproved:
		return 2
	default:
		return -1
	}
}

func policyHasCheck(p Policy, id string) bool {
	for _, c := range p.Checks {
		if c.ID == id {
			return true
		}
	}
	return false
}

func knownVerdictKind(k VerdictKind) bool {
	return k == VerdictError || k == VerdictPass || k == VerdictDeny || k == VerdictGrey
}

func checkP1(in Input) string {
	p := in.Policy
	d0 := Decide(p, in.Verdicts, in.Releases, in.Subject)
	base := outcomeRank(d0.Outcome)
	id := DecisionID(in.Subject.Key)
	var maxAt int64
	for _, v := range in.Verdicts {
		if v.At > maxAt {
			maxAt = v.At
		}
	}
	newV := func(check string, kind VerdictKind) Verdict {
		return Verdict{Check: check, Decision: id, Kind: kind, At: maxAt, Run: "prop-kind"}
	}
	for _, c := range p.Checks {
		hasVerdict := false
		hasError := false
		for _, v := range in.Verdicts {
			if v.Check == c.ID {
				hasVerdict = true
				if v.Kind == VerdictError || !knownVerdictKind(v.Kind) {
					hasError = true
				}
			}
		}
		if hasVerdict {
			vsAdd := append(append([]Verdict{}, in.Verdicts...), newV(c.ID, VerdictDeny))
			if outcomeRank(Decide(p, vsAdd, in.Releases, in.Subject).Outcome) > base {
				return fmt.Sprintf("adding deny for %s raised outcome", c.ID)
			}
			// Replacing an error verdict with deny removes a holding error, which
			// can legitimately raise the outcome; the monotonic rule applies to
			// replacing a non-error verdict.
			if !hasError {
				vsRepl := make([]Verdict, 0, len(in.Verdicts)+1)
				for _, v := range in.Verdicts {
					if v.Check != c.ID {
						vsRepl = append(vsRepl, v)
					}
				}
				vsRepl = append(vsRepl, newV(c.ID, VerdictDeny))
				if outcomeRank(Decide(p, vsRepl, in.Releases, in.Subject).Outcome) > base {
					return fmt.Sprintf("replacing verdicts for %s with deny raised outcome", c.ID)
				}
			}
		} else {
			vsDeny := append(append([]Verdict{}, in.Verdicts...), newV(c.ID, VerdictDeny))
			vsPass := append(append([]Verdict{}, in.Verdicts...), newV(c.ID, VerdictPass))
			vsGrey := append(append([]Verdict{}, in.Verdicts...), newV(c.ID, VerdictGrey))
			rd := outcomeRank(Decide(p, vsDeny, in.Releases, in.Subject).Outcome)
			rp := outcomeRank(Decide(p, vsPass, in.Releases, in.Subject).Outcome)
			rg := outcomeRank(Decide(p, vsGrey, in.Releases, in.Subject).Outcome)
			if rd > rp {
				return fmt.Sprintf("deny for %s had higher outcome than pass", c.ID)
			}
			if rd > rg {
				return fmt.Sprintf("deny for %s had higher outcome than grey", c.ID)
			}
		}
	}
	for i := range in.Verdicts {
		vs := append([]Verdict{}, in.Verdicts...)
		vs[i].Kind = VerdictError
		if d := Decide(p, vs, in.Releases, in.Subject); d.Outcome != OutcomeHeld {
			return fmt.Sprintf("replacing verdict %d with error gave outcome %v", i, d.Outcome)
		}
	}
	return ""
}

func shuffle[T any](s []T, r *rand.Rand) {
	for i := len(s) - 1; i > 0; i-- {
		j := r.IntN(i + 1)
		s[i], s[j] = s[j], s[i]
	}
}

func permuteInput(in Input, seed uint64) Input {
	out := cloneInput(in)
	r := newGenRand(seed)
	shuffle(out.Verdicts, r)
	shuffle(out.Releases, r)
	for i := range out.Releases {
		shuffle(out.Releases[i].Signatures, r)
	}
	return out
}

func checkP2(in Input) string {
	d0 := Decide(in.Policy, in.Verdicts, in.Releases, in.Subject)
	j0, err := json.Marshal(d0)
	if err != nil {
		return fmt.Sprintf("marshal decision: %v", err)
	}
	for _, seed := range []uint64{1, 2, 3} {
		perm := permuteInput(in, seed)
		dp := Decide(perm.Policy, perm.Verdicts, perm.Releases, perm.Subject)
		if !reflect.DeepEqual(d0, dp) {
			return fmt.Sprintf("permutation %d changed decision:\n%+v\n%+v", seed, d0, dp)
		}
		jp, err := json.Marshal(dp)
		if err != nil {
			return fmt.Sprintf("marshal permuted decision: %v", err)
		}
		if !bytes.Equal(j0, jp) {
			return fmt.Sprintf("permutation %d changed decision JSON", seed)
		}
	}
	return ""
}

func checkP3(in Input) string {
	before := cloneInput(in)
	dNo := Decide(in.Policy, in.Verdicts, nil, in.Subject)
	dYes := Decide(in.Policy, in.Verdicts, in.Releases, in.Subject)
	if !reflect.DeepEqual(in, before) {
		return "Decide mutated its input"
	}
	if dNo.Outcome != dYes.Outcome || dNo.Valid != dYes.Valid || dNo.Complete != dYes.Complete ||
		dNo.DenyWeight != dYes.DenyWeight || dNo.PassWeight != dYes.PassWeight ||
		dNo.Thresholds != dYes.Thresholds || dNo.Releasable != dYes.Releasable {
		return fmt.Sprintf("releases changed decision summary:\nno:  %+v\nyes: %+v", dNo, dYes)
	}
	if !reflect.DeepEqual(dNo.Verdicts, dYes.Verdicts) {
		return "releases changed Verdicts"
	}
	if !reflect.DeepEqual(dNo.Reasons, dYes.Reasons) {
		return "releases changed decision Reasons"
	}
	return ""
}

func checkP4(in Input) string {
	d0 := Decide(in.Policy, in.Verdicts, in.Releases, in.Subject)
	for _, v := range in.Verdicts {
		if (v.Kind == VerdictError || !knownVerdictKind(v.Kind)) && policyHasCheck(in.Policy, v.Check) {
			if d0.Outcome != OutcomeHeld {
				return fmt.Sprintf("input with error verdict for %s gave outcome %v", v.Check, d0.Outcome)
			}
		}
	}
	if len(in.Policy.Checks) == 0 {
		if d0.Outcome != OutcomeHeld {
			return "invalid empty policy not held"
		}
		return ""
	}
	c := in.Policy.Checks[0]
	vs := append(append([]Verdict{}, in.Verdicts...), Verdict{
		Check:    c.ID,
		Decision: DecisionID(in.Subject.Key),
		Kind:     VerdictError,
		At:       10,
		Run:      "prop-error",
	})
	d := Decide(in.Policy, vs, in.Releases, in.Subject)
	if d.Outcome != OutcomeHeld {
		return fmt.Sprintf("adding error verdict for %s gave outcome %v", c.ID, d.Outcome)
	}
	return ""
}

func checkP5(in Input) string {
	d1 := Decide(in.Policy, in.Verdicts, in.Releases, in.Subject)
	d2 := Decide(in.Policy, in.Verdicts, in.Releases, in.Subject)
	if !reflect.DeepEqual(d1, d2) {
		return "two identical calls differed"
	}
	j1, err := json.Marshal(d1)
	if err != nil {
		return fmt.Sprintf("marshal decision: %v", err)
	}
	// encoding/json replaces invalid UTF-8, so hostile invalid-UTF-8 inputs
	// cannot round-trip faithfully; determinism above still applies.
	if hasInvalidUTF8(in) {
		return ""
	}
	raw, err := json.Marshal(in)
	if err != nil {
		return fmt.Sprintf("marshal input: %v", err)
	}
	var in2 Input
	if err := json.Unmarshal(raw, &in2); err != nil {
		return fmt.Sprintf("unmarshal input: %v", err)
	}
	d3 := Decide(in2.Policy, in2.Verdicts, in2.Releases, in2.Subject)
	if !reflect.DeepEqual(d1, d3) {
		return fmt.Sprintf("json round-trip decision differs:\n%+v\n%+v", d1, d3)
	}
	j3, err := json.Marshal(d3)
	if err != nil {
		return fmt.Sprintf("marshal round-trip decision: %v", err)
	}
	if !bytes.Equal(j1, j3) {
		return "json round-trip decision JSON differs"
	}
	return ""
}

func hasInvalidUTF8(v any) bool {
	return hasInvalidUTF8Value(reflect.ValueOf(v), 0)
}

func hasInvalidUTF8Value(v reflect.Value, depth int) bool {
	if !v.IsValid() || depth > 64 {
		return false
	}
	switch v.Kind() {
	case reflect.String:
		return !utf8.ValidString(v.String())
	case reflect.Interface, reflect.Pointer:
		if v.IsNil() {
			return false
		}
		return hasInvalidUTF8Value(v.Elem(), depth+1)
	case reflect.Slice, reflect.Array:
		for i := 0; i < v.Len(); i++ {
			if hasInvalidUTF8Value(v.Index(i), depth+1) {
				return true
			}
		}
	case reflect.Map:
		iter := v.MapRange()
		for iter.Next() {
			if iter.Key().Kind() == reflect.String && !utf8.ValidString(iter.Key().String()) {
				return true
			}
			if hasInvalidUTF8Value(iter.Value(), depth+1) {
				return true
			}
		}
	case reflect.Struct:
		for i := 0; i < v.NumField(); i++ {
			if !v.Type().Field(i).IsExported() {
				continue
			}
			if hasInvalidUTF8Value(v.Field(i), depth+1) {
				return true
			}
		}
	}
	return false
}

func checkP6(in Input) string {
	variants := make([]Input, 4)
	for i := range variants {
		variants[i] = cloneInput(in)
	}
	variants[0].Subject.Class = "bogus"
	variants[1].Policy.Checks = nil
	variants[2].Subject.Key.Head = "not-hex"
	if len(variants[3].Verdicts) > 0 {
		variants[3].Verdicts[0].Decision = "wrong"
	} else {
		variants[3].Verdicts = []Verdict{{Check: "nope", Decision: "wrong", Kind: VerdictPass}}
	}
	for i, v := range variants {
		d := Decide(v.Policy, v.Verdicts, v.Releases, v.Subject)
		if d.Valid {
			return fmt.Sprintf("invalid variant %d reported valid", i)
		}
		if d.Passes() || d.Releasable {
			return fmt.Sprintf("invalid variant %d passes=%v releasable=%v", i, d.Passes(), d.Releasable)
		}
	}
	raw, err := json.Marshal(in)
	if err == nil && len(raw) > 1 {
		var decoded Input
		if err := json.Unmarshal(raw[:len(raw)/2], &decoded); err == nil {
			_ = Decide(decoded.Policy, decoded.Verdicts, decoded.Releases, decoded.Subject)
		}
	}
	return ""
}

func checkP7(in Input) string {
	d0 := Decide(in.Policy, in.Verdicts, in.Releases, in.Subject)
	basePass := d0.Passes()
	for ri := range in.Releases {
		for si := range in.Releases[ri].Signatures {
			cand := cloneInput(in)
			sigs := cand.Releases[ri].Signatures
			cand.Releases[ri].Signatures = append(append([]Signature{}, sigs[:si]...), sigs[si+1:]...)
			if !basePass && Decide(cand.Policy, cand.Verdicts, cand.Releases, cand.Subject).Passes() {
				return fmt.Sprintf("removing release %d signature %d turned false to true", ri, si)
			}
		}
	}
	cand := cloneInput(in)
	add := int64(101)
	for containsID(cand.Subject.Initiators, add) {
		add++
	}
	cand.Subject.Initiators = append(cand.Subject.Initiators, add)
	if !basePass && Decide(cand.Policy, cand.Verdicts, cand.Releases, cand.Subject).Passes() {
		return "adding an initiator turned false to true"
	}
	cand2 := cloneInput(in)
	cand2.Policy.Release.Required++
	if !basePass && Decide(cand2.Policy, cand2.Verdicts, cand2.Releases, cand2.Subject).Passes() {
		return "raising Required turned false to true"
	}
	return ""
}

func refSeverity(k VerdictKind) int {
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

func refOutcome(in Input) (Outcome, bool) {
	sevByCheck := make(map[string]int, len(in.Verdicts))
	for _, v := range in.Verdicts {
		sev := refSeverity(v.Kind)
		if old, ok := sevByCheck[v.Check]; !ok || sev > old {
			sevByCheck[v.Check] = sev
		}
	}
	complete := true
	denyWeight := 0
	passWeight := 0
	hasError := false
	for _, c := range in.Policy.Checks {
		sev, ok := sevByCheck[c.ID]
		if !ok {
			complete = false
			continue
		}
		if sev == 3 {
			hasError = true
		}
		if c.Mode == ModeRequired {
			w := c.Weight
			if cw, ok := c.ClassWeights[in.Subject.Class]; ok {
				w = cw
			}
			if sev == 2 {
				denyWeight += w
			} else if sev == 0 {
				passWeight += w
			}
		}
	}
	th := in.Policy.Thresholds[in.Subject.Class]
	switch {
	case hasError:
		return OutcomeHeld, complete
	case denyWeight >= th.Hold:
		return OutcomeHeld, complete
	case !complete:
		return OutcomePending, false
	case passWeight >= th.Pass:
		return OutcomeApproved, complete
	default:
		return OutcomePending, complete
	}
}

func refCountedReleaseExists(in Input) bool {
	s := in.Subject
	if !in.Policy.Release.AllowInitiators && !s.InitiatorsComplete {
		return false
	}
	id := DecisionID(s.Key)
	var maxAt int64
	if len(in.Verdicts) > 0 {
		maxAt = in.Verdicts[0].At
		for _, v := range in.Verdicts[1:] {
			if v.At > maxAt {
				maxAt = v.At
			}
		}
	}
	approvers := make(map[string]bool, len(in.Policy.Release.Approvers))
	for _, a := range in.Policy.Release.Approvers {
		approvers[a] = true
	}
	aaguids := make(map[string]bool, len(in.Policy.Release.AAGUIDs))
	for _, a := range in.Policy.Release.AAGUIDs {
		aaguids[a] = true
	}
	initiators := make(map[int64]bool, len(s.Initiators))
	for _, id := range s.Initiators {
		initiators[id] = true
	}
	for i, rel := range in.Releases {
		a := rel.Action
		if a.Action != "release" {
			continue
		}
		if a.Org != s.Key.Org || a.Repo != s.Key.Repo || a.Head != s.Key.Head || a.Base != s.Key.Base ||
			a.BaseRef != s.Key.BaseRef || a.PolicyHash != s.Key.PolicyHash || s.PR <= 0 || a.PR != s.PR {
			continue
		}
		if a.Decision != id || a.Nonce == "" {
			continue
		}
		conflict := false
		for j, other := range in.Releases {
			if j != i && other.Action.Nonce == a.Nonce && other.Action != a {
				conflict = true
				break
			}
		}
		if conflict {
			continue
		}
		digest, err := a.Digest()
		if err != nil {
			continue
		}
		people := make(map[string]bool)
		for _, sig := range rel.Signatures {
			if !validSignature(sig) {
				continue
			}
			if sig.Digest != digest || sig.SignedAt > a.Expires || sig.SignedAt < sig.UsableAfter ||
				sig.SignedAt < maxAt || !sig.UserVerified {
				continue
			}
			if sig.BackupEligible && !in.Policy.Release.AllowSyncedPasskeys {
				continue
			}
			if len(aaguids) > 0 && !aaguids[sig.AAGUID] {
				continue
			}
			if !approvers[sig.Person] {
				continue
			}
			if !in.Policy.Release.AllowInitiators && (sig.GitHubID == 0 || initiators[sig.GitHubID]) {
				continue
			}
			people[sig.Person] = true
		}
		if len(people) >= in.Policy.Release.Required {
			return true
		}
	}
	return false
}

func checkP8(in Input) string {
	d := Decide(in.Policy, in.Verdicts, in.Releases, in.Subject)
	if !d.Passes() {
		return ""
	}
	if d.Outcome == OutcomeApproved {
		if !d.Valid || !d.Complete {
			return fmt.Sprintf("approved passes but valid=%v complete=%v", d.Valid, d.Complete)
		}
		for _, c := range in.Policy.Checks {
			found := false
			for _, cr := range d.Verdicts {
				if cr.Check == c.ID && cr.Present {
					found = true
					break
				}
			}
			if !found {
				return fmt.Sprintf("approved passes but check %s has no verdict", c.ID)
			}
		}
		refOut, refComplete := refOutcome(in)
		if refOut != OutcomeApproved || !refComplete {
			return fmt.Sprintf("approved passes but reference outcome=%v complete=%v", refOut, refComplete)
		}
		return ""
	}
	if !(d.Releasable && d.Complete && d.Valid && d.Released &&
		(d.Outcome == OutcomeHeld || d.Outcome == OutcomePending)) {
		return fmt.Sprintf("passes by release but releasable=%v complete=%v valid=%v released=%v outcome=%v",
			d.Releasable, d.Complete, d.Valid, d.Released, d.Outcome)
	}
	if !refCountedReleaseExists(in) {
		return "passes by release but reference model found no counted release"
	}
	return ""
}

func checkP9(in Input) string {
	d1 := Decide(in.Policy, in.Verdicts, in.Releases, in.Subject)
	flipped := cloneInput(in)
	flipped.Subject.InitiatorsComplete = !flipped.Subject.InitiatorsComplete
	d2 := Decide(flipped.Policy, flipped.Verdicts, flipped.Releases, flipped.Subject)
	if d1.Outcome != d2.Outcome || d1.Valid != d2.Valid || d1.Complete != d2.Complete ||
		d1.Releasable != d2.Releasable {
		return fmt.Sprintf("flipping InitiatorsComplete changed summary: %+v vs %+v", d1, d2)
	}
	if !reflect.DeepEqual(d1.Reasons, d2.Reasons) {
		return fmt.Sprintf("flipping InitiatorsComplete changed Reasons: %+v vs %+v", d1.Reasons, d2.Reasons)
	}
	if !reflect.DeepEqual(d1.Verdicts, d2.Verdicts) {
		return "flipping InitiatorsComplete changed Verdicts"
	}
	if d1.Outcome == OutcomeApproved && d1.Passes() != d2.Passes() {
		return fmt.Sprintf("flipping InitiatorsComplete changed Passes for approved: %v vs %v", d1.Passes(), d2.Passes())
	}
	return ""
}

func checkP10(in Input) string {
	cand := cloneInput(in)
	cand.Subject.InitiatorsComplete = false
	if cand.Policy.Release.AllowInitiators {
		return ""
	}
	d := Decide(cand.Policy, cand.Verdicts, cand.Releases, cand.Subject)
	if d.Released {
		return "incomplete initiators released the decision"
	}
	for _, rr := range d.Releases {
		if rr.Counted {
			return fmt.Sprintf("incomplete initiators counted release %q", rr.Nonce)
		}
	}
	if d.Outcome != OutcomeApproved && d.Passes() {
		return fmt.Sprintf("incomplete initiators passed non-approved outcome %v", d.Outcome)
	}
	return ""
}

const propertySeeds = 500

func runProperty(t *testing.T, name string, base uint64, check func(Input) string) {
	t.Helper()
	for i := 0; i < propertySeeds; i++ {
		seed := base + uint64(i)
		r := newGenRand(seed)
		in := genInput(r, true)
		if msg := check(in); msg != "" {
			shrunk := shrinkInput(in, func(c Input) bool { return check(c) != "" })
			raw, _ := json.MarshalIndent(shrunk, "", "  ")
			t.Fatalf("%s failed seed=%d: %s\ninput: %s", name, seed, msg, raw)
		}
	}
}

func TestS_11_5_Property_P1(t *testing.T) { runProperty(t, "P1", 110100, checkP1) }
func TestS_11_5_Property_P2(t *testing.T) { runProperty(t, "P2", 110200, checkP2) }
func TestS_11_5_Property_P3(t *testing.T) { runProperty(t, "P3", 110300, checkP3) }
func TestS_11_5_Property_P4(t *testing.T) { runProperty(t, "P4", 110400, checkP4) }
func TestS_11_5_Property_P5(t *testing.T) { runProperty(t, "P5", 110500, checkP5) }
func TestS_11_5_Property_P6(t *testing.T) { runProperty(t, "P6", 110600, checkP6) }
func TestS_11_5_Property_P7(t *testing.T) { runProperty(t, "P7", 110700, checkP7) }
func TestS_11_5_Property_P8(t *testing.T) { runProperty(t, "P8", 110800, checkP8) }
func TestS_49_3_Property_InitiatorsCompleteDoesNotChangeOutcome(t *testing.T) {
	runProperty(t, "P9", 490100, checkP9)
}
func TestS_49_3_Property_IncompleteInitiatorsNeverCount(t *testing.T) {
	runProperty(t, "P10", 490200, checkP10)
}

func runFuzzProperty(f *testing.F, check func(Input) string) {
	f.Add([]byte("engine-seed-1"))
	f.Add([]byte("engine-seed-2"))
	f.Fuzz(func(t *testing.T, data []byte) {
		var decoded Input
		if err := json.Unmarshal(data, &decoded); err == nil {
			_ = Decide(decoded.Policy, decoded.Verdicts, decoded.Releases, decoded.Subject)
		}
		r := randFromBytes(data)
		in := genInput(r, true)
		if msg := check(in); msg != "" {
			raw, _ := json.MarshalIndent(in, "", "  ")
			t.Fatalf("%s\ninput: %s", msg, raw)
		}
	})
}

func FuzzS_11_5_P1(f *testing.F) { runFuzzProperty(f, checkP1) }
func FuzzS_11_5_P2(f *testing.F) { runFuzzProperty(f, checkP2) }
func FuzzS_11_5_P3(f *testing.F) { runFuzzProperty(f, checkP3) }
func FuzzS_11_5_P4(f *testing.F) { runFuzzProperty(f, checkP4) }
func FuzzS_11_5_P5(f *testing.F) { runFuzzProperty(f, checkP5) }
func FuzzS_11_5_P6(f *testing.F) { runFuzzProperty(f, checkP6) }
func FuzzS_11_5_P7(f *testing.F) { runFuzzProperty(f, checkP7) }
func FuzzS_11_5_P8(f *testing.F) { runFuzzProperty(f, checkP8) }
