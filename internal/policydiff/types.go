package policydiff

import (
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/bulkhead-labs/merge-checkers/internal/engine"
)

// Version is the policydiff rule-set version. Callers that persist or sign a
// classification record it next to the result.
const Version = 1

// Size caps for change records. Before and After are bounded plain-text
// summaries; full values belong to the proposal policy document, not the diff.
const (
	MaxPathBytes    = 256
	MaxSummaryBytes = 512
	MaxValueBytes   = 1024
)

// Effect is the conservative direction of a change.
type Effect string

const (
	// EffectLoosening makes the gate easier to pass or sends code or model
	// keys to a new destination. It waits out the change delay.
	EffectLoosening Effect = "loosening"
	// EffectTightening makes the gate harder to pass.
	EffectTightening Effect = "tightening"
	// EffectNeutral changes bytes or configuration without changing which
	// verdict sets pass or which people or destinations are trusted.
	EffectNeutral Effect = "neutral"
)

// Change is one deterministic policy difference record. BeforeBytes and
// AfterBytes record the untruncated byte length of the sanitized before/after
// values, and Truncated says those values were shortened to MaxValueBytes, so
// callers can tell apart values that differ only past the bound.
type Change struct {
	Path        string `json:"path"`
	Area        string `json:"area"`
	Summary     string `json:"summary"`
	Before      string `json:"before"`
	After       string `json:"after"`
	BeforeBytes int    `json:"before_bytes"`
	AfterBytes  int    `json:"after_bytes"`
	Truncated   bool   `json:"truncated"`
	Effect      Effect `json:"effect"`
	Egress      bool   `json:"egress"`
}

// Counts is the number of change records per effect.
type Counts struct {
	Loosening  int `json:"loosening"`
	Tightening int `json:"tightening"`
	Neutral    int `json:"neutral"`
}

// Diff is the complete comparison of two policies, ordered riskiest first:
// loosening with egress, loosening, other egress, tightening, neutral, then
// path.
type Diff struct {
	Version int      `json:"version"`
	Changes []Change `json:"changes"`
	Effect  Effect   `json:"effect"`
	Egress  bool     `json:"egress"`
	Counts  Counts   `json:"counts"`
}

// Result is the classification of one proposal action against its base policy.
type Result struct {
	Effect Effect `json:"effect"`
	Egress bool   `json:"egress"`
	Waits  bool   `json:"waits"`
}

// Compare returns the deterministic difference between base and next. A
// loosening record anywhere makes the whole diff a loosening.
func Compare(base, next engine.Policy) Diff {
	var changes []Change
	changes = append(changes, compareChecks(base, next)...)
	changes = append(changes, compareThresholds(base, next)...)
	changes = append(changes, compareModels(base, next)...)
	changes = append(changes, compareRelease(base, next)...)
	changes = append(changes, compareGovernance(base, next)...)
	changes = append(changes, compareRepos(base, next)...)
	changes = append(changes, compareClassPaths(base, next)...)
	changes = append(changes, compareRules(base, next)...)
	changes = append(changes, compareUnknownFields(base, next)...)

	// Invariant: a destination used by an LLM check in next but not in base is
	// always a loosening record marked egress, even if it came through a check
	// or endpoint path the handlers did not mark.
	newDest := newDestinations(base, next)
	if len(newDest) > 0 {
		hasEgress := false
		for _, c := range changes {
			if c.Egress {
				hasEgress = true
				break
			}
		}
		if !hasEgress {
			nextUsed := usedDestinations(next)
			baseUsed := usedDestinations(base)
			changes = append(changes, change("models", "models",
				"new model destination used by an LLM check",
				destList(baseUsed), destList(nextUsed), EffectLoosening, true))
		}
	}

	// Invariant: when the policy bytes differ but no explicit rule noticed,
	// report a neutral record so an approver never sees an empty diff.
	if len(changes) == 0 {
		baseHash, nextHash := engine.HashPolicy(base), engine.HashPolicy(next)
		if baseHash != nextHash {
			changes = append(changes, change("policy", "policy",
				"policy bytes changed with no rule-visible difference",
				baseHash, nextHash, EffectNeutral, false))
		}
	}
	return finalize(changes)
}

func destList(m map[endpointDest]bool) string {
	items := make([]string, 0, len(m))
	for d := range m {
		items = append(items,
			quoteStr(d.Provider)+" "+quoteStr(d.BaseURL)+" "+quoteStr(d.KeyName))
	}
	sort.Strings(items)
	if len(items) == 0 {
		return "[]"
	}
	return "[" + strings.Join(items, ", ") + "]"
}

func finalize(changes []Change) Diff {
	out := make([]Change, 0, len(changes))
	seen := make(map[string]bool, len(changes))
	for _, c := range changes {
		c.Path = bound(sanitizePlain(c.Path), MaxPathBytes)
		c.Summary = bound(sanitizePlain(c.Summary), MaxSummaryBytes)
		before := sanitizePlain(c.Before)
		after := sanitizePlain(c.After)
		c.BeforeBytes = len(before)
		c.AfterBytes = len(after)
		c.Truncated = len(before) > MaxValueBytes || len(after) > MaxValueBytes
		c.Before = bound(before, MaxValueBytes)
		c.After = bound(after, MaxValueBytes)
		if c.Effect != EffectLoosening && c.Effect != EffectTightening && c.Effect != EffectNeutral {
			// Fail closed: an effect we do not understand is a loosening.
			c.Effect = EffectLoosening
		}
		if c.Egress && c.Effect != EffectLoosening {
			// A destination change cannot be neutral or tightening.
			c.Effect = EffectLoosening
		}
		key := strings.Join([]string{
			c.Path, c.Area, c.Summary, c.Before, c.After,
			strconv.Itoa(c.BeforeBytes), strconv.Itoa(c.AfterBytes), strconv.FormatBool(c.Truncated),
			string(c.Effect), strconv.FormatBool(c.Egress),
		}, "\x00")
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, c)
	}
	sort.SliceStable(out, func(i, j int) bool {
		ri, rj := changeRank(out[i]), changeRank(out[j])
		if ri != rj {
			return ri < rj
		}
		if out[i].Path != out[j].Path {
			return out[i].Path < out[j].Path
		}
		if out[i].Area != out[j].Area {
			return out[i].Area < out[j].Area
		}
		if out[i].Summary != out[j].Summary {
			return out[i].Summary < out[j].Summary
		}
		if out[i].Before != out[j].Before {
			return out[i].Before < out[j].Before
		}
		if out[i].After != out[j].After {
			return out[i].After < out[j].After
		}
		if out[i].Effect != out[j].Effect {
			return out[i].Effect < out[j].Effect
		}
		return !out[i].Egress && out[j].Egress
	})
	diff := Diff{Version: Version, Changes: out, Effect: EffectNeutral}
	for _, c := range out {
		switch c.Effect {
		case EffectLoosening:
			diff.Counts.Loosening++
			diff.Effect = EffectLoosening
		case EffectTightening:
			diff.Counts.Tightening++
			if diff.Effect != EffectLoosening {
				diff.Effect = EffectTightening
			}
		default:
			diff.Counts.Neutral++
		}
		if c.Egress {
			diff.Egress = true
		}
	}
	return diff
}

func changeRank(c Change) int {
	switch {
	case c.Effect == EffectLoosening && c.Egress:
		return 0
	case c.Effect == EffectLoosening:
		return 1
	case c.Egress:
		return 2
	case c.Effect == EffectTightening:
		return 3
	default:
		return 4
	}
}

// change builds a bounded change record.
func change(path, area, summary, before, after string, effect Effect, egress bool) Change {
	return Change{
		Path: path, Area: area, Summary: summary,
		Before: before, After: after, Effect: effect, Egress: egress,
	}
}

func worstEffect(a, b Effect) Effect {
	if a == EffectLoosening || b == EffectLoosening {
		return EffectLoosening
	}
	if a == EffectTightening || b == EffectTightening {
		return EffectTightening
	}
	return EffectNeutral
}

func effectOfInt(oldV, newV int64, looserWhenGreater bool) Effect {
	if oldV == newV {
		return EffectNeutral
	}
	greater := newV > oldV
	if greater == looserWhenGreater {
		return EffectLoosening
	}
	return EffectTightening
}

// quoteStr renders an untrusted value as a defensive quoted plain-text
// string: control and lookalike non-ASCII characters are ASCII-escaped so
// direction controls and homograph hosts are visible, and HTML metacharacters
// are escaped so the value cannot be mistaken for markup.
func quoteStr(s string) string {
	q := strconv.QuoteToASCII(s)
	q = strings.ReplaceAll(q, "<", `\u003c`)
	q = strings.ReplaceAll(q, ">", `\u003e`)
	q = strings.ReplaceAll(q, "&", `\u0026`)
	return q
}

func intStr(n int64) string {
	return strconv.FormatInt(n, 10)
}

func boolStr(b bool) string {
	return strconv.FormatBool(b)
}

func listStr(items []string) string {
	if len(items) == 0 {
		return "[]"
	}
	var b strings.Builder
	b.WriteByte('[')
	for i, it := range items {
		if i > 0 {
			b.WriteString(", ")
		}
		b.WriteString(strconv.Quote(it))
	}
	b.WriteByte(']')
	return b.String()
}

// isDirectionalControl reports Unicode bidirectional control characters that
// can visually reorder surrounding text.
func isDirectionalControl(r rune) bool {
	return (r >= 0x202A && r <= 0x202E) || (r >= 0x2066 && r <= 0x2069) ||
		r == 0x200E || r == 0x200F || r == 0x061C
}

// sanitizePlain makes s valid UTF-8 with no raw control characters, keeping
// the text plain. Quoted values are already escaped; this is a final guard for
// paths and fixed summaries built from untrusted identifiers.
func sanitizePlain(s string) string {
	if !utf8.ValidString(s) {
		s = strings.ToValidUTF8(s, "\uFFFD")
	}
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || isDirectionalControl(r) {
			return '?'
		}
		return r
	}, s)
}

func bound(s string, max int) string {
	if len(s) <= max {
		return s
	}
	const suffix = "... (truncated)"
	cut := max - len(suffix)
	if cut < 0 {
		cut = 0
	}
	if cut > len(s) {
		cut = len(s)
	}
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	out := s[:cut] + suffix
	if len(out) > max {
		out = out[:max]
	}
	return out
}
