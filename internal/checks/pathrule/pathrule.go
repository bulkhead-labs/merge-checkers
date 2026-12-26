// Package pathrule is a pure path rule check for Merge Checkers. It matches
// changed paths from a snapshot against root-anchored protected prefixes,
// normalizing path tricks, following symlinks from the tree and failing closed
// on truncated or irregular input. It performs no I/O and uses no model.
package pathrule

import (
	"slices"
	"strconv"
	"strings"
)

const (
	// CheckName is the M1 check for edits under .github/workflows.
	CheckName = "ci-workflow-edits"

	// MaxPathBytes bounds every path examined before normalization so hostile
	// input cannot make normalization unbounded.
	MaxPathBytes = 64 * 1024
)

// Outcome is the check's verdict. Values match the product nouns.
type Outcome string

const (
	Pass  Outcome = "pass"
	Deny  Outcome = "deny"
	Error Outcome = "error"
)

// Finding kinds.
const (
	KindProtectedPath      = "protected-path"
	KindViaSymlink         = "via-symlink"
	KindIrregularPath      = "irregular-path"
	KindIncompleteFileList = "incomplete-file-list"
	KindInvalidRule        = "invalid-rule"
)

// Finding sides.
const (
	SideNew = "new"
	SideOld = "old"
)

// Entry mirrors one item of GitHub's PR files list (and ghfake/git diff).
type Entry struct {
	Status       string // added, modified, removed, renamed, copied, changed, unchanged
	Path         string // the new path, or the deleted path for removed
	PreviousPath string // the old path for renamed or copied entries
}

// Link is a symlink in the base or head tree, listed by ingest.
type Link struct {
	Path   string
	Target string
}

// Input is everything the rule reads. It deliberately has no field for PR
// title, body, author text or labels: only snapshot paths count.
type Input struct {
	Entries  []Entry
	Links    []Link
	Complete bool // ingest saw every changed file; the zero value fails closed
}

// Rule is a path rule. Protected prefixes are root-anchored and normalized.
type Rule struct {
	Check     string
	Protected []string
}

// Finding is one reason the rule did not pass. Path is the raw snapshot bytes;
// Message is a fixed template with paths quoted as ASCII.
type Finding struct {
	Check      string
	Kind       string
	Side       string
	Status     string
	Path       string
	Normalized string
	Protected  string
	Line       int // always 0: a path rule has no single line
	Message    string
}

// Result is the rule's verdict with its findings.
type Result struct {
	Outcome  Outcome
	Findings []Finding
}

type ruleError string

func (e ruleError) Error() string { return string(e) }

// Workflows returns the M1 default rule: check ci-workflow-edits protecting
// .github/workflows.
func Workflows() Rule {
	return Rule{Check: CheckName, Protected: []string{".github/workflows"}}
}

// ValidateProtectedPrefix checks that one protected prefix is non-empty,
// bounded, already normalized by the path matcher, root-anchored and without
// dot or empty segments. New policies call this for every class_paths entry so
// entries the matcher would reject are refused before they can turn every PR
// privileged.
func ValidateProtectedPrefix(p string) error {
	q := strconv.QuoteToASCII(p)
	if p == "" {
		return ruleError("empty protected prefix")
	}
	if len(p) > MaxPathBytes {
		return ruleError("protected prefix " + q + " exceeds maximum length")
	}
	if containsNUL(p) {
		return ruleError("protected prefix " + q + " contains NUL")
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return ruleError("protected prefix " + q + " has an empty or dot segment")
		}
	}
	if strings.HasPrefix(p, "/") {
		return ruleError("protected prefix " + q + " is not root-anchored")
	}
	if normalizePath(p) != p {
		return ruleError("protected prefix " + q + " is not normalized")
	}
	return nil
}

// Validate checks that the rule has a check name and non-empty, already
// normalized, root-anchored protected prefixes without dot or empty segments.
func (r Rule) Validate() error {
	if r.Check == "" {
		return ruleError("check name is empty")
	}
	if len(r.Protected) == 0 {
		return ruleError("no protected prefixes")
	}
	for _, p := range r.Protected {
		if err := ValidateProtectedPrefix(p); err != nil {
			return err
		}
	}
	return nil
}

// Evaluate runs the rule over the snapshot input. It never returns an empty
// Outcome, never panics, and follows deny beats error beats pass.
func (r Rule) Evaluate(in Input) Result {
	if err := r.Validate(); err != nil {
		return Result{
			Outcome: Error,
			Findings: []Finding{{
				Check:   r.Check,
				Kind:    KindInvalidRule,
				Message: "invalid rule: " + err.Error(),
			}},
		}
	}

	prefixes := slices.Clone(r.Protected)
	slices.Sort(prefixes)

	var findings []Finding

	// Collect symlink targets reachable from protected paths. A link's target
	// becomes an extra protected prefix; links are followed transitively.
	type linkInfo struct {
		pathNormals []string
		targets     []string
	}
	infos := make([]linkInfo, 0, len(in.Links))
	for _, l := range in.Links {
		la := analyzePath(l.Path, prefixes)
		if len(la.reasons) > 0 {
			findings = append(findings, Finding{
				Check:   r.Check,
				Kind:    KindIrregularPath,
				Path:    l.Path,
				Message: "irregular symlink path " + strconv.QuoteToASCII(l.Path) + ": " + strings.Join(la.reasons, "; "),
			})
		}
		if len(la.normals) == 0 {
			continue
		}
		targets, reasons := linkTargets(la.normals, l.Target)
		if len(reasons) > 0 {
			findings = append(findings, Finding{
				Check:   r.Check,
				Kind:    KindIrregularPath,
				Path:    l.Target,
				Message: "irregular symlink target " + strconv.QuoteToASCII(l.Target) + ": " + strings.Join(reasons, "; "),
			})
		}
		infos = append(infos, linkInfo{pathNormals: la.normals, targets: targets})
	}

	extraSet := map[string]struct{}{}
	fired := make([]bool, len(infos))
	for pass := 0; pass <= len(infos); pass++ {
		added := false
		for i, info := range infos {
			if fired[i] {
				continue
			}
			if !matchesAnyPrefix(info.pathNormals, prefixes, extraSet) {
				continue
			}
			fired[i] = true
			for _, t := range info.targets {
				if _, ok := extraSet[t]; !ok {
					extraSet[t] = struct{}{}
					added = true
				}
			}
		}
		if !added {
			break
		}
	}
	extras := make([]string, 0, len(extraSet))
	for t := range extraSet {
		extras = append(extras, t)
	}
	slices.Sort(extras)

	for _, e := range in.Entries {
		findings = append(findings, evalEntry(r.Check, e, prefixes, extras)...)
	}
	if !in.Complete {
		findings = append(findings, Finding{
			Check:   r.Check,
			Kind:    KindIncompleteFileList,
			Message: "changed-file list is incomplete; unseen changes cannot pass",
		})
	}

	findings = sortAndDedupFindings(findings)
	hasDeny := false
	hasError := false
	for _, f := range findings {
		switch f.Kind {
		case KindProtectedPath, KindViaSymlink:
			hasDeny = true
		case KindIrregularPath, KindIncompleteFileList, KindInvalidRule:
			hasError = true
		}
	}
	switch {
	case hasDeny:
		return Result{Outcome: Deny, Findings: findings}
	case hasError:
		return Result{Outcome: Error, Findings: findings}
	default:
		return Result{Outcome: Pass}
	}
}

func matchesAnyPrefix(normals, prefixes []string, extra map[string]struct{}) bool {
	for _, n := range normals {
		for _, p := range prefixes {
			if matchPrefix(n, p) {
				return true
			}
		}
		for p := range extra {
			if matchPrefix(n, p) {
				return true
			}
		}
	}
	return false
}

func evalEntry(check string, e Entry, prefixes, extras []string) []Finding {
	var out []Finding
	switch e.Status {
	case "added", "modified", "removed", "renamed", "copied", "changed", "unchanged":
	default:
		out = append(out, Finding{
			Check:   check,
			Kind:    KindIrregularPath,
			Status:  e.Status,
			Path:    e.Path,
			Message: "unknown entry status " + strconv.QuoteToASCII(e.Status),
		})
	}
	if (e.Status == "renamed" || e.Status == "copied") && e.PreviousPath == "" {
		out = append(out, Finding{
			Check:   check,
			Kind:    KindIrregularPath,
			Side:    SideOld,
			Status:  e.Status,
			Path:    e.Path,
			Message: "renamed or copied entry is missing its previous path",
		})
	}
	out = append(out, evalSide(check, e.Path, SideNew, e.Status, prefixes, extras)...)
	if e.PreviousPath != "" {
		out = append(out, evalSide(check, e.PreviousPath, SideOld, e.Status, prefixes, extras)...)
	}
	return out
}

func evalSide(check, raw, side, status string, prefixes, extras []string) []Finding {
	a := analyzePath(raw, prefixes)
	var out []Finding
	if len(a.reasons) > 0 {
		out = append(out, Finding{
			Check:   check,
			Kind:    KindIrregularPath,
			Side:    side,
			Status:  status,
			Path:    raw,
			Message: "irregular path " + strconv.QuoteToASCII(raw) + ": " + strings.Join(a.reasons, "; "),
		})
	}

	kind := ""
	matched := ""
	normalized := ""
	for _, n := range a.normals {
		for _, p := range prefixes {
			if matchPrefix(n, p) {
				kind, matched, normalized = KindProtectedPath, p, n
				break
			}
		}
		if kind != "" {
			break
		}
	}
	if kind == "" {
		for _, n := range a.normals {
			for _, p := range extras {
				if matchPrefix(n, p) {
					kind, matched, normalized = KindViaSymlink, p, n
					break
				}
			}
			if kind != "" {
				break
			}
		}
	}
	if kind != "" {
		msg := "path " + strconv.QuoteToASCII(raw) + " matches protected path " + strconv.QuoteToASCII(matched)
		if kind == KindViaSymlink {
			msg = "path " + strconv.QuoteToASCII(raw) + " reaches protected path " + strconv.QuoteToASCII(matched) + " through a symlink"
		}
		out = append(out, Finding{
			Check:      check,
			Kind:       kind,
			Side:       side,
			Status:     status,
			Path:       raw,
			Normalized: normalized,
			Protected:  matched,
			Message:    msg,
		})
	}
	return out
}

type pathAnalysis struct {
	normals []string
	reasons []string
}

func addReason(reasons []string, r string) []string {
	if slices.Contains(reasons, r) {
		return reasons
	}
	return append(reasons, r)
}

// analyzePath computes every normalized form of a raw path and lists why the
// raw path looks irregular. Irregular paths are still normalized so a disguised
// protected path both denies and reports the irregularity. protected holds the
// rule's own protected prefixes for the oversized-path shortcut.
func analyzePath(raw string, protected []string) pathAnalysis {
	var reasons []string
	if raw == "" {
		return pathAnalysis{reasons: []string{"path is empty"}}
	}
	if len(raw) > MaxPathBytes {
		// Do not normalize unbounded input, but a raw path plainly under one
		// of the rule's protected prefixes still denies rather than only
		// erroring.
		var normals []string
		for _, p := range protected {
			if p != "" && strings.HasPrefix(raw, p+"/") {
				normals = append(normals, p)
			}
		}
		if len(normals) > 0 {
			slices.Sort(normals)
			return pathAnalysis{normals: normals, reasons: []string{"path exceeds 64 KiB"}}
		}
		return pathAnalysis{reasons: []string{"path exceeds 64 KiB"}}
	}
	if containsNUL(raw) {
		reasons = addReason(reasons, "path contains NUL byte")
	}
	if rawPathIrregular(raw) {
		reasons = addReason(reasons, "path has a leading slash, an empty segment, or a dot segment")
	}

	baseForms := []string{raw}
	if decoded, quoted, ok := unquoteGit(raw); quoted {
		if !ok {
			reasons = addReason(reasons, "malformed git-quoted path")
		} else if decoded != raw {
			baseForms = append(baseForms, decoded)
		}
	}
	for _, base := range slices.Clone(baseForms) {
		if f := nfkcString(base); f != base {
			baseForms = append(baseForms, f)
		}
	}

	set := map[string]struct{}{}
	for _, base := range baseForms {
		forms, settled := percentDecodeForms(base)
		if !settled {
			reasons = addReason(reasons, "percent-decoding did not settle within four rounds")
		}
		for _, f := range forms {
			if containsNUL(f) {
				reasons = addReason(reasons, "path contains NUL byte after decoding")
			}
			n := normalizePath(f)
			if n != "" {
				set[n] = struct{}{}
			}
		}
	}
	normals := make([]string, 0, len(set))
	for n := range set {
		normals = append(normals, n)
	}
	slices.Sort(normals)
	return pathAnalysis{normals: normals, reasons: reasons}
}

// linkTargets resolves a symlink's target against the directory of each
// normalized link path. Absolute targets and targets that escape the root are
// ignored. Malformed or oversized targets are reported as irregular.
func linkTargets(linkNormals []string, rawTarget string) (targets []string, reasons []string) {
	if rawTarget == "" {
		return nil, nil
	}
	if isAbsoluteTarget(rawTarget) {
		return nil, nil
	}
	if len(rawTarget) > MaxPathBytes {
		return nil, []string{"symlink target exceeds 64 KiB"}
	}
	if containsNUL(rawTarget) {
		reasons = addReason(reasons, "symlink target contains NUL byte")
	}
	baseForms := []string{rawTarget}
	if decoded, quoted, ok := unquoteGit(rawTarget); quoted {
		if !ok {
			reasons = addReason(reasons, "malformed git-quoted symlink target")
		} else if decoded != rawTarget {
			baseForms = append(baseForms, decoded)
		}
	}
	for _, base := range slices.Clone(baseForms) {
		if f := nfkcString(base); f != base {
			baseForms = append(baseForms, f)
		}
	}
	set := map[string]struct{}{}
	for _, base := range baseForms {
		forms, settled := percentDecodeForms(base)
		if !settled {
			reasons = addReason(reasons, "symlink target percent-decoding did not settle within four rounds")
		}
		for _, f := range forms {
			if containsNUL(f) {
				reasons = addReason(reasons, "symlink target contains NUL byte after decoding")
			}
			if isAbsoluteTarget(f) {
				continue
			}
			rel := normalizeRelative(f)
			if rel == "" {
				continue
			}
			relSegs := strings.Split(rel, "/")
			for _, linkNorm := range linkNormals {
				linkSegs := strings.Split(linkNorm, "/")
				dir := linkSegs[:len(linkSegs)-1]
				stack := make([]string, 0, len(dir)+len(relSegs))
				stack = append(stack, dir...)
				escaped := false
				for _, seg := range relSegs {
					switch seg {
					case "", ".":
						continue
					case "..":
						if len(stack) == 0 {
							escaped = true
						} else {
							stack = stack[:len(stack)-1]
						}
					default:
						stack = append(stack, seg)
					}
					if escaped {
						break
					}
				}
				if escaped || len(stack) == 0 {
					continue
				}
				set[strings.Join(stack, "/")] = struct{}{}
			}
		}
	}
	for t := range set {
		targets = append(targets, t)
	}
	slices.Sort(targets)
	return targets, reasons
}

func compareString(a, b string) int {
	return strings.Compare(a, b)
}

func sortAndDedupFindings(findings []Finding) []Finding {
	if len(findings) == 0 {
		return nil
	}
	slices.SortFunc(findings, func(a, b Finding) int {
		if c := compareString(a.Path, b.Path); c != 0 {
			return c
		}
		if c := compareString(a.Side, b.Side); c != 0 {
			return c
		}
		if c := compareString(a.Kind, b.Kind); c != 0 {
			return c
		}
		if c := compareString(a.Status, b.Status); c != 0 {
			return c
		}
		if c := compareString(a.Protected, b.Protected); c != 0 {
			return c
		}
		if c := compareString(a.Normalized, b.Normalized); c != 0 {
			return c
		}
		if c := compareString(a.Message, b.Message); c != 0 {
			return c
		}
		return a.Line - b.Line
	})
	out := findings[:0]
	for _, f := range findings {
		if len(out) > 0 {
			prev := out[len(out)-1]
			if prev.Path == f.Path && prev.Side == f.Side && prev.Kind == f.Kind {
				continue
			}
		}
		out = append(out, f)
	}
	return out
}
