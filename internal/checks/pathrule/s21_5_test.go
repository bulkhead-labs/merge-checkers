package pathrule_test

import (
	"go/parser"
	"go/token"
	"math/rand/v2"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/bulkhead-labs/merge-checkers/internal/checks/pathrule"
)

func TestS_21_5_PureNoIO(t *testing.T) {
	allowed := map[string]bool{
		"strings":      true,
		"unicode":      true,
		"unicode/utf8": true,
		"strconv":      true,
		"slices":       true,
		"sort":         true,
	}
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatalf("read package dir: %v", err)
	}
	fset := token.NewFileSet()
	found := 0
	for _, ent := range entries {
		name := ent.Name()
		if ent.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		found++
		file, err := parser.ParseFile(fset, filepath.Join(".", name), nil, parser.ImportsOnly)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		for _, imp := range file.Imports {
			p, err := strconv.Unquote(imp.Path.Value)
			if err != nil {
				t.Fatalf("%s: bad import path %s: %v", name, imp.Path.Value, err)
			}
			if allowed[p] || strings.HasPrefix(p, "golang.org/x/text/") {
				continue
			}
			t.Errorf("%s imports %q, which is outside the pure allowlist", name, p)
		}
	}
	if found == 0 {
		t.Fatal("no non-test Go files found")
	}
}

func TestS_21_5_Deterministic(t *testing.T) {
	rule := pathrule.Workflows()
	in := pathrule.Input{
		Entries: []pathrule.Entry{
			{Status: "modified", Path: "docs/a.md"},
			{Status: "renamed", Path: ".github/workflows/new.yml", PreviousPath: ".github/workflows/old.yml"},
			{Status: "modified", Path: "%252egithub/workflows/x.yml"},
		},
		Links:    []pathrule.Link{{Path: ".github/workflows/x.yml", Target: "../../scripts/x.yml"}},
		Complete: true,
	}
	first := rule.Evaluate(in)
	second := rule.Evaluate(in)
	if !reflect.DeepEqual(first, second) {
		t.Fatalf("Evaluate not deterministic:\nfirst  = %+v\nsecond = %+v", first, second)
	}
}

func TestS_21_5_FindingIdentifiesPath(t *testing.T) {
	rule := pathrule.Workflows()
	res := rule.Evaluate(pathrule.Input{
		Entries: []pathrule.Entry{{
			Status: "modified",
			Path:   ".github/workflows/ci.yml",
		}},
		Complete: true,
	})
	requireDeny(t, res)
	if len(res.Findings) != 1 {
		t.Fatalf("expected one finding, got %+v", res.Findings)
	}
	f := res.Findings[0]
	if f.Check != pathrule.CheckName || f.Kind != pathrule.KindProtectedPath ||
		f.Side != pathrule.SideNew || f.Status != "modified" ||
		f.Path != ".github/workflows/ci.yml" ||
		f.Normalized != ".github/workflows/ci.yml" ||
		f.Protected != ".github/workflows" || f.Line != 0 || f.Message == "" {
		t.Fatalf("unexpected finding: %+v", f)
	}

	raw := "docs/\u200Bhidden\x00.md"
	res = rule.Evaluate(pathrule.Input{
		Entries:  []pathrule.Entry{{Status: "modified", Path: raw}},
		Complete: true,
	})
	requireError(t, res)
	found := false
	for _, f := range res.Findings {
		if f.Kind == pathrule.KindIrregularPath && f.Path == raw && f.Side == pathrule.SideNew && f.Status == "modified" {
			found = true
			if f.Line != 0 || f.Check != pathrule.CheckName || f.Message == "" {
				t.Fatalf("unexpected irregular finding: %+v", f)
			}
		}
	}
	if !found {
		t.Fatalf("missing irregular finding for raw path: %+v", res.Findings)
	}
}

var propertyPaths = []string{
	"docs/a.md",
	"README.md",
	".github/CODEOWNERS",
	".github/workflows/ci.yml",
	".GitHub/WORKFLOWS/x.yml",
	"./.github/workflows/x.yml",
	".github//workflows/x.yml",
	"a/../.github/workflows/x.yml",
	`.github\workflows\x.yml`,
	"%252egithub/workflows/x.yml",
	".github/work\u200Bflows/x.yml",
	"sub/.github/workflows/x.yml",
	"--force/.github/workflows/x.yml",
	"docs/\u202Eevil.md",
	"bad\x00path",
	"",
	"/leading/slash",
	"a/./b",
	"level1/%25252525252Egithub/workflows/x.yml",
}

var propertyStatuses = []string{"added", "modified", "removed", "renamed", "copied", "changed", "unchanged", "bogus", ""}

func randomEntry(rng *rand.Rand) pathrule.Entry {
	status := propertyStatuses[rng.IntN(len(propertyStatuses))]
	e := pathrule.Entry{
		Status: status,
		Path:   propertyPaths[rng.IntN(len(propertyPaths))],
	}
	if rng.IntN(2) == 0 {
		e.PreviousPath = propertyPaths[rng.IntN(len(propertyPaths))]
	}
	return e
}

func randomEntries(rng *rand.Rand, max int) []pathrule.Entry {
	n := rng.IntN(max + 1)
	entries := make([]pathrule.Entry, n)
	for i := range entries {
		entries[i] = randomEntry(rng)
	}
	return entries
}

func randomLinks(rng *rand.Rand) []pathrule.Link {
	if rng.IntN(3) != 0 {
		return nil
	}
	n := 1 + rng.IntN(2)
	links := make([]pathrule.Link, n)
	targets := []string{
		"../../scripts/x.yml",
		"/etc/passwd",
		"../../../outside.yml",
		"inner.yml",
		"../workflows/x.yml",
	}
	for i := range links {
		links[i] = pathrule.Link{
			Path:   propertyPaths[rng.IntN(len(propertyPaths))],
			Target: targets[rng.IntN(len(targets))],
		}
	}
	return links
}

func TestS_21_5_PropertyPermutationInvariant(t *testing.T) {
	rng := rand.New(rand.NewPCG(0x21, 0x51))
	rule := pathrule.Workflows()
	for i := 0; i < 300; i++ {
		in := pathrule.Input{
			Entries:  randomEntries(rng, 5),
			Links:    randomLinks(rng),
			Complete: rng.IntN(2) == 0,
		}
		want := rule.Evaluate(in)
		for j := 0; j < 10; j++ {
			perm := pathrule.Input{
				Entries:  append([]pathrule.Entry(nil), in.Entries...),
				Links:    append([]pathrule.Link(nil), in.Links...),
				Complete: in.Complete,
			}
			rng.Shuffle(len(perm.Entries), func(a, b int) {
				perm.Entries[a], perm.Entries[b] = perm.Entries[b], perm.Entries[a]
			})
			got := rule.Evaluate(perm)
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("case %d perm %d: result changed on permutation:\nwant = %+v\ngot  = %+v\ninput = %+v", i, j, want, got, perm)
			}
		}
	}
}

func TestS_21_5_PropertyAddingEntriesMonotone(t *testing.T) {
	rng := rand.New(rand.NewPCG(0x21, 0x52))
	rule := pathrule.Workflows()
	for i := 0; i < 500; i++ {
		base := pathrule.Input{
			Entries:  randomEntries(rng, 4),
			Links:    randomLinks(rng),
			Complete: rng.IntN(2) == 0,
		}
		baseRes := rule.Evaluate(base)
		if baseRes.Outcome == "" {
			t.Fatalf("case %d: empty outcome", i)
		}
		extra := randomEntry(rng)
		added := pathrule.Input{
			Entries:  append(append([]pathrule.Entry(nil), base.Entries...), extra),
			Links:    base.Links,
			Complete: base.Complete,
		}
		addedRes := rule.Evaluate(added)
		switch baseRes.Outcome {
		case pathrule.Deny:
			if addedRes.Outcome != pathrule.Deny {
				t.Fatalf("case %d: deny became %q after adding %+v", i, addedRes.Outcome, extra)
			}
		case pathrule.Error:
			if addedRes.Outcome == pathrule.Pass || addedRes.Outcome == "" {
				t.Fatalf("case %d: error became %q after adding %+v", i, addedRes.Outcome, extra)
			}
		}
	}
}

func TestS_21_5_PropertyDuplicateEntryNoNewFindings(t *testing.T) {
	rng := rand.New(rand.NewPCG(0x21, 0x53))
	rule := pathrule.Workflows()
	for i := 0; i < 300; i++ {
		entries := randomEntries(rng, 5)
		if len(entries) == 0 {
			entries = append(entries, randomEntry(rng))
		}
		in := pathrule.Input{
			Entries:  entries,
			Links:    randomLinks(rng),
			Complete: rng.IntN(2) == 0,
		}
		want := rule.Evaluate(in)
		dup := pathrule.Input{
			Entries:  append(append([]pathrule.Entry(nil), in.Entries...), entries[rng.IntN(len(entries))]),
			Links:    in.Links,
			Complete: in.Complete,
		}
		got := rule.Evaluate(dup)
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("case %d: duplicating an entry changed result:\nwant = %+v\ngot  = %+v", i, want, got)
		}
	}
}

func TestS_21_5_PropertyFindingShape(t *testing.T) {
	rng := rand.New(rand.NewPCG(0x21, 0x54))
	rule := pathrule.Workflows()
	for i := 0; i < 500; i++ {
		in := pathrule.Input{
			Entries:  randomEntries(rng, 5),
			Links:    randomLinks(rng),
			Complete: rng.IntN(2) == 0,
		}
		res := rule.Evaluate(in)
		switch res.Outcome {
		case pathrule.Pass, pathrule.Deny, pathrule.Error:
		default:
			t.Fatalf("case %d: invalid Outcome %q", i, res.Outcome)
		}
		if res.Outcome == pathrule.Pass && len(res.Findings) != 0 {
			t.Fatalf("case %d: pass with findings %+v", i, res.Findings)
		}
		if res.Outcome != pathrule.Pass && len(res.Findings) == 0 {
			t.Fatalf("case %d: %s with no findings", i, res.Outcome)
		}
		for _, f := range res.Findings {
			if f.Check != pathrule.CheckName || f.Kind == "" || f.Line != 0 || f.Message == "" {
				t.Fatalf("case %d: malformed finding %+v", i, f)
			}
			if (f.Kind == pathrule.KindProtectedPath || f.Kind == pathrule.KindViaSymlink) &&
				(f.Path == "" || f.Normalized == "" || f.Protected == "") {
				t.Fatalf("case %d: protected finding missing path/normalized/protected: %+v", i, f)
			}
			for b := 0; b < len(f.Message); b++ {
				if f.Message[b] < 0x20 || f.Message[b] > 0x7e {
					t.Fatalf("case %d: finding message is not one line of ASCII: %q", i, f.Message)
				}
			}
		}
	}
}
