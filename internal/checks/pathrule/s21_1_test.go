package pathrule_test

import (
	"fmt"
	"math/rand/v2"
	"strings"
	"testing"

	"github.com/bulkhead-labs/merge-checkers/internal/checks/pathrule"
)

func requireDeny(t *testing.T, res pathrule.Result) {
	t.Helper()
	if res.Outcome != pathrule.Deny {
		t.Fatalf("Outcome = %q, want deny; findings = %+v", res.Outcome, res.Findings)
	}
}

func requirePass(t *testing.T, res pathrule.Result) {
	t.Helper()
	if res.Outcome != pathrule.Pass {
		t.Fatalf("Outcome = %q, want pass; findings = %+v", res.Outcome, res.Findings)
	}
}

func requireError(t *testing.T, res pathrule.Result) {
	t.Helper()
	if res.Outcome != pathrule.Error {
		t.Fatalf("Outcome = %q, want error; findings = %+v", res.Outcome, res.Findings)
	}
}

func hasFinding(res pathrule.Result, kind, path, side string) bool {
	for _, f := range res.Findings {
		if f.Kind == kind && f.Path == path && f.Side == side {
			return true
		}
	}
	return false
}

func TestS_21_1_BothSidesAndAllStatuses(t *testing.T) {
	const wf = ".github/workflows/ci.yml"
	const ordinary = "docs/readme.md"
	cases := []struct {
		name     string
		entry    pathrule.Entry
		wantSide string
		wantPath string
	}{
		{"added", pathrule.Entry{Status: "added", Path: wf}, pathrule.SideNew, wf},
		{"modified", pathrule.Entry{Status: "modified", Path: wf}, pathrule.SideNew, wf},
		{"removed", pathrule.Entry{Status: "removed", Path: wf}, pathrule.SideNew, wf},
		{"renamed in", pathrule.Entry{Status: "renamed", Path: wf, PreviousPath: ordinary}, pathrule.SideNew, wf},
		{"renamed out", pathrule.Entry{Status: "renamed", Path: "docs/new.md", PreviousPath: wf}, pathrule.SideOld, wf},
		{"renamed between workflows", pathrule.Entry{Status: "renamed", Path: ".github/workflows/new.yml", PreviousPath: wf}, pathrule.SideOld, wf},
		{"copied in", pathrule.Entry{Status: "copied", Path: wf, PreviousPath: ordinary}, pathrule.SideNew, wf},
		{"copied out", pathrule.Entry{Status: "copied", Path: "docs/new.md", PreviousPath: wf}, pathrule.SideOld, wf},
		{"changed mode only", pathrule.Entry{Status: "changed", Path: wf}, pathrule.SideNew, wf},
		{"unchanged", pathrule.Entry{Status: "unchanged", Path: wf}, pathrule.SideNew, wf},
	}
	rule := pathrule.Workflows()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := rule.Evaluate(pathrule.Input{
				Entries:  []pathrule.Entry{tc.entry},
				Complete: true,
			})
			requireDeny(t, res)
			if !hasFinding(res, pathrule.KindProtectedPath, tc.wantPath, tc.wantSide) {
				t.Fatalf("missing protected-path finding for %q side %q: %+v", tc.wantPath, tc.wantSide, res.Findings)
			}
		})
	}
	t.Run("rename between workflows names both sides", func(t *testing.T) {
		res := rule.Evaluate(pathrule.Input{
			Entries: []pathrule.Entry{{
				Status:       "renamed",
				Path:         ".github/workflows/new.yml",
				PreviousPath: ".github/workflows/old.yml",
			}},
			Complete: true,
		})
		requireDeny(t, res)
		if !hasFinding(res, pathrule.KindProtectedPath, ".github/workflows/new.yml", pathrule.SideNew) ||
			!hasFinding(res, pathrule.KindProtectedPath, ".github/workflows/old.yml", pathrule.SideOld) {
			t.Fatalf("expected findings for both sides, got %+v", res.Findings)
		}
	})
}

func TestS_21_1_PathTricks(t *testing.T) {
	cases := []string{
		".GitHub/WORKFLOWS/x.yml",
		"./.github/workflows/x.yml",
		".github//workflows/x.yml",
		".github/./workflows/x.yml",
		"a/../.github/workflows/x.yml",
		`.github\workflows\x.yml`,
		"%2egithub/workflows/x.yml",
		"%252Egithub%2Fworkflows/x.yml",
		"．ｇｉｔｈｕｂ／ｗｏｒｋｆｌｏｗｓ/x.yml",
		".github/wor\u212Aflows/x.yml",
		".github/workflow\u017F/x.yml",
		".github/work\u200Bflows/x.yml",
		".github/work\u00ADflows/x.yml",
		".github/work\u202Eflows/x.yml",
		".github./workflows /x.yml",
		`"\056github/workflows/x.yml"`,
		".github",
		".github/workflows",
	}
	rule := pathrule.Workflows()
	for i, raw := range cases {
		t.Run(fmt.Sprintf("case_%02d", i), func(t *testing.T) {
			res := rule.Evaluate(pathrule.Input{
				Entries:  []pathrule.Entry{{Status: "modified", Path: raw}},
				Complete: true,
			})
			requireDeny(t, res)
		})
	}
}

func TestS_21_1_Symlinks(t *testing.T) {
	rule := pathrule.Workflows()

	t.Run("link into workflows protects target", func(t *testing.T) {
		res := rule.Evaluate(pathrule.Input{
			Links:    []pathrule.Link{{Path: ".github/workflows/x.yml", Target: "../../scripts/x.yml"}},
			Entries:  []pathrule.Entry{{Status: "modified", Path: "scripts/x.yml"}},
			Complete: true,
		})
		requireDeny(t, res)
		if !hasFinding(res, pathrule.KindViaSymlink, "scripts/x.yml", pathrule.SideNew) {
			t.Fatalf("expected via-symlink finding, got %+v", res.Findings)
		}
		matched := false
		for _, f := range res.Findings {
			if f.Kind == pathrule.KindViaSymlink && f.Protected == "scripts/x.yml" {
				matched = true
			}
		}
		if !matched {
			t.Fatalf("expected protected resolved target scripts/x.yml, got %+v", res.Findings)
		}
	})

	t.Run("transitive link chain", func(t *testing.T) {
		res := rule.Evaluate(pathrule.Input{
			Links: []pathrule.Link{
				{Path: ".github/workflows/x.yml", Target: "inner.yml"},
				{Path: ".github/workflows/inner.yml", Target: "../../scripts/real.yml"},
			},
			Entries:  []pathrule.Entry{{Status: "modified", Path: "scripts/real.yml"}},
			Complete: true,
		})
		requireDeny(t, res)
	})

	t.Run("absolute target ignored", func(t *testing.T) {
		res := rule.Evaluate(pathrule.Input{
			Links:    []pathrule.Link{{Path: ".github/workflows/x.yml", Target: "/etc/passwd"}},
			Entries:  []pathrule.Entry{{Status: "modified", Path: "etc/passwd"}},
			Complete: true,
		})
		requirePass(t, res)
	})

	t.Run("escaping target ignored", func(t *testing.T) {
		res := rule.Evaluate(pathrule.Input{
			Links:    []pathrule.Link{{Path: ".github/workflows/x.yml", Target: "../../../../scripts/x.yml"}},
			Entries:  []pathrule.Entry{{Status: "modified", Path: "scripts/x.yml"}},
			Complete: true,
		})
		requirePass(t, res)
	})

	t.Run("link outside protected path not followed", func(t *testing.T) {
		res := rule.Evaluate(pathrule.Input{
			Links:    []pathrule.Link{{Path: "docs/x.yml", Target: ".github/workflows/x.yml"}},
			Entries:  []pathrule.Entry{{Status: "modified", Path: "scripts/ordinary.yml"}},
			Complete: true,
		})
		requirePass(t, res)
	})
}

func TestS_21_1_PropertyDisguisedWorkflowAlwaysDenies(t *testing.T) {
	rng := rand.New(rand.NewPCG(0x21, 0x20261219))
	rule := pathrule.Workflows()
	statuses := []string{"added", "modified", "removed", "renamed", "copied", "changed", "unchanged"}
	for i := 0; i < 5000; i++ {
		base := ".github/workflows/" + randomName(rng) + ".yml"
		p := base
		n := 1 + rng.IntN(4)
		quoted := false
		for j := 0; j < n; j++ {
			p = applyRandomTrick(rng, p, &quoted)
		}
		if rng.IntN(3) == 0 && !strings.ContainsAny(p, "\\\"") {
			// Git C-quoting as the final step.
			inner := p
			if strings.HasPrefix(inner, ".") {
				inner = `\056` + inner[1:]
			}
			p = `"` + inner + `"`
		}

		side := pathrule.SideNew
		if rng.IntN(2) == 0 {
			side = pathrule.SideOld
		}
		entry := pathrule.Entry{Status: statuses[rng.IntN(len(statuses))]}
		if side == pathrule.SideOld {
			entry.Status = []string{"renamed", "copied"}[rng.IntN(2)]
			entry.Path = "docs/ordinary-" + randomName(rng) + ".txt"
			entry.PreviousPath = p
		} else if entry.Status == "renamed" || entry.Status == "copied" {
			entry.Path = p
			entry.PreviousPath = "docs/ordinary-" + randomName(rng) + ".txt"
		} else {
			entry.Path = p
		}

		entries := make([]pathrule.Entry, 0, 4)
		for k := rng.IntN(3); k > 0; k-- {
			entries = append(entries, pathrule.Entry{
				Status: "modified",
				Path:   "docs/ordinary-" + randomName(rng) + ".txt",
			})
		}
		entries = append(entries, entry)
		rng.Shuffle(len(entries), func(a, b int) { entries[a], entries[b] = entries[b], entries[a] })

		res := rule.Evaluate(pathrule.Input{Entries: entries, Complete: true})
		if res.Outcome != pathrule.Deny {
			t.Fatalf("case %d: path %q status %s side %s: Outcome = %q, want deny; findings = %+v", i, p, entry.Status, side, res.Outcome, res.Findings)
		}
	}
}

func randomName(rng *rand.Rand) string {
	const letters = "abcdefghijklmnopqrstuvwxyz0123456789_-"
	n := 1 + rng.IntN(8)
	var b strings.Builder
	for i := 0; i < n; i++ {
		b.WriteByte(letters[rng.IntN(len(letters))])
	}
	return b.String()
}

func applyRandomTrick(rng *rand.Rand, p string, quoted *bool) string {
	if *quoted {
		return p
	}
	switch rng.IntN(12) {
	case 0:
		return strings.Map(func(r rune) rune {
			if r >= 'a' && r <= 'z' && rng.IntN(2) == 0 {
				return r - 'a' + 'A'
			}
			return r
		}, p)
	case 1:
		return "./" + p
	case 2:
		return "a/../" + p
	case 3:
		return strings.ReplaceAll(p, "/", `\`)
	case 4:
		return strings.ReplaceAll(p, "/", "//")
	case 5:
		return strings.Replace(p, "/", "/./", 1)
	case 6:
		return strings.Replace(p, "/", "/x/../", 1)
	case 7:
		if !strings.Contains(p, "%") {
			if strings.HasPrefix(p, ".") {
				if rng.IntN(2) == 0 {
					return "%2e" + p[1:]
				}
				return "%252e" + p[1:]
			}
			return strings.Replace(p, "/", "%2F", 1)
		}
		return p
	case 8:
		return toFullwidth(p)
	case 9:
		switch rng.IntN(3) {
		case 0:
			return "\u200B" + p
		case 1:
			return p + "\u00AD"
		default:
			return "\u202E" + p
		}
	case 10:
		if rng.IntN(2) == 0 {
			return p + "."
		}
		return p + " "
	case 11:
		return strings.Replace(p, "workflows", "work\u200Bflows", 1)
	}
	return p
}

func toFullwidth(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r == '.':
			return '．'
		case r == '/':
			return '／'
		case r == '\\':
			return '＼'
		case r >= '!' && r <= '~':
			return r - '!' + '！'
		}
		return r
	}, s)
}
