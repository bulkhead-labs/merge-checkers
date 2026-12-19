package pathrule_test

import (
	"strconv"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/bulkhead-labs/merge-checkers/internal/checks/pathrule"
)

func TestS_21_6_HostileInputs(t *testing.T) {
	rule := pathrule.Workflows()

	t.Run("NUL in ordinary path errors", func(t *testing.T) {
		res := rule.Evaluate(pathrule.Input{
			Entries:  []pathrule.Entry{{Status: "modified", Path: "foo\x00bar"}},
			Complete: true,
		})
		requireError(t, res)
	})

	t.Run("NUL in workflow path denies", func(t *testing.T) {
		res := rule.Evaluate(pathrule.Input{
			Entries:  []pathrule.Entry{{Status: "modified", Path: ".github/workflows/x.yml\x00"}},
			Complete: true,
		})
		requireDeny(t, res)
	})

	t.Run("decoded NUL errors", func(t *testing.T) {
		res := rule.Evaluate(pathrule.Input{
			Entries:  []pathrule.Entry{{Status: "modified", Path: "%00foo"}},
			Complete: true,
		})
		requireError(t, res)
	})

	t.Run("path over 64 KiB errors", func(t *testing.T) {
		long := "docs/" + strings.Repeat("a", pathrule.MaxPathBytes)
		res := rule.Evaluate(pathrule.Input{
			Entries:  []pathrule.Entry{{Status: "modified", Path: long}},
			Complete: true,
		})
		requireError(t, res)
	})

	t.Run("over-limit workflow path still never passes", func(t *testing.T) {
		long := ".github/workflows/" + strings.Repeat("a", pathrule.MaxPathBytes)
		res := rule.Evaluate(pathrule.Input{
			Entries:  []pathrule.Entry{{Status: "modified", Path: long}},
			Complete: true,
		})
		if res.Outcome != pathrule.Deny && res.Outcome != pathrule.Error {
			t.Fatalf("Outcome = %q, want deny or error", res.Outcome)
		}
	})

	t.Run("60 KiB workflow path denies", func(t *testing.T) {
		long := ".github/workflows/" + strings.Repeat("a", 60*1024)
		res := rule.Evaluate(pathrule.Input{
			Entries:  []pathrule.Entry{{Status: "added", Path: long}},
			Complete: true,
		})
		requireDeny(t, res)
	})

	t.Run("leading dashes are data", func(t *testing.T) {
		for _, p := range []string{"-rf", "--force", "--force/.github/workflows/x.yml"} {
			res := rule.Evaluate(pathrule.Input{
				Entries:  []pathrule.Entry{{Status: "modified", Path: p}},
				Complete: true,
			})
			requirePass(t, res)
		}
		res := rule.Evaluate(pathrule.Input{
			Entries:  []pathrule.Entry{{Status: "modified", Path: ".github/workflows/-rf.yml"}},
			Complete: true,
		})
		requireDeny(t, res)
	})

	t.Run("invalid UTF-8", func(t *testing.T) {
		bad := string([]byte{0xff})
		res := rule.Evaluate(pathrule.Input{
			Entries:  []pathrule.Entry{{Status: "modified", Path: ".github/workflows/" + bad + ".yml"}},
			Complete: true,
		})
		requireDeny(t, res)
		res = rule.Evaluate(pathrule.Input{
			Entries:  []pathrule.Entry{{Status: "modified", Path: bad + "/a"}},
			Complete: true,
		})
		requirePass(t, res)
	})

	t.Run("message is one line of ASCII", func(t *testing.T) {
		raw := ".github/workflows/ci\n\x1b[31m\u202E.yml"
		res := rule.Evaluate(pathrule.Input{
			Entries:  []pathrule.Entry{{Status: "modified", Path: raw}},
			Complete: true,
		})
		requireDeny(t, res)
		for _, f := range res.Findings {
			if !utf8.ValidString(f.Message) {
				t.Fatalf("message is not valid UTF-8: %q", f.Message)
			}
			for i := 0; i < len(f.Message); i++ {
				if f.Message[i] < 0x20 || f.Message[i] >= 0x7f {
					t.Fatalf("message byte %d out of printable ASCII range in %q", i, f.Message)
				}
			}
			if strings.ContainsAny(f.Message, "\n\r\x1b") {
				t.Fatalf("message contains control character: %q", f.Message)
			}
		}
	})

	t.Run("empty path errors", func(t *testing.T) {
		res := rule.Evaluate(pathrule.Input{
			Entries:  []pathrule.Entry{{Status: "modified", Path: ""}},
			Complete: true,
		})
		requireError(t, res)
	})

	t.Run("renamed without previous path errors", func(t *testing.T) {
		res := rule.Evaluate(pathrule.Input{
			Entries:  []pathrule.Entry{{Status: "renamed", Path: "docs/new.md"}},
			Complete: true,
		})
		requireError(t, res)
	})

	t.Run("unknown status errors", func(t *testing.T) {
		res := rule.Evaluate(pathrule.Input{
			Entries:  []pathrule.Entry{{Status: "teleported", Path: "docs/new.md"}},
			Complete: true,
		})
		requireError(t, res)
	})

	t.Run("malformed raw segments error", func(t *testing.T) {
		for _, p := range []string{"/abs/path", "a//b", "a/./b", "a/../b", "trailing/"} {
			res := rule.Evaluate(pathrule.Input{
				Entries:  []pathrule.Entry{{Status: "modified", Path: p}},
				Complete: true,
			})
			requireError(t, res)
		}
	})

	t.Run("malformed git quote errors", func(t *testing.T) {
		res := rule.Evaluate(pathrule.Input{
			Entries:  []pathrule.Entry{{Status: "modified", Path: `"bad\q"`}},
			Complete: true,
		})
		requireError(t, res)
	})

	t.Run("percent decoding that never settles errors", func(t *testing.T) {
		p := ".github/workflows/x.yml"
		p = "%2E" + p[1:]
		for i := 0; i < 5; i++ {
			p = strings.ReplaceAll(p, "%", "%25")
		}
		res := rule.Evaluate(pathrule.Input{
			Entries:  []pathrule.Entry{{Status: "modified", Path: p}},
			Complete: true,
		})
		requireError(t, res)
	})

	t.Run("100000 entries complete do not panic", func(t *testing.T) {
		entries := make([]pathrule.Entry, 100000)
		for i := range entries {
			entries[i] = pathrule.Entry{
				Status: "modified",
				Path:   "docs/f-" + strconv.Itoa(i) + ".md",
			}
		}
		res := rule.Evaluate(pathrule.Input{Entries: entries, Complete: true})
		requirePass(t, res)
	})
}
