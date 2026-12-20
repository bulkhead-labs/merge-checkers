package pathrule

import (
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/cases"
	"golang.org/x/text/unicode/norm"
)

var foldCaser = cases.Fold()

func nfkcString(s string) string {
	return norm.NFKC.String(s)
}

// hexVal returns the value of an ASCII hex digit.
func hexVal(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	}
	return 0, false
}

// percentDecode decodes valid %HH sequences once, leaving malformed escapes
// and all other bytes untouched.
func percentDecode(s string) string {
	if !strings.Contains(s, "%") {
		return s
	}
	out := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) {
			hi, okHi := hexVal(s[i+1])
			lo, okLo := hexVal(s[i+2])
			if okHi && okLo {
				out = append(out, hi<<4|lo)
				i += 2
				continue
			}
		}
		out = append(out, s[i])
	}
	return string(out)
}

// percentDecodeForms decodes repeatedly until it stops changing, at most four
// rounds. Every intermediate form is returned. settled is false when a fifth
// round would still change the value.
func percentDecodeForms(raw string) (forms []string, settled bool) {
	cur := raw
	forms = append(forms, cur)
	for round := 0; round < 4; round++ {
		next := percentDecode(cur)
		if next == cur {
			return forms, true
		}
		cur = next
		forms = append(forms, cur)
	}
	if percentDecode(cur) != cur {
		return forms, false
	}
	return forms, true
}

// unquoteGit parses a git core.quotePath C-quoted string. quoted reports
// whether raw was a quoted string; ok is false when it started and ended with
// a quote but the escapes were malformed.
func unquoteGit(raw string) (decoded string, quoted, ok bool) {
	if len(raw) < 2 || raw[0] != '"' || raw[len(raw)-1] != '"' {
		return "", false, false
	}
	inner := raw[1 : len(raw)-1]
	out := make([]byte, 0, len(inner))
	for i := 0; i < len(inner); i++ {
		c := inner[i]
		if c != '\\' {
			out = append(out, c)
			continue
		}
		i++
		if i >= len(inner) {
			return "", true, false
		}
		switch inner[i] {
		case 'a':
			out = append(out, 0x07)
		case 'b':
			out = append(out, 0x08)
		case 'f':
			out = append(out, 0x0c)
		case 'n':
			out = append(out, 0x0a)
		case 'r':
			out = append(out, 0x0d)
		case 't':
			out = append(out, 0x09)
		case 'v':
			out = append(out, 0x0b)
		case '\\':
			out = append(out, '\\')
		case '"':
			out = append(out, '"')
		default:
			if inner[i] >= '0' && inner[i] <= '7' {
				val := 0
				n := 0
				for n < 3 && i < len(inner) && inner[i] >= '0' && inner[i] <= '7' {
					val = val*8 + int(inner[i]-'0')
					i++
					n++
				}
				i-- // the outer loop advances past the octal digits
				out = append(out, byte(val))
			} else {
				return "", true, false
			}
		}
	}
	return string(out), true, true
}

func isSlashLike(r rune) bool {
	switch r {
	case '\\', '/', 0xFF0F, 0x2215, 0x2044, 0x29F8, 0xFE68, 0xFF3C:
		return true
	}
	return false
}

// replaceSlashes turns backslashes and slash look-alikes into '/', preserving
// invalid UTF-8 bytes.
func replaceSlashes(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for len(s) > 0 {
		r, size := utf8.DecodeRuneInString(s)
		if r == utf8.RuneError && size == 1 {
			b.WriteByte(s[0])
			s = s[1:]
			continue
		}
		if isSlashLike(r) {
			b.WriteByte('/')
		} else {
			b.WriteRune(r)
		}
		s = s[size:]
	}
	return b.String()
}

func isIgnorable(r rune) bool {
	if unicode.IsControl(r) {
		return true
	}
	if unicode.Is(unicode.Cf, r) {
		return true
	}
	switch {
	case r == 0x00AD, r == 0x034F, r == 0x115F, r == 0x1160, r == 0x17B4, r == 0x17B5,
		r == 0x3164, r == 0xFFA0:
		return true
	case r >= 0x180B && r <= 0x180F:
		return true
	case r >= 0xFE00 && r <= 0xFE0F:
		return true
	case r >= 0xFFF0 && r <= 0xFFF8:
		return true
	case r >= 0x1BCA0 && r <= 0x1BCA3:
		return true
	case r >= 0x1D173 && r <= 0x1D17A:
		return true
	case r >= 0xE0000 && r <= 0xE0FFF:
		return true
	}
	return false
}

func removeIgnorables(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for len(s) > 0 {
		r, size := utf8.DecodeRuneInString(s)
		if r == utf8.RuneError && size == 1 {
			b.WriteByte(s[0])
			s = s[1:]
			continue
		}
		if !isIgnorable(r) {
			b.WriteRune(r)
		}
		s = s[size:]
	}
	return b.String()
}

// trimWinSegment strips Windows-style trailing dots and spaces from a path
// segment while leaving the dot segments "." and ".." intact.
func trimWinSegment(seg string) string {
	if seg == "." || seg == ".." {
		return seg
	}
	t := strings.TrimRight(seg, " ")
	if t == "." || t == ".." {
		return t
	}
	return strings.TrimRight(t, ". ")
}

// cleanForm applies the shared normalization pipeline up to segments without
// resolving dot segments.
func cleanForm(s string) []string {
	s = replaceSlashes(s)
	s = norm.NFKC.String(s)
	s = replaceSlashes(s)
	s = foldCaser.String(s)
	s = removeIgnorables(s)
	segs := strings.Split(s, "/")
	for i, seg := range segs {
		segs[i] = trimWinSegment(seg)
	}
	return segs
}

// normalizePath returns the folded, root-anchored form used for matching.
func normalizePath(s string) string {
	segs := cleanForm(s)
	stack := make([]string, 0, len(segs))
	for _, seg := range segs {
		switch seg {
		case "", ".":
			continue
		case "..":
			if len(stack) > 0 {
				stack = stack[:len(stack)-1]
			}
			continue
		}
		stack = append(stack, seg)
	}
	return strings.Join(stack, "/")
}

// normalizeRelative folds a path but keeps leading ".." segments so a symlink
// target can be resolved against its link's directory and escape detected.
func normalizeRelative(s string) string {
	segs := cleanForm(s)
	out := make([]string, 0, len(segs))
	for _, seg := range segs {
		if seg == "" || seg == "." {
			continue
		}
		out = append(out, seg)
	}
	return strings.Join(out, "/")
}

func isAbsoluteTarget(s string) bool {
	if s == "" {
		return false
	}
	r, _ := utf8.DecodeRuneInString(s)
	if isSlashLike(r) {
		return true
	}
	if len(s) >= 3 {
		c0 := s[0]
		if (c0 >= 'a' && c0 <= 'z') || (c0 >= 'A' && c0 <= 'Z') {
			if s[1] == ':' && (s[2] == '/' || s[2] == '\\') {
				return true
			}
		}
	}
	return false
}

// matchPrefix reports whether normalized path p matches root-anchored
// protected prefix P: under it, equal to it, or an ancestor of it.
func matchPrefix(p, prefix string) bool {
	if p == "" || prefix == "" {
		return false
	}
	return p == prefix ||
		strings.HasPrefix(p, prefix+"/") ||
		strings.HasPrefix(prefix, p+"/")
}

func containsNUL(s string) bool {
	return strings.IndexByte(s, 0) >= 0
}

func rawPathIrregular(raw string) bool {
	if raw == "" {
		return true
	}
	if strings.HasPrefix(raw, "/") {
		return true
	}
	for _, seg := range strings.Split(raw, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return true
		}
	}
	return false
}

// SegmentKey returns the single-component key used to match a tree entry name
// against a protected prefix component using the rule's own normalization.
// It is exported so ingest over-matches look-alike directories the same way
// the rule does instead of copying the normalization pipeline.
func SegmentKey(seg string) string {
	return normalizePath(seg)
}
