package pathrule

import "testing"

func TestSegmentKeyMatchesNormalization(t *testing.T) {
	cases := []string{
		".GitHub",
		"workflows",
		"workflows.",
		"workflows ",
		".github\u200b",
		"ﬁle",
		"back\\slash",
	}
	for _, c := range cases {
		if got, want := SegmentKey(c), normalizePath(c); got != want {
			t.Errorf("SegmentKey(%q) = %q, want normalizePath %q", c, got, want)
		}
	}
	if SegmentKey(".GitHub") != ".github" {
		t.Errorf("SegmentKey(.GitHub) = %q, want .github", SegmentKey(".GitHub"))
	}
}
