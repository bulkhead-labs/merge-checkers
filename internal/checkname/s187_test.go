package checkname_test

import (
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/bulkhead-labs/merge-checkers/internal/checkname"
)

func TestS1878_ContextForEncoding(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"main", "merge-checkers/main"},
		{"Main", "merge-checkers/%4dain"},
		{"release/v1.2_x-y", "merge-checkers/release/v1.2_x-y"},
		{"%4dain", "merge-checkers/%254dain"},
		{"feature/ümlaut", "merge-checkers/feature/%c3%bcmlaut"},
		{"a b", "merge-checkers/a%20b"},
	}
	for _, tc := range cases {
		if got := checkname.ContextFor(tc.in); got != tc.want {
			t.Errorf("ContextFor(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
	if got := checkname.ContextFor(""); got != "" {
		t.Errorf("ContextFor(empty) = %q, want empty refusal", got)
	}
	if got := checkname.ContextFor("a\x00b"); got != "" {
		t.Errorf("ContextFor(control) = %q, want empty refusal", got)
	}
	if got := checkname.ContextFor(string([]byte{0xff})); got != "" {
		t.Errorf("ContextFor(invalid UTF-8) = %q, want empty refusal", got)
	}
	if got := checkname.ContextFor("Main"); got == checkname.ContextFor("main") {
		t.Errorf("Main and main collide: %q", got)
	}
	if got := checkname.ContextFor("%4dain"); got == checkname.ContextFor("Main") {
		t.Errorf("literal percent encoding collides with Main: %q", got)
	}
	// A name exactly at the limit is accepted; one byte over is refused.
	prefix := checkname.Prefix + "/"
	fit := strings.Repeat("a", checkname.MaxLen-len(prefix))
	if got := checkname.ContextFor(fit); len(got) != checkname.MaxLen {
		t.Errorf("boundary ContextFor len = %d (got %q), want %d", len(got), got, checkname.MaxLen)
	}
	over := fit + "a"
	if got := checkname.ContextFor(over); got != "" {
		t.Errorf("over-long ContextFor = %q, want empty refusal", got)
	}
	// A short branch can exceed the limit after percent-encoding.
	if got := checkname.ContextFor(strings.Repeat("A", 30)); got != "" {
		t.Errorf("encoded over-long ContextFor = %q, want empty refusal", got)
	}
}

func FuzzContextForCollisions(f *testing.F) {
	for _, s := range []string{"main", "Main", "%4dain", "release/v1", "release/v2", "a b", "ümlaut", "", "a/b/c"} {
		f.Add(s, s)
	}
	f.Fuzz(func(t *testing.T, a, b string) {
		ca := checkname.ContextFor(a)
		cb := checkname.ContextFor(b)
		if ca != "" && !strings.HasPrefix(ca, checkname.Prefix+"/") {
			t.Fatalf("ContextFor(%q) = %q lacks prefix", a, ca)
		}
		if ca != "" && len(ca) > checkname.MaxLen {
			t.Fatalf("ContextFor(%q) is %d bytes, over %d", a, len(ca), checkname.MaxLen)
		}
		if ca != "" && !utf8.ValidString(ca) {
			t.Fatalf("ContextFor(%q) returned invalid UTF-8", a)
		}
		if ca != checkname.Prefix && ca != "" && ca == checkname.Prefix {
			t.Fatalf("plain check name returned for %q", a)
		}
		if a != b && ca != "" && ca == cb {
			t.Fatalf("collision: ContextFor(%q) == ContextFor(%q) == %q", a, b, ca)
		}
	})
}
