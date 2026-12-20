package jcs

import (
	"bytes"
	"strings"
	"testing"
)

func TestMarshalObjectSortsByUTF16(t *testing.T) {
	input := `{
		"\u20ac": "Euro Sign",
		"\r": "Carriage Return",
		"\ufb33": "Hebrew Letter Dalet With Dagesh",
		"1": "One",
		"\ud83d\ude00": "Emoji: Grinning Face",
		"\u0080": "Control",
		"\u00f6": "Latin Small Letter O With Diaeresis"
	}`
	want := "{\"\\r\":\"Carriage Return\",\"1\":\"One\",\"\u0080\":\"Control\",\"\u00f6\":\"Latin Small Letter O With Diaeresis\",\"\u20ac\":\"Euro Sign\",\"\U0001f600\":\"Emoji: Grinning Face\",\"\ufb33\":\"Hebrew Letter Dalet With Dagesh\"}"
	got, err := Canonicalize([]byte(input))
	if err != nil {
		t.Fatalf("Canonicalize: %v", err)
	}
	if string(got) != want {
		t.Errorf("canonical JSON:\n got %s\nwant %s", got, want)
	}
}

func TestMarshalStringsEscapes(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{`"\u0000\u001f\b\f\n\r\t\"\\\/\u007f"`, "\"\\u0000\\u001f\\b\\f\\n\\r\\t\\\"\\\\/\x7f\""},
		{`"é€😀"`, `"é€😀"`},
		{`"plain"`, `"plain"`},
		{`"<>&"`, `"<>&"`},
	}
	for _, tc := range cases {
		got, err := Canonicalize([]byte(tc.in))
		if err != nil {
			t.Fatalf("Canonicalize(%s): %v", tc.in, err)
		}
		if string(got) != tc.want {
			t.Errorf("Canonicalize(%s) = %s, want %s", tc.in, got, tc.want)
		}
	}
}

func TestMarshalScalarsAndArrays(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{`null`, `null`},
		{`true`, `true`},
		{`false`, `false`},
		{`0`, `0`},
		{`-0`, `0`},
		{`42`, `42`},
		{`-42`, `-42`},
		{`9007199254740992`, `9007199254740992`},
		{`-9007199254740992`, `-9007199254740992`},
		{`[ 3, {"b": 1, "a": 2}, [true, null] ]`, `[3,{"a":2,"b":1},[true,null]]`},
		{`{ "z": {"y": [], "x": {}}, "a": [] }`, `{"a":[],"z":{"x":{},"y":[]}}`},
		{`{"": 0}`, `{"":0}`},
	}
	for _, tc := range cases {
		got, err := Canonicalize([]byte(tc.in))
		if err != nil {
			t.Fatalf("Canonicalize(%s): %v", tc.in, err)
		}
		if string(got) != tc.want {
			t.Errorf("Canonicalize(%s) = %s, want %s", tc.in, got, tc.want)
		}
	}
}

func TestMarshalStructUsesTags(t *testing.T) {
	type doc struct {
		Zeta  int               `json:"zeta"`
		Alpha string            `json:"alpha"`
		Map   map[string]string `json:"map"`
		Skip  string            `json:"-"`
	}
	got, err := Marshal(doc{Zeta: 2, Alpha: "x", Map: map[string]string{"b": "2", "a": "1"}, Skip: "no"})
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	want := `{"alpha":"x","map":{"a":"1","b":"2"},"zeta":2}`
	if string(got) != want {
		t.Errorf("Marshal = %s, want %s", got, want)
	}
}

func TestMarshalRejectsFloats(t *testing.T) {
	for _, in := range []string{`1.0`, `1.5`, `-0.0`, `1e2`, `1E2`, `0e0`, `3.14159`} {
		if got, err := Canonicalize([]byte(in)); err == nil {
			t.Errorf("Canonicalize(%s) = %s, want error", in, got)
		}
	}
	if got, err := Marshal(struct{ V float64 }{V: 1}); err == nil {
		t.Errorf("Marshal(float) = %s, want error", got)
	}
}

func TestMarshalRejectsOutOfRangeIntegers(t *testing.T) {
	for _, in := range []string{
		`9007199254740993`,
		`-9007199254740993`,
		`18446744073709551616`,
		`999999999999999999999999999999999999`,
	} {
		if got, err := Canonicalize([]byte(in)); err == nil {
			t.Errorf("Canonicalize(%s) = %s, want error", in, got)
		}
	}
}

func TestMarshalRejectsInvalidUTF8(t *testing.T) {
	invalid := []string{"alice\xff", "alice\xfe", "\xc3", "\xed\xa0\x80"}
	for _, s := range invalid {
		if got, err := Marshal(struct {
			S string `json:"s"`
		}{S: s}); err == nil {
			t.Errorf("Marshal(string %q) = %s, want error", s, got)
		}
		if got, err := Marshal(map[string]string{s: "v"}); err == nil {
			t.Errorf("Marshal(map key %q) = %s, want error", s, got)
		}
		if got, err := Marshal(map[string]string{"k": s}); err == nil {
			t.Errorf("Marshal(map value %q) = %s, want error", s, got)
		}
		if got, err := Canonicalize([]byte("{\"a\":\"" + s + "\"}")); err == nil {
			t.Errorf("Canonicalize(raw %q) = %s, want error", s, got)
		}
	}
	// The real replacement character is valid UTF-8 and distinct from invalid
	// byte sequences, which are rejected instead of hashing the same.
	got, err := Marshal(struct {
		S string `json:"s"`
	}{S: "alice\ufffd"})
	if err != nil {
		t.Fatalf("Marshal(U+FFFD): %v", err)
	}
	if string(got) != `{"s":"alice`+"\ufffd"+`"}` {
		t.Errorf("Marshal(U+FFFD) = %s", got)
	}
	// Skipped fields and raw bytes are not JSON strings and stay accepted.
	if _, err := Marshal(struct {
		S []byte `json:"s"`
		X string `json:"-"`
	}{S: []byte{0xff}, X: "\xff"}); err != nil {
		t.Errorf("Marshal with skipped/bytes: %v", err)
	}
}

func TestMarshalRejectsBadJSON(t *testing.T) {
	for _, in := range []string{``, ` `, `{`, `{} {}`, `[1,]`, `{"a":1} trailing`, `NaN`} {
		if got, err := Canonicalize([]byte(in)); err == nil {
			t.Errorf("Canonicalize(%q) = %s, want error", in, got)
		}
	}
}

func TestCanonicalizeRejectsLoneSurrogates(t *testing.T) {
	for _, in := range []string{
		`{"x":"\ud800"}`,
		`{"x":"\udc00"}`,
		`{"x":"\ud800x"}`,
		`{"\ud800":1}`,
		`{"x":"\ud800\ud800"}`,
	} {
		if got, err := Canonicalize([]byte(in)); err == nil {
			t.Errorf("Canonicalize(%s) = %s, want error", in, got)
		}
	}
	got, err := Canonicalize([]byte(`{"x":"\ud83d\ude00"}`))
	if err != nil {
		t.Fatalf("Canonicalize(valid surrogate pair): %v", err)
	}
	if string(got) != "{\"x\":\"\U0001f600\"}" {
		t.Errorf("Canonicalize(valid surrogate pair) = %s", got)
	}
}

func TestMarshalNoTrailingNewlineOrWhitespace(t *testing.T) {
	got, err := Canonicalize([]byte(" { \"b\" : 2 , \"a\" : 1 } \n"))
	if err != nil {
		t.Fatalf("Canonicalize: %v", err)
	}
	if bytes.ContainsAny(got, " \n\t\r") {
		t.Errorf("canonical JSON contains whitespace: %q", got)
	}
	if strings.HasSuffix(string(got), "\n") {
		t.Errorf("canonical JSON has a trailing newline: %q", got)
	}
}
