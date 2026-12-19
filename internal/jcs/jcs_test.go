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

func TestMarshalRejectsBadJSON(t *testing.T) {
	for _, in := range []string{``, ` `, `{`, `{} {}`, `[1,]`, `{"a":1} trailing`, `NaN`} {
		if got, err := Canonicalize([]byte(in)); err == nil {
			t.Errorf("Canonicalize(%q) = %s, want error", in, got)
		}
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
