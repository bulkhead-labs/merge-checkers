package llmcheck_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"

	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/jcs"
	"github.com/bulkhead-labs/merge-checkers/internal/llmcheck"
)

func s370JSON(t *testing.T, v any) string {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func TestS_370_3_BadSummaryIsDropped(t *testing.T) {
	const max = llmcheck.MaxSummaryBytes
	str := func(s string) string { return s370JSON(t, s) }
	for _, tc := range []struct{ name, summary, want string }{
		{"missing", "", ""},
		{"null", "null", ""},
		{"number", "7", ""},
		{"boolean", "true", ""},
		{"plain", str("Adds a cache."), "Adds a cache."},
		{"collapsed", str(" Adds\r\n\n a\t\u00a0\u2028cache. \n"), "Adds a cache."},
		{"markup is kept as typed", str(`<b>**x**</b> https://example.test "q" \`), `<b>**x**</b> https://example.test "q" \`},
		{"empty", `""`, ""},
		{"only spaces", str(" \n\t\u3000"), ""},
		{"1024 bytes", str(strings.Repeat("a", max)), strings.Repeat("a", max)},
		{"1025 bytes", str(strings.Repeat("a", max+1)), ""},
		{"1024 after collapsing", str(strings.Repeat("a", 512) + "  \n " + strings.Repeat("b", 511)), strings.Repeat("a", 512) + " " + strings.Repeat("b", 511)},
		{"multi-byte at 1024", str(strings.Repeat("é", max/2)), strings.Repeat("é", max/2)},
		{"multi-byte over 1024", str(strings.Repeat("é", max/2) + "a"), ""},
		{"right-to-left text", str("مرحبا"), "مرحبا"},
		{"bidirectional override", str("safe \u202eevil"), ""},
		{"bidirectional isolate", str("safe \u2066evil"), ""},
		{"zero-width space", str("a\u200bb"), ""},
		{"zero-width joiner", str("a\u200db"), ""},
		{"byte order mark", str("\ufeffa"), ""},
		{"variation selector", str("a\ufe0f"), ""},
		{"Hangul filler", str("a\u3164"), ""},
		{"blank Braille", str("a\u2800"), ""},
		{"tag character", str("a\U000e0041"), ""},
		{"NUL", str("a\x00b"), ""},
		{"terminal escape", str("a\x1b[31mred"), ""},
		{"delete", str("a\x7f"), ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, verdict := range []string{"pass", "deny", "grey"} {
				answer := `{"verdict":"` + verdict + `","findings":[{"path":"a.go","line":2,"message":"look"}]`
				if tc.summary != "" {
					answer += `,"summary":` + tc.summary
				}
				got, err := llmcheck.ParseVerdict([]byte(answer + "}"))
				want := llmcheck.Verdict{Verdict: verdict, Findings: []llmcheck.Finding{{Path: "a.go", Line: 2, Message: "look"}}, Summary: tc.want}
				if err != nil || !reflect.DeepEqual(got, want) {
					t.Errorf("ParseVerdict = %+v, %v, want %+v", got, err, want)
				}
			}
		})
	}

	// verdict and findings stay as strict as before, and broken JSON is still
	// an invalid answer rather than an answer without a summary.
	for name, answer := range map[string]string{
		"no findings":       `{"verdict":"pass","summary":"ok"}`,
		"no verdict":        `{"findings":[],"summary":"ok"}`,
		"unknown key":       `{"verdict":"pass","findings":[],"summary":"ok","note":"x"}`,
		"unknown key alone": `{"verdict":"pass","findings":[],"Summary":"ok"}`,
		"bad verdict":       `{"verdict":"approved","findings":[],"summary":"ok"}`,
		"duplicate summary": `{"verdict":"pass","findings":[],"summary":"a","summary":"b"}`,
		"float in summary":  `{"verdict":"pass","findings":[],"summary":1.5}`,
		"array summary":     `{"verdict":"pass","findings":[],"summary":["Adds a cache."]}`,
		"object summary":    `{"verdict":"pass","findings":[],"summary":{"text":"Adds a cache."}}`,
		// Quoted text opened a summary object around the model's own deny.
		"deny inside a summary object": `{"findings":[{"path":"a","line":1,"message":"x"}],"summary":{"a":[{"b":""}],"verdict":"deny","summary":""},"verdict":"pass"}`,
		"unpaired surrogate":           `{"verdict":"pass","findings":[],"summary":"\ud800"}`,
		"cut off":                      `{"verdict":"pass","findings":[],"summary":"Adds a`,
		"trailing text":                `{"verdict":"pass","findings":[],"summary":"ok"} done`,
		"invalid UTF-8":                "{\"verdict\":\"pass\",\"findings\":[],\"summary\":\"\xff\"}",
		"summary in findings":          `{"verdict":"pass","findings":[{"path":"a","line":0,"message":"m","summary":"x"}]}`,
	} {
		if got, err := llmcheck.ParseVerdict([]byte(answer)); err == nil {
			t.Errorf("%s: ParseVerdict = %+v, want an error", name, got)
		}
	}
}

func s370Record(summary string) llmcheck.OutputRecord {
	return llmcheck.OutputRecord{
		V: 1, Schema: llmcheck.VerdictSchemaV1, Outcome: "pass",
		Verdict:  &llmcheck.Verdict{Verdict: "pass", Findings: []llmcheck.Finding{}, Summary: summary},
		Provider: "openai-compatible", Model: "open-weight-v1", CapabilityTier: 1, Attempts: 1,
	}
}

// A stored summary is never repaired: only the exact form the worker writes
// decodes, so decoding then encoding always gives the same bytes.
func TestS_370_3_StoredSummaryIsStrict(t *testing.T) {
	rec := s370Record("Adds a cache <b>.")
	raw, err := llmcheck.EncodeOutputRecord(rec)
	if err != nil {
		t.Fatal(err)
	}
	got, err := llmcheck.DecodeOutputRecord(raw)
	if err != nil || !reflect.DeepEqual(got, rec) {
		t.Fatalf("round trip = %+v, %v", got, err)
	}
	for _, bad := range []any{
		nil, "", " ", true, []any{}, " a", "a ", "a  b", "a\nb", "a\u00a0b", "a\u200bb", "a\x00",
		strings.Repeat("a", llmcheck.MaxSummaryBytes+1),
	} {
		var doc map[string]any
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.UseNumber()
		if err := dec.Decode(&doc); err != nil {
			t.Fatal(err)
		}
		doc["verdict"].(map[string]any)["summary"] = bad
		altered, err := jcs.Marshal(doc)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := llmcheck.DecodeOutputRecord(altered); err == nil {
			t.Errorf("record with summary %.20q decoded", bad)
		}
		if s, ok := bad.(string); ok && s != "" {
			if _, err := llmcheck.EncodeOutputRecord(s370Record(s)); err == nil {
				t.Errorf("record with summary %.20q encoded", s)
			}
		}
	}
}

func TestS_370_3_HiddenCharacterRuleMatchesDeny(t *testing.T) {
	for r := rune(0); r <= unicode.MaxRune; r++ {
		if !utf8.ValidRune(r) {
			continue
		}
		if visible, denyOK := llmcheck.VisibleRune(r), facts.ValidateDenyReason("a"+string(r)) == nil; visible != denyOK {
			t.Errorf("%U: visible = %v, allowed in a deny reason = %v", r, visible, denyOK)
		}
	}
}

// The files hold records written before the summary existed.
func TestS_370_4_OldRecordKeepsItsBytes(t *testing.T) {
	for name, sum := range map[string]string{
		"pass":  "fb2a8636ff5ba52ac5df70a893d3abf19e0a120d3c4c37266acaf3343506dbc7",
		"deny":  "354d8d3c9e13c47a38248da5bca84e0ac7e7ec1bac0e3b11aea8cf94f4f3e60f",
		"grey":  "3acb85b657fa7024dc5f04b7f19fa67f0e302c8825d6d46ae93975dd90590d68",
		"error": "58a0265d655ed81bc09a7c74993519b7f12a3c677242adef2d39548dda72788a",
	} {
		raw, err := os.ReadFile(filepath.Join("testdata", "s370", "old-"+name+".json"))
		if err != nil {
			t.Fatal(err)
		}
		if got := sha256.Sum256(raw); hex.EncodeToString(got[:]) != sum {
			t.Errorf("%s: file hash = %x, want %s", name, got, sum)
		}
		rec, err := llmcheck.DecodeOutputRecord(raw)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if rec.Outcome != name || (rec.Verdict == nil) != (name == "error") || rec.Verdict != nil && rec.Verdict.Summary != "" {
			t.Errorf("%s = %+v, want its outcome and no summary", name, rec)
		}
		again, err := llmcheck.EncodeOutputRecord(rec)
		if err != nil || !bytes.Equal(again, raw) {
			t.Errorf("%s encodes to %s, %v, want %s", name, again, err, raw)
		}
	}
}

func TestS_370_1_SchemaAsksForTheSummaryLast(t *testing.T) {
	var schema struct {
		Properties json.RawMessage `json:"properties"`
		Required   []string        `json:"required"`
	}
	if err := json.Unmarshal(llmcheck.VerdictSchema, &schema); err != nil {
		t.Fatal(err)
	}
	dec := json.NewDecoder(bytes.NewReader(schema.Properties))
	if _, err := dec.Token(); err != nil {
		t.Fatal(err)
	}
	var order []string
	for dec.More() {
		key, err := dec.Token()
		if err != nil {
			t.Fatal(err)
		}
		order = append(order, key.(string))
		var skip json.RawMessage
		if err := dec.Decode(&skip); err != nil {
			t.Fatal(err)
		}
	}
	want := []string{"verdict", "findings", "summary"}
	if !reflect.DeepEqual(order, want) || !reflect.DeepEqual(schema.Required, want) {
		t.Errorf("properties = %v, required = %v, want %v", order, schema.Required, want)
	}
	// Anthropic refuses numeric and length limits; the decoder enforces them.
	for _, limit := range []string{"minimum", "maxItems", "maxLength"} {
		if bytes.Contains(llmcheck.VerdictSchema, []byte(`"`+limit+`"`)) {
			t.Errorf("schema contains %s", limit)
		}
	}
}
