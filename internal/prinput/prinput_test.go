package prinput_test

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/bulkhead-labs/merge-checkers/internal/jcs"
	"github.com/bulkhead-labs/merge-checkers/internal/prinput"
)

func validManifest(diffState string) prinput.Manifest {
	digest := strings.Repeat("a", 64)
	diff := prinput.DiffRef{State: diffState}
	switch diffState {
	case prinput.DiffStateOK, prinput.DiffStateBinary:
		diff.Blob = &digest
		diff.Bytes = 12
	}
	return prinput.Manifest{
		V:          prinput.ManifestV,
		Repo:       "app",
		PR:         1,
		Head:       strings.Repeat("1", 40),
		Base:       strings.Repeat("2", 40),
		MergeBase:  strings.Repeat("3", 40),
		PolicyHash: strings.Repeat("b", 64),
		Snapshot:   strings.Repeat("c", 64),
		Diff:       diff,
		Text:       prinput.TextRef{Blob: strings.Repeat("d", 64), Untrusted: true},
		Files: []prinput.FileRef{
			{Path: "docs/a.md", Blob: &digest, Bytes: 12, State: prinput.FileStateOK},
			{Path: "docs/missing.md", State: prinput.FileStateMissing},
		},
		LinksPrefixes: []string{".github/workflows"},
		Limits: prinput.Limits{
			MaxFiles: 3000, MaxDiffBytes: 1 << 20, MaxFileBytes: 1 << 20, MaxBaseFiles: 300,
			MaxBaseBytes: 8 << 20, MaxLinks: 10000, MaxLinkHops: 40, MaxCommits: 250,
		},
		Complete: true,
		Readable: diffState == prinput.DiffStateOK,
		Reasons:  []string{},
	}
}

func marshal(t *testing.T, v any) []byte {
	t.Helper()
	b, err := jcs.Marshal(v)
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	return b
}

func TestDecodeManifestRoundTripsAllDiffStates(t *testing.T) {
	for _, state := range []string{
		prinput.DiffStateOK, prinput.DiffStateBinary,
		prinput.DiffStateTooLarge, prinput.DiffStateUnavailable,
	} {
		want := validManifest(state)
		got, err := prinput.DecodeManifest(marshal(t, want))
		if err != nil {
			t.Fatalf("%s DecodeManifest: %v", state, err)
		}
		if got.V != want.V || got.Repo != want.Repo || got.PR != want.PR || got.Head != want.Head ||
			got.Base != want.Base || got.Diff.State != want.Diff.State || got.Text.Blob != want.Text.Blob ||
			!got.Text.Untrusted || !got.Complete || got.Readable != want.Readable || len(got.Files) != 2 {
			t.Errorf("%s decoded = %+v", state, got)
		}
		if (want.Diff.Blob == nil) != (got.Diff.Blob == nil) {
			t.Errorf("%s diff blob mismatch", state)
		}
	}
}

func TestDecodeManifestRejectsMalformedAndNonCanonical(t *testing.T) {
	m := validManifest(prinput.DiffStateOK)
	good := marshal(t, m)
	// Pretty-printed JSON is not canonical JCS.
	pretty := append([]byte(" "), good...)
	for _, tc := range []struct {
		name string
		data []byte
	}{
		{"empty", nil},
		{"whitespace", []byte("{}")},
		{"non-canonical", pretty},
		{"array", []byte("[]")},
		{"trailing", append(append([]byte(nil), good...), []byte("{}")...)},
		{"invalid utf8", []byte("{\"v\":1,\"repo\":\"\xff\"}")},
	} {
		if _, err := prinput.DecodeManifest(tc.data); err == nil {
			t.Errorf("%s: DecodeManifest succeeded", tc.name)
		}
	}

	mutate := func(t *testing.T, fn func(map[string]any)) []byte {
		t.Helper()
		obj := map[string]any{}
		if err := jcsUnmarshal(good, &obj); err != nil {
			t.Fatal(err)
		}
		fn(obj)
		return marshal(t, obj)
	}
	bad := []struct {
		name string
		data []byte
	}{
		{"missing field", mutate(t, func(o map[string]any) { delete(o, "limits") })},
		{"unknown field", mutate(t, func(o map[string]any) { o["extra"] = true })},
		{"wrong version", mutate(t, func(o map[string]any) { o["v"] = 2 })},
		{"wrong pr type", mutate(t, func(o map[string]any) { o["pr"] = "1" })},
		{"zero pr", mutate(t, func(o map[string]any) { o["pr"] = 0 })},
		{"bad snapshot digest", mutate(t, func(o map[string]any) { o["snapshot"] = "xyz" })},
		{"bad policy hash", mutate(t, func(o map[string]any) { o["policy_hash"] = "nope" })},
		{"text not untrusted", mutate(t, func(o map[string]any) {
			o["text"].(map[string]any)["untrusted"] = false
		})},
		{"bad diff state", mutate(t, func(o map[string]any) {
			d := o["diff"].(map[string]any)
			d["state"] = "weird"
			d["blob"] = nil
			d["bytes"] = 0
		})},
		{"ok diff without blob", mutate(t, func(o map[string]any) {
			d := o["diff"].(map[string]any)
			d["blob"] = nil
			d["bytes"] = 0
		})},
		{"unavailable diff with blob", mutate(t, func(o map[string]any) {
			d := o["diff"].(map[string]any)
			d["state"] = "unavailable"
			d["blob"] = strings.Repeat("a", 64)
			d["bytes"] = 1
		})},
		{"negative diff bytes", mutate(t, func(o map[string]any) {
			o["diff"].(map[string]any)["bytes"] = -1
		})},
		{"extra diff field", mutate(t, func(o map[string]any) {
			o["diff"].(map[string]any)["x"] = 1
		})},
		{"bad file state", mutate(t, func(o map[string]any) {
			o["files"].([]any)[0].(map[string]any)["state"] = "bogus"
		})},
		{"unsorted reasons", mutate(t, func(o map[string]any) {
			o["reasons"] = []string{"too_large", "binary"}
		})},
		{"duplicate reasons", mutate(t, func(o map[string]any) {
			o["reasons"] = []string{"binary", "binary"}
		})},
		{"negative limit", mutate(t, func(o map[string]any) {
			o["limits"].(map[string]any)["max_files"] = -1
		})},
		{"files not array", mutate(t, func(o map[string]any) { o["files"] = nil })},
	}
	for _, tc := range bad {
		if _, err := prinput.DecodeManifest(tc.data); err == nil {
			t.Errorf("%s: DecodeManifest succeeded, want error", tc.name)
		}
	}

	// Duplicate JSON keys are never canonical.
	dup := []byte(`{"v":1,"v":1}`)
	if _, err := prinput.DecodeManifest(dup); err == nil {
		t.Error("duplicate key manifest succeeded")
	}
}

func jcsUnmarshal(data []byte, out any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	return dec.Decode(out)
}

func TestDecodeTextStrict(t *testing.T) {
	raw := marshal(t, prinput.PRText{Title: "<b>title</b>", Body: "body\nline"})
	got, err := prinput.DecodeText(raw)
	if err != nil || got.Title != "<b>title</b>" || got.Body != "body\nline" {
		t.Fatalf("DecodeText = %+v, %v", got, err)
	}
	bad := map[string]string{
		"missing body": `{"title":"x"}`,
		"extra":        `{"body":"x","title":"y","extra":1}`,
		"wrong type":   `{"body":1,"title":"y"}`,
		"null":         `{"body":null,"title":"y"}`,
		"noncanonical": `{ "body": "x", "title": "y" }`,
		"array":        `[]`,
	}
	for name, data := range bad {
		if _, err := prinput.DecodeText([]byte(data)); err == nil {
			t.Errorf("%s: DecodeText succeeded", name)
		}
	}
}

func TestDecodePathruleOutputStrictAndFallback(t *testing.T) {
	valid := map[string]any{
		"Outcome": "deny",
		"Findings": []any{map[string]any{
			"Check": "ci-workflow-edits", "Kind": "protected-path", "Side": "new",
			"Status": "modified", "Path": ".github/workflows/ci.yml",
			"Normalized": ".github/workflows/ci.yml", "Protected": ".github/workflows",
			"Line": 0, "Message": "path matches protected path",
		}},
	}
	raw := marshal(t, valid)
	findings, ok := prinput.DecodePathruleOutput(raw)
	if !ok || len(findings) != 1 {
		t.Fatalf("DecodePathruleOutput ok=%v findings=%+v", ok, findings)
	}
	f := findings[0]
	if f.Check != "ci-workflow-edits" || f.Kind != "protected-path" || f.Side != "new" ||
		f.Status != "modified" || f.Path != ".github/workflows/ci.yml" ||
		f.Normalized != ".github/workflows/ci.yml" || f.Protected != ".github/workflows" ||
		f.Line != 0 || f.Message != "path matches protected path" {
		t.Errorf("finding = %+v", f)
	}

	// A pass result has null Findings in Go's JSON encoding.
	pass := marshal(t, struct {
		Outcome  string
		Findings []string
	}{Outcome: "pass", Findings: nil})
	findings, ok = prinput.DecodePathruleOutput(pass)
	if !ok || len(findings) != 0 {
		t.Errorf("pass decode ok=%v findings=%+v", ok, findings)
	}

	// Generic check output falls back (ok=false) rather than failing.
	for name, data := range map[string]string{
		"diagnostic":    `{"error":"no_implementation","outcome":"error"}`,
		"llm output":    `{"summary":"looks fine"}`,
		"not object":    `"text"`,
		"not canonical": `{ "Outcome": "pass", "Findings": null }`,
		"bad outcome":   `{"Findings":null,"Outcome":"maybe"}`,
		"missing key":   `{"Findings":[],"Outcome":"pass","x":1}`,
		"bad finding":   `{"Findings":[{"Check":"x"}],"Outcome":"deny"}`,
		"bad line":      `{"Findings":[{"Check":"x","Kind":"k","Line":-1,"Message":"m","Normalized":"n","Path":"p","Protected":"q","Side":"new","Status":"s"}],"Outcome":"deny"}`,
		"invalid utf8":  "{\"Outcome\":\"pass\",\"Findings\":null,\"\xff\":1}",
		"empty":         ``,
	} {
		if _, ok := prinput.DecodePathruleOutput([]byte(data)); ok {
			t.Errorf("%s: DecodePathruleOutput succeeded, want fallback", name)
		}
	}
}

func TestDecodePathruleOutputPreservesHostileText(t *testing.T) {
	raw := marshal(t, map[string]any{
		"Outcome": "error",
		"Findings": []any{map[string]any{
			"Check": "ci-workflow-edits", "Kind": "irregular-path", "Side": "new",
			"Status": "modified", "Path": "<script>alert(1)</script>",
			"Normalized": "", "Protected": "", "Line": 0,
			"Message": `path "<img src=x onerror=alert(1)>" is irregular`,
		}},
	})
	findings, ok := prinput.DecodePathruleOutput(raw)
	if !ok || len(findings) != 1 || findings[0].Path != "<script>alert(1)</script>" ||
		!strings.Contains(findings[0].Message, "<img") {
		t.Fatalf("findings = %+v ok=%v", findings, ok)
	}
}

func TestDecodeManifestDoesNotMutateInput(t *testing.T) {
	raw := marshal(t, validManifest(prinput.DiffStateOK))
	copyRaw := append([]byte(nil), raw...)
	if _, err := prinput.DecodeManifest(raw); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(raw, copyRaw) {
		t.Error("DecodeManifest mutated its input")
	}
}
