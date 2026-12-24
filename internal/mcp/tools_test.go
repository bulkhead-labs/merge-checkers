package mcp

import (
	"encoding/json"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/bulkhead-labs/merge-checkers/internal/api"
	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
)

func TestDecodeStrictRejectsDuplicateCaseAndUnknownFields(t *testing.T) {
	type sampleArgs struct {
		Detail *bool  `json:"detail"`
		Limit  *int   `json:"limit"`
		After  *int64 `json:"after"`
	}

	t.Run("valid", func(t *testing.T) {
		var args sampleArgs
		if err := decodeStrict(json.RawMessage(`{"detail":true,"limit":7,"after":3}`), &args, "detail", "limit", "after"); err != nil {
			t.Fatalf("decodeStrict valid: %v", err)
		}
		if args.Detail == nil || !*args.Detail || args.Limit == nil || *args.Limit != 7 || args.After == nil || *args.After != 3 {
			t.Errorf("decoded args = %+v", args)
		}
	})

	t.Run("empty", func(t *testing.T) {
		var args sampleArgs
		if err := decodeStrict(nil, &args, "detail", "limit", "after"); err != nil {
			t.Fatalf("decodeStrict empty: %v", err)
		}
		if args.Detail != nil || args.Limit != nil || args.After != nil {
			t.Errorf("empty args = %+v, want zero struct", args)
		}
	})

	bad := []struct {
		name string
		raw  string
	}{
		{"duplicate", `{"limit":1,"limit":2}`},
		{"duplicate trailing", `{"detail":false,"detail":true}`},
		{"case variant", `{"Limit":1}`},
		{"case variant detail", `{"Detail":true}`},
		{"case variant after", `{"After":0}`},
		{"unknown", `{"bogus":true}`},
		{"wrong type", `{"limit":"7"}`},
		{"non object", `[]`},
		{"null", `null`},
		{"trailing data", `{"limit":1} {}`},
	}
	for _, tc := range bad {
		t.Run(tc.name, func(t *testing.T) {
			var args sampleArgs
			err := decodeStrict(json.RawMessage(tc.raw), &args, "detail", "limit", "after")
			if err == nil {
				t.Fatalf("decodeStrict(%s) succeeded with %+v, want error", tc.raw, args)
			}
			ce, ok := err.(*codedError)
			if !ok || ce.code != problemCodeInvalidParameter {
				t.Fatalf("decodeStrict(%s) error = %#v, want invalid_parameter", tc.raw, err)
			}
		})
	}
}

func TestBoundEventsSmallZeroEventPageCapsFirstEvent(t *testing.T) {
	huge := strings.Repeat("x", MaxToolResultBytes+100)
	small := eventsSmall{
		Events: []eventSmall{{
			Seq: 5, At: "2026-12-23T00:00:00.000000Z", Type: "fixture.added",
			Actor: "tester", Subject: huge, Writer: "mc_app",
		}},
		NextAfter: 5,
		Head:      7,
		More:      true,
	}
	outAny, err := boundEventsSmall(small)
	if err != nil {
		t.Fatalf("boundEventsSmall zero-prefix: %v", err)
	}
	out, ok := outAny.(eventsSmall)
	if !ok {
		t.Fatalf("boundEventsSmall result type = %T", outAny)
	}
	data, err := json.Marshal(out)
	if err != nil {
		t.Fatal(err)
	}
	if len(data) > MaxToolResultBytes {
		t.Fatalf("bounded small result %d bytes exceeds %d", len(data), MaxToolResultBytes)
	}
	if len(out.Events) != 1 {
		t.Fatalf("bounded small events = %d, want 1 capped event", len(out.Events))
	}
	ev := out.Events[0]
	if ev.Seq != 5 || !utf8.ValidString(ev.Subject) || len(ev.Subject) > maxEventTextBytes {
		t.Errorf("capped event = seq:%d subject len:%d valid:%v", ev.Seq, len(ev.Subject), utf8.ValidString(ev.Subject))
	}
	if out.NextAfter != 5 || out.Head != 7 || !out.More || !out.Truncated {
		t.Errorf("bounded small paging = %+v, want next_after 5 head 7 more/truncated true", out)
	}

	// A single oversized event that is also the head is reported with more
	// false so the client stops after receiving it.
	atHead := small
	atHead.Head = 5
	atHead.More = false
	outAny, err = boundEventsSmall(atHead)
	if err != nil {
		t.Fatalf("boundEventsSmall head: %v", err)
	}
	out = outAny.(eventsSmall)
	if out.NextAfter != 5 || out.More || !out.Truncated || len(out.Events) != 1 {
		t.Errorf("head bounded small = %+v, want one capped event, next_after 5, more false, truncated true", out)
	}
}

func TestBoundEventsSmallTrimsPrefixWithoutSkipping(t *testing.T) {
	block := strings.Repeat("x", 600*1024)
	small := eventsSmall{
		Events: []eventSmall{
			{Seq: 1, At: "2026-12-23T00:00:00.000000Z", Type: "fixture.added", Actor: "tester", Subject: block, Writer: "mc_app"},
			{Seq: 2, At: "2026-12-23T00:00:00.000000Z", Type: "fixture.added", Actor: "tester", Subject: block, Writer: "mc_app"},
		},
		NextAfter: 2,
		Head:      3,
		More:      true,
	}
	outAny, err := boundEventsSmall(small)
	if err != nil {
		t.Fatalf("boundEventsSmall trim: %v", err)
	}
	out := outAny.(eventsSmall)
	if len(out.Events) != 1 || out.Events[0].Seq != 1 {
		t.Fatalf("trimmed events = %d, first seq %d, want only seq 1", len(out.Events), out.Events[0].Seq)
	}
	if out.NextAfter != 1 || out.Head != 3 || !out.More || !out.Truncated {
		t.Errorf("trimmed paging = %+v, want next_after 1, head 3, more/truncated true", out)
	}
	if out.Events[0].Subject != block {
		t.Error("fitting event subject was altered")
	}

	// If the first event alone is too large but later events are small, the
	// first is capped and next_after advances past it, so the next page starts
	// at seq 2 and no event is skipped.
	small = eventsSmall{
		Events: []eventSmall{
			{Seq: 1, At: "2026-12-23T00:00:00.000000Z", Type: "fixture.added", Actor: "tester", Subject: strings.Repeat("y", MaxToolResultBytes+10), Writer: "mc_app"},
			{Seq: 2, At: "2026-12-23T00:00:00.000000Z", Type: "fixture.added", Actor: "tester", Subject: "small", Writer: "mc_app"},
		},
		NextAfter: 2,
		Head:      3,
		More:      true,
	}
	outAny, err = boundEventsSmall(small)
	if err != nil {
		t.Fatalf("boundEventsSmall oversized first: %v", err)
	}
	out = outAny.(eventsSmall)
	if len(out.Events) != 1 || out.Events[0].Seq != 1 || len(out.Events[0].Subject) > maxEventTextBytes {
		t.Fatalf("oversized-first events = %+v", out.Events)
	}
	if out.NextAfter != 1 || !out.More || !out.Truncated {
		t.Errorf("oversized-first paging = %+v, want next_after 1, more/truncated true", out)
	}
}

func TestBoundEventsDetailOversizedNonPayloadFields(t *testing.T) {
	page := apigen.EventsPage{
		Events: []apigen.EventRecord{{
			V: 1, Org: "acme", Seq: 9, At: "2026-12-23T00:00:00.000000Z",
			Type: "fixture.added", Actor: "tester",
			Subject:  strings.Repeat("z", MaxToolResultBytes+10),
			Writer:   "mc_app",
			Payload:  map[string]any{"note": strings.Repeat("y", MaxToolResultBytes+10)},
			PrevHash: strings.Repeat("0", 64), Hash: strings.Repeat("1", 64),
		}},
		NextAfter: 9, Head: 10, More: true,
	}
	boundedAny := boundEventsDetail(page)
	data, err := json.Marshal(boundedAny)
	if err != nil {
		t.Fatal(err)
	}
	if len(data) > MaxToolResultBytes {
		t.Fatalf("bounded detail result %d bytes exceeds %d", len(data), MaxToolResultBytes)
	}
	var single map[string]any
	if err := json.Unmarshal(data, &single); err != nil {
		t.Fatal(err)
	}
	if single["truncated"] != true || single["next_after"] != float64(9) || single["more"] != true {
		t.Errorf("bounded detail paging = %+v", single)
	}
	eventsList, _ := single["events"].([]any)
	if len(eventsList) != 1 {
		t.Fatalf("bounded detail events = %d, want 1", len(eventsList))
	}
	ev := eventsList[0].(map[string]any)
	subject, _ := ev["subject"].(string)
	if len(subject) > maxEventTextBytes || !utf8.ValidString(subject) {
		t.Errorf("bounded detail subject len = %d, want capped valid UTF-8", len(subject))
	}
	payload, _ := ev["payload"].(map[string]any)
	if payload["truncated"] != true {
		t.Errorf("bounded detail payload = %+v, want truncated marker", payload)
	}
}

func TestBoundDoctorToolOutputTrimsLongestPrefix(t *testing.T) {
	pad := strings.Repeat("x", 200)
	findings := make([]doctorToolFinding, 0, 10000)
	for i := 0; i < 10000; i++ {
		findings = append(findings, doctorToolFinding{
			ID: "MC-D-002", Scope: "repo", Target: "acme/app@b" + strconv.Itoa(i),
			Severity: "high", Status: "finding", Fix: pad,
		})
	}
	out := doctorToolOutput{
		Schema:   "mc-doctor-report-v1",
		Summary:  doctorToolSummary{Finding: len(findings), Total: len(findings)},
		Findings: findings,
	}
	bounded, err := boundDoctorToolOutput(out)
	if err != nil {
		t.Fatalf("boundDoctorToolOutput: %v", err)
	}
	data, err := json.Marshal(bounded)
	if err != nil {
		t.Fatal(err)
	}
	if len(data) > MaxToolResultBytes {
		t.Fatalf("bounded result %d bytes exceeds %d", len(data), MaxToolResultBytes)
	}
	if !bounded.Truncated {
		t.Error("bounded result is not marked truncated")
	}
	if len(bounded.Findings) == 0 || len(bounded.Findings) >= len(findings) {
		t.Fatalf("bounded findings = %d, want a non-empty strict prefix of %d", len(bounded.Findings), len(findings))
	}
	if !reflect.DeepEqual(bounded.Findings, findings[:len(bounded.Findings)]) {
		t.Error("bounded findings are not the original prefix")
	}
	if bounded.Summary != out.Summary {
		t.Errorf("summary changed: %+v -> %+v", out.Summary, bounded.Summary)
	}
	// Adding one more finding must exceed the bound: the prefix is maximal.
	next, err := json.Marshal(doctorToolOutput{
		Schema: bounded.Schema, Summary: bounded.Summary,
		Findings: findings[:len(bounded.Findings)+1], Truncated: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(next) <= MaxToolResultBytes {
		t.Errorf("prefix + 1 fits in %d bytes; prefix was not maximal", len(next))
	}

	// A fitting result is returned unchanged and not marked truncated.
	small := doctorToolOutput{
		Schema: "mc-doctor-report-v1", Summary: doctorToolSummary{Finding: 1, Total: 1},
		Findings: []doctorToolFinding{{
			ID: "MC-D-002", Scope: "repo", Target: "acme/app@main",
			Severity: "high", Status: "finding", Fix: "run mc enforce",
		}},
	}
	got, err := boundDoctorToolOutput(small)
	if err != nil {
		t.Fatalf("boundDoctorToolOutput small: %v", err)
	}
	if !reflect.DeepEqual(got, small) {
		t.Errorf("small output changed: %+v -> %+v", small, got)
	}
}

func TestRunDoctorSchemaPinsBranchBounds(t *testing.T) {
	for _, spec := range ToolSpecs() {
		if spec.Name != ToolRunDoctor {
			continue
		}
		props, ok := spec.InputSchema["properties"].(map[string]any)
		if !ok {
			t.Fatalf("input schema properties missing: %+v", spec.InputSchema)
		}
		branches, ok := props["branches"].(map[string]any)
		if !ok {
			t.Fatalf("branches schema missing: %+v", props)
		}
		if branches["maxItems"] != api.MaxDoctorBranches {
			t.Errorf("branches maxItems = %v, want %d", branches["maxItems"], api.MaxDoctorBranches)
		}
		items, ok := branches["items"].(map[string]any)
		if !ok || items["type"] != "string" || items["pattern"] == nil {
			t.Errorf("branches items = %+v, want string with pattern", branches["items"])
		}
		return
	}
	t.Fatal("run_doctor tool not found")
}
