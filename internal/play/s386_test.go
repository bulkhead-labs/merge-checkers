package play

import (
	"testing"

	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
)

func TestS386_9_PlayPhrase(t *testing.T) {
	seq := int64(3)
	released := []apigen.EventRecord{
		{Seq: 1, Type: "release.recorded", Subject: "d1"},
		{Seq: 2, Type: "decision.recorded", Subject: "d1", Payload: map[string]any{"passes": true}},
	}
	decision := &apigen.Decision{DecisionId: "d1", Status: "approved", RecordedSeq: &seq}
	for _, tc := range []struct {
		name    string
		detail  *apigen.PRDetail
		state   apigen.DenyState
		evs     []apigen.EventRecord
		present bool
		want    string
	}{
		{"approved", &apigen.PRDetail{Decision: decision, Current: true}, apigen.DenyStateNone, nil, true, "is approved"},
		{"below the number", &apigen.PRDetail{Decision: decision, Current: true}, apigen.DenyStateBelow, nil, true, "is approved"},
		{"denied", &apigen.PRDetail{Decision: decision, Current: true}, apigen.DenyStateStops, nil, true, "is denied by a person"},
		{"denied, at the end", &apigen.PRDetail{Decision: decision, Current: true}, apigen.DenyStateStops, nil, false, "was denied by a person"},
		{"released, then denied", &apigen.PRDetail{Decision: decision, Current: true}, apigen.DenyStateStops, released, true, "is denied by a person"},
		{"denied, then released", &apigen.PRDetail{Decision: decision, Current: true}, apigen.DenyStateOverruled, released, true, "is released by a person"},
		{"denied, pushed to", &apigen.PRDetail{Decision: decision}, apigen.DenyStateStops, nil, true, "is denied by a person"},
		{"denied, no decision", &apigen.PRDetail{}, apigen.DenyStateStops, nil, true, "is denied by a person"},
		{"pushed to", &apigen.PRDetail{Decision: decision}, apigen.DenyStateNone, nil, true, "was approved and is waiting for a new decision"},
		{"no decision", &apigen.PRDetail{}, apigen.DenyStateNone, nil, true, "is waiting for a new decision"},
	} {
		tc.detail.Denies.State = tc.state
		if got := prState(tc.detail, tc.evs, tc.present); got != tc.want {
			t.Errorf("%s: %q, want %q", tc.name, got, tc.want)
		}
	}
	if got := prState(nil, nil, true); got != "is waiting for a new decision" {
		t.Errorf("unknown PR: %q", got)
	}
}
