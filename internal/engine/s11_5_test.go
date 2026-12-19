package engine

import (
	"bytes"
	"encoding/json"
	"reflect"
	"testing"
)

func TestS_11_5_Deterministic(t *testing.T) {
	r := newGenRand(4242)
	in := genInput(r, false)
	want := Decide(in.Policy, in.Verdicts, in.Releases, in.Subject)
	wantJSON, err := json.Marshal(want)
	if err != nil {
		t.Fatalf("marshal decision: %v", err)
	}
	for i := 0; i < 100; i++ {
		got := Decide(in.Policy, in.Verdicts, in.Releases, in.Subject)
		if !reflect.DeepEqual(want, got) {
			t.Fatalf("call %d differs:\n%+v\n%+v", i, want, got)
		}
		gotJSON, err := json.Marshal(got)
		if err != nil {
			t.Fatalf("marshal decision %d: %v", i, err)
		}
		if !bytes.Equal(wantJSON, gotJSON) {
			t.Fatalf("call %d JSON differs", i)
		}
	}
}
