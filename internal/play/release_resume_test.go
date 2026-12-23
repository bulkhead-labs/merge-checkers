package play

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
)

func releaseActionPayload(decision, nonce string, expires int64) map[string]any {
	return map[string]any{
		"action":      "release",
		"org":         Org,
		"repo":        Repo,
		"pr":          float64(1),
		"head":        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		"base":        "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
		"decision":    decision,
		"policy_hash": "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
		"nonce":       nonce,
		"expires":     float64(expires),
	}
}

func releaseRequestedEvent(seq int64, id string, action map[string]any) apigen.EventRecord {
	return apigen.EventRecord{
		Seq:     seq,
		Type:    "release.requested",
		Subject: id,
		Payload: map[string]any{
			"release_request_id": id,
			"action":             action,
		},
	}
}

func releaseRecordedEvent(seq int64, decision string, action map[string]any) apigen.EventRecord {
	return apigen.EventRecord{
		Seq:     seq,
		Type:    "release.recorded",
		Subject: decision,
		Payload: map[string]any{
			"action":     action,
			"assertions": []any{map[string]any{}},
		},
	}
}

func TestS_123_2_ReleasedRequestAfterExpiry(t *testing.T) {
	const (
		decision = "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"
		oldID    = "rrq_00000000000000000000000000000001"
		newID    = "rrq_00000000000000000000000000000002"
	)
	oldAction := releaseActionPayload(decision, "old-nonce", 1000)
	newAction := releaseActionPayload(decision, "new-nonce", 2000)
	otherAction := releaseActionPayload(decision, "other-nonce", 3000)

	cases := []struct {
		name string
		evs  []apigen.EventRecord
		want string
	}{
		{
			name: "original request still matches the recorded release",
			evs: []apigen.EventRecord{
				releaseRequestedEvent(1, oldID, oldAction),
				releaseRecordedEvent(2, decision, oldAction),
			},
			want: oldID,
		},
		{
			name: "expired original request replaced by a newly signed request",
			evs: []apigen.EventRecord{
				releaseRequestedEvent(1, oldID, oldAction),
				releaseRequestedEvent(2, newID, newAction),
				releaseRecordedEvent(3, decision, newAction),
			},
			want: newID,
		},
		{
			name: "unrelated requested event does not match",
			evs: []apigen.EventRecord{
				releaseRequestedEvent(1, oldID, oldAction),
				releaseRequestedEvent(2, newID, otherAction),
				releaseRecordedEvent(3, decision, newAction),
			},
			want: oldID,
		},
		{
			name: "no release.recorded event falls back to the persisted id",
			evs: []apigen.EventRecord{
				releaseRequestedEvent(1, oldID, oldAction),
			},
			want: oldID,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := releasedReleaseRequestID(tc.evs, decision, oldID); got != tc.want {
				t.Errorf("releasedReleaseRequestID = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestS_123_2_ReleaseRequestStatusForReplacement(t *testing.T) {
	const (
		oldID = "rrq_00000000000000000000000000000001"
		newID = "rrq_00000000000000000000000000000002"
	)
	statuses := map[string]string{oldID: "expired", newID: "released"}
	var (
		mu      sync.Mutex
		gotAuth string
		gotPath string
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		gotAuth = r.Header.Get("Authorization")
		gotPath = r.URL.Path
		mu.Unlock()
		id := r.URL.Path[len("/v1/release-requests/"):]
		status, ok := statuses[id]
		if !ok {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{"status": status})
	}))
	defer srv.Close()

	r := &runner{
		appURL: srv.URL,
		opts:   Options{ReadToken: "test-read-token"},
		client: srv.Client(),
	}
	oldStatus, err := r.releaseRequestStatus(context.Background(), oldID)
	if err != nil || oldStatus != "expired" {
		t.Fatalf("old status = %q, %v; want expired", oldStatus, err)
	}
	newStatus, err := r.releaseRequestStatus(context.Background(), newID)
	if err != nil || newStatus != "released" {
		t.Fatalf("new status = %q, %v; want released", newStatus, err)
	}
	mu.Lock()
	auth, path := gotAuth, gotPath
	mu.Unlock()
	if auth != "Bearer test-read-token" {
		t.Errorf("Authorization header = %q, want bearer read token", auth)
	}
	if path != "/v1/release-requests/"+newID {
		t.Errorf("request path = %q, want /v1/release-requests/%s", path, newID)
	}
}
