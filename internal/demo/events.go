package demo

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
)

// EventStream tails GET /v1/events?after=0 over SSE with a read token and
// keeps the verified EventRecords in order.
type EventStream struct {
	mu     sync.Mutex
	events []apigen.EventRecord
	cursor int64
	err    error
	closed bool

	cancel context.CancelFunc
	done   chan struct{}
}

// StartEventStream opens the SSE stream at appURL with token and returns once
// the server accepted it. The stream is closed by Close or when ctx is
// canceled.
func StartEventStream(ctx context.Context, appURL, token string) (*EventStream, error) {
	if appURL == "" || token == "" {
		return nil, errors.New("demo: app URL and read token are required")
	}
	streamCtx, cancel := context.WithCancel(ctx)
	url := strings.TrimRight(appURL, "/") + "/v1/events?after=0"
	req, err := http.NewRequestWithContext(streamCtx, http.MethodGet, url, nil)
	if err != nil {
		cancel()
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "text/event-stream")
	client := &http.Client{}
	resp, err := client.Do(req)
	if err != nil {
		cancel()
		return nil, fmt.Errorf("open event stream: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		data, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
		cancel()
		return nil, fmt.Errorf("open event stream: HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(data)))
	}
	s := &EventStream{cancel: cancel, done: make(chan struct{})}
	go s.read(streamCtx, resp.Body)
	return s, nil
}

func (s *EventStream) read(ctx context.Context, body io.ReadCloser) {
	defer close(s.done)
	defer body.Close()
	sc := bufio.NewScanner(body)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	var eventName, idStr string
	var dataLines []string
	dispatch := func() bool {
		if len(dataLines) == 0 && eventName == "" {
			return true
		}
		if eventName == "error" {
			s.setErr(fmt.Errorf("event stream error: %s", strings.Join(dataLines, " ")))
			return false
		}
		data := strings.Join(dataLines, "\n")
		if data == "" {
			return true
		}
		var ev apigen.EventRecord
		if err := json.Unmarshal([]byte(data), &ev); err != nil {
			s.setErr(fmt.Errorf("decode event record: %w", err))
			return false
		}
		if idStr != "" && idStr != strconv.FormatInt(ev.Seq, 10) {
			s.setErr(fmt.Errorf("event stream id %q does not match seq %d", idStr, ev.Seq))
			return false
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		if ev.Seq != s.cursor+1 {
			s.err = fmt.Errorf("event stream gap or duplicate: got seq %d after %d", ev.Seq, s.cursor)
			return false
		}
		s.cursor = ev.Seq
		s.events = append(s.events, ev)
		return true
	}
	for sc.Scan() {
		line := sc.Text()
		if line == "" {
			if !dispatch() {
				return
			}
			eventName, idStr, dataLines = "", "", nil
			continue
		}
		if strings.HasPrefix(line, ":") {
			continue
		}
		field, val, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		val = strings.TrimPrefix(val, " ")
		switch field {
		case "event":
			eventName = val
		case "id":
			idStr = val
		case "data":
			dataLines = append(dataLines, val)
		}
	}
	if ctx.Err() != nil {
		return
	}
	s.mu.Lock()
	closed := s.closed
	s.mu.Unlock()
	if closed {
		return
	}
	if err := sc.Err(); err != nil {
		s.setErr(fmt.Errorf("read event stream: %w", err))
		return
	}
	if dispatch() {
		s.setErr(errors.New("event stream closed by server"))
	}
}

func (s *EventStream) setErr(err error) {
	s.mu.Lock()
	if s.err == nil {
		s.err = err
	}
	s.mu.Unlock()
}

// Close stops the stream and waits for its reader to exit.
func (s *EventStream) Close() {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.closed = true
	cancel := s.cancel
	s.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	if s.done != nil {
		select {
		case <-s.done:
		case <-time.After(5 * time.Second):
		}
	}
}

// Err returns the stream's first fatal error, if any.
func (s *EventStream) Err() error {
	if s == nil {
		return errors.New("event stream is nil")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.err
}

// Snapshot returns a copy of the events received so far.
func (s *EventStream) Snapshot() []apigen.EventRecord {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]apigen.EventRecord(nil), s.events...)
}

// Wait waits until pred is true over the received events, the stream fails or
// timeout elapses.
func (s *EventStream) Wait(ctx context.Context, timeout time.Duration, desc string, pred func([]apigen.EventRecord) bool) ([]apigen.EventRecord, error) {
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	ticker := time.NewTicker(50 * time.Millisecond)
	defer ticker.Stop()
	for {
		s.mu.Lock()
		evs := append([]apigen.EventRecord(nil), s.events...)
		err := s.err
		s.mu.Unlock()
		if err != nil {
			return nil, err
		}
		if pred(evs) {
			return evs, nil
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-timer.C:
			return nil, fmt.Errorf("timed out waiting for %s; events=%v", desc, eventTypeList(evs))
		case <-ticker.C:
		}
	}
}

func eventTypeList(evs []apigen.EventRecord) []string {
	out := make([]string, len(evs))
	for i, ev := range evs {
		out[i] = fmt.Sprintf("%d:%s", ev.Seq, ev.Type)
	}
	return out
}

func payloadMap(ev apigen.EventRecord, key string) map[string]any {
	if ev.Payload == nil {
		return nil
	}
	m, _ := ev.Payload[key].(map[string]any)
	return m
}

func payloadString(ev apigen.EventRecord, key string) string {
	if ev.Payload == nil {
		return ""
	}
	s, _ := ev.Payload[key].(string)
	return s
}

func payloadBool(ev apigen.EventRecord, key string) (bool, bool) {
	if ev.Payload == nil {
		return false, false
	}
	b, ok := ev.Payload[key].(bool)
	return b, ok
}

func payloadInt(ev apigen.EventRecord, key string) int64 {
	if ev.Payload == nil {
		return 0
	}
	switch v := ev.Payload[key].(type) {
	case float64:
		return int64(v)
	case int64:
		return v
	case json.Number:
		n, _ := v.Int64()
		return n
	}
	return 0
}

func payloadKeyHead(ev apigen.EventRecord) string {
	key := payloadMap(ev, "key")
	if key == nil {
		return ""
	}
	s, _ := key["head"].(string)
	return s
}

// DecisionOpenedForHead finds the decision.opened event for head.
func DecisionOpenedForHead(events []apigen.EventRecord, head string) *apigen.EventRecord {
	for i := range events {
		ev := events[i]
		if ev.Type == "decision.opened" && payloadKeyHead(ev) == head {
			return &ev
		}
	}
	return nil
}

// DecisionRecordedForID finds the decision.recorded event for decisionID.
func DecisionRecordedForID(events []apigen.EventRecord, decisionID string) *apigen.EventRecord {
	for i := range events {
		ev := events[i]
		if ev.Type == "decision.recorded" && (ev.Subject == decisionID || payloadString(ev, "decision_id") == decisionID) {
			return &ev
		}
	}
	return nil
}

// SignerSettledForID finds the signer.settled event for decisionID.
func SignerSettledForID(events []apigen.EventRecord, decisionID string) *apigen.EventRecord {
	for i := range events {
		ev := events[i]
		if ev.Type == "signer.settled" && (ev.Subject == decisionID || payloadString(ev, "decision_id") == decisionID) {
			return &ev
		}
	}
	return nil
}

// VerdictForCheck finds verdict.recorded for decisionID and check.
func VerdictForCheck(events []apigen.EventRecord, decisionID, check string) *apigen.EventRecord {
	for i := range events {
		ev := events[i]
		if ev.Type == "verdict.recorded" && (ev.Subject == decisionID || payloadString(ev, "decision_id") == decisionID) && payloadString(ev, "check") == check {
			return &ev
		}
	}
	return nil
}

// RunForCheck finds run.recorded for decisionID and check.
func RunForCheck(events []apigen.EventRecord, decisionID, check string) *apigen.EventRecord {
	for i := range events {
		ev := events[i]
		if ev.Type == "run.recorded" && (ev.Subject == decisionID || payloadString(ev, "decision") == decisionID) && payloadString(ev, "check") == check {
			return &ev
		}
	}
	return nil
}
