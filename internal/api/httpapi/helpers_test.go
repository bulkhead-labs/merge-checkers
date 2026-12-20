package httpapi_test

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/bulkhead-labs/merge-checkers/internal/api"
	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
	"github.com/bulkhead-labs/merge-checkers/internal/api/apitest"
	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/pgtest"
	"github.com/bulkhead-labs/merge-checkers/internal/store"
)

func testDB(t *testing.T) (*pgxpool.Pool, *pgxpool.Pool, context.Context) {
	t.Helper()
	db := pgtest.NewDB(t)
	admin := db.Pool(t)
	app := db.PoolAs(t, store.RoleApp)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	t.Cleanup(cancel)
	return admin, app, ctx
}

func appendFixture(t *testing.T, ctx context.Context, pool *pgxpool.Pool, org string, i int) {
	t.Helper()
	if err := appendFixtureErr(ctx, pool, org, i); err != nil {
		t.Fatalf("append fixture: %v", err)
	}
}

func appendFixtureErr(ctx context.Context, pool *pgxpool.Pool, org string, i int) error {
	log := events.NewLog()
	tx, err := pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(context.Background())
	if _, err := log.Append(ctx, tx, org, events.Draft{
		Type:    "fixture.added",
		Actor:   "tester",
		Subject: "fixture",
		Payload: map[string]any{"i": i},
	}); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func issueToken(t *testing.T, ctx context.Context, pool *pgxpool.Pool, org string, scope api.Scope, ttl time.Duration) string {
	t.Helper()
	token, err := apitest.IssueToken(ctx, pool, org, scope, "alice", ttl)
	if err != nil {
		t.Fatalf("IssueToken: %v", err)
	}
	return token
}

type sseFrame struct {
	Comment string
	Event   string
	ID      string
	Data    string
	Retry   string
	HasData bool
}

func readSSEFrame(r *bufio.Reader) (sseFrame, error) {
	var f sseFrame
	sawLine := false
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return f, err
		}
		line = strings.TrimRight(line, "\r\n")
		if line == "" {
			if !sawLine {
				continue
			}
			return f, nil
		}
		sawLine = true
		if strings.HasPrefix(line, ":") {
			f.Comment = strings.TrimSpace(strings.TrimPrefix(line, ":"))
			continue
		}
		field, value, _ := strings.Cut(line, ":")
		value = strings.TrimPrefix(value, " ")
		switch field {
		case "event":
			f.Event = value
		case "id":
			f.ID = value
		case "data":
			if f.HasData {
				f.Data += "\n"
			}
			f.Data += value
			f.HasData = true
		case "retry":
			f.Retry = value
		}
	}
}

func openStream(ctx context.Context, baseURL, token, query, lastEventID string) (*http.Response, error) {
	u := baseURL + "/v1/events"
	if query != "" {
		u += "?" + query
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "text/event-stream")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if lastEventID != "" {
		req.Header.Set("Last-Event-ID", lastEventID)
	}
	return http.DefaultClient.Do(req)
}

func decodeRecord(t *testing.T, data string) apigen.EventRecord {
	t.Helper()
	var rec apigen.EventRecord
	if err := json.Unmarshal([]byte(data), &rec); err != nil {
		t.Fatalf("decode EventRecord %q: %v", data, err)
	}
	if rec.Seq <= 0 {
		t.Errorf("record seq %d invalid", rec.Seq)
	}
	return rec
}

func readUntilError(t *testing.T, r *bufio.Reader) apigen.Problem {
	t.Helper()
	for {
		frame, err := readSSEFrame(r)
		if err != nil {
			t.Fatalf("read SSE frame before terminal error: %v", err)
		}
		if frame.Event != "error" {
			continue
		}
		var p apigen.Problem
		if err := json.Unmarshal([]byte(frame.Data), &p); err != nil {
			t.Fatalf("decode terminal problem %q: %v", frame.Data, err)
		}
		return p
	}
}

func readProblemResponse(t *testing.T, resp *http.Response) apigen.Problem {
	t.Helper()
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read problem body: %v", err)
	}
	var p apigen.Problem
	if err := json.Unmarshal(body, &p); err != nil {
		t.Fatalf("decode problem %q: %v", body, err)
	}
	return p
}
