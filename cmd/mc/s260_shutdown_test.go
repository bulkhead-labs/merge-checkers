package main

import (
	"bufio"
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/bulkhead-labs/merge-checkers/internal/api"
	"github.com/bulkhead-labs/merge-checkers/internal/api/apitest"
	"github.com/bulkhead-labs/merge-checkers/internal/devstack/devstacktest"
	"github.com/bulkhead-labs/merge-checkers/internal/store"
)

func TestS_260_11_RealStackServeStopsFastWithOpenStream(t *testing.T) {
	st := devstacktest.StartStack(t, devstacktest.Options{Roles: []string{"serve"}})
	sf := st.File()
	if sf.App == nil || sf.App.URL == "" {
		t.Fatalf("stack.json missing app url: %+v", sf)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	appDSN, err := store.DSNAs(sf.DatabaseURL, store.RoleApp)
	if err != nil {
		t.Fatalf("DSNAs mc_app: %v", err)
	}
	appPool, err := pgxpool.New(ctx, appDSN)
	if err != nil {
		t.Fatalf("open mc_app pool: %v", err)
	}
	defer appPool.Close()
	token, err := apitest.IssueToken(ctx, appPool, "acme", api.ScopeRead, "shutdown-test", time.Hour)
	if err != nil {
		t.Fatalf("IssueToken: %v", err)
	}

	target := strings.TrimRight(sf.App.URL, "/") + "/v1/events?after=0"
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, target, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "text/event-stream")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("open event stream: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("event stream status = %d, want 200", resp.StatusCode)
	}
	reader := bufio.NewReader(resp.Body)
	if _, err := reader.ReadString('\n'); err != nil {
		t.Fatalf("read event stream: %v", err)
	}

	streamEnded := make(chan error, 1)
	go func() {
		_, err := io.Copy(io.Discard, reader)
		streamEnded <- err
	}()
	st.Stop()
	// A stream that serve ends itself has a clean end. One that holds shutdown
	// until its timeout is cut off when the process exits, which is an error.
	select {
	case err := <-streamEnded:
		if err != nil {
			t.Errorf("event stream was cut off, want serve to end it as shutdown starts: %v", err)
		}
	case <-time.After(60 * time.Second):
		t.Error("event stream did not end when the stack stopped")
	}
}
