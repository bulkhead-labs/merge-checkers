package main

import (
	"bufio"
	"context"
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
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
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

	streamCtx, cancelStream := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancelStream()
	target := strings.TrimRight(sf.App.URL, "/") + "/v1/events?after=0"
	req, err := http.NewRequestWithContext(streamCtx, http.MethodGet, target, nil)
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

	streamEnded := make(chan struct{})
	go func() {
		defer close(streamEnded)
		_, _ = reader.ReadString('\n')
	}()
	start := time.Now()
	st.Stop()
	elapsed := time.Since(start)
	if elapsed > 3*time.Second {
		t.Errorf("stack stop with an open event stream took %s, want under 3s", elapsed)
	}
	select {
	case <-streamEnded:
	case <-time.After(3 * time.Second):
		t.Error("event stream did not end when the stack stopped")
	}
}
