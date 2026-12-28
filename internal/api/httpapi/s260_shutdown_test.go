package httpapi_test

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/api"
	"github.com/bulkhead-labs/merge-checkers/internal/api/httpapi"
)

func TestS_260_11_CloseStreamsEndsStreamsOnShutdownAndKeepsRequests(t *testing.T) {
	_, app, ctx := testDB(t)
	token := issueToken(t, ctx, app, "acme", api.ScopeRead, time.Hour)
	appendFixture(t, ctx, app, "acme", 1)

	apiServer := httpapi.NewServer(app, httpapi.Options{
		PollInterval:      20 * time.Millisecond,
		KeepAliveInterval: time.Second,
	})

	slowStarted := make(chan struct{})
	releaseSlow := make(chan struct{})
	apiHandler := apiServer.Handler()
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/slow" {
			close(slowStarted)
			<-releaseSlow
			_, _ = io.WriteString(w, "finished")
			return
		}
		apiHandler.ServeHTTP(w, r)
	})
	srv := &http.Server{Handler: handler}
	srv.RegisterOnShutdown(apiServer.CloseStreams)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	serveErr := make(chan error, 1)
	go func() {
		err := srv.Serve(ln)
		if err == http.ErrServerClosed {
			err = nil
		}
		serveErr <- err
	}()
	released := false
	releaseInProgress := func() {
		if !released {
			released = true
			close(releaseSlow)
		}
	}
	t.Cleanup(func() {
		releaseInProgress()
		_ = srv.Close()
	})
	base := "http://" + ln.Addr().String()

	// Open an SSE stream and read until the first event so the handler is
	// active, like an open browser tab.
	streamCtx, cancelStream := context.WithTimeout(ctx, 10*time.Second)
	defer cancelStream()
	streamReq, err := http.NewRequestWithContext(streamCtx, http.MethodGet, base+"/v1/events?after=0", nil)
	if err != nil {
		t.Fatal(err)
	}
	streamReq.Header.Set("Authorization", "Bearer "+token)
	streamReq.Header.Set("Accept", "text/event-stream")
	streamResp, err := http.DefaultClient.Do(streamReq)
	if err != nil {
		t.Fatalf("open stream: %v", err)
	}
	defer streamResp.Body.Close()
	if streamResp.StatusCode != http.StatusOK {
		t.Fatalf("stream status = %d, want 200", streamResp.StatusCode)
	}
	reader := bufio.NewReader(streamResp.Body)
	sawData := false
	for !sawData {
		line, err := reader.ReadString('\n')
		if err != nil {
			t.Fatalf("read stream headers: %v", err)
		}
		if strings.HasPrefix(line, "data:") {
			sawData = true
		}
	}

	// A normal request is in progress and must still finish.
	slowDone := make(chan string, 1)
	go func() {
		resp, err := http.Get(base + "/slow")
		if err != nil {
			slowDone <- "error: " + err.Error()
			return
		}
		defer resp.Body.Close()
		data, _ := io.ReadAll(resp.Body)
		slowDone <- string(data)
	}()
	select {
	case <-slowStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("slow request did not start")
	}

	shutdownDone := make(chan error, 1)
	start := time.Now()
	go func() {
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		shutdownDone <- srv.Shutdown(shutdownCtx)
	}()

	// The open stream must not hold Shutdown: it ends at once even while the
	// normal request is still running.
	streamEnded := make(chan error, 1)
	go func() {
		defer streamResp.Body.Close()
		_, err := io.Copy(io.Discard, reader)
		streamEnded <- err
	}()
	select {
	case <-streamEnded:
	case <-time.After(3 * time.Second):
		t.Fatal("open event stream held shutdown past 3 seconds")
	}
	select {
	case err := <-shutdownDone:
		t.Fatalf("Shutdown returned (%v) before the in-progress request finished", err)
	case <-time.After(100 * time.Millisecond):
	}
	releaseInProgress()
	select {
	case got := <-slowDone:
		if got != "finished" {
			t.Errorf("in-progress request body = %q, want finished", got)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("in-progress request did not finish during shutdown")
	}
	select {
	case err := <-shutdownDone:
		if err != nil {
			t.Errorf("Shutdown: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Shutdown did not return after the request finished")
	}
	if elapsed := time.Since(start); elapsed > 3*time.Second {
		t.Errorf("Shutdown took %s with an open event stream, want under 3s", elapsed)
	}
	if err := <-serveErr; err != nil {
		t.Errorf("Serve: %v", err)
	}
}
