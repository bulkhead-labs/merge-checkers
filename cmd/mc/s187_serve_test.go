package main

import (
	"bytes"
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/bulkhead-labs/merge-checkers/internal/flow"
	"github.com/bulkhead-labs/merge-checkers/internal/signer"
)

func TestS_187_SignerSettlerLogsTerminal400WithoutDetails(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/problem+json")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"type":"about:blank","title":"Bad Request","status":400,"code":"invalid_request","detail":"secret detail that must not be logged"}`))
	}))
	defer srv.Close()
	client, err := signer.NewClient(srv.URL, srv.Client())
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	settler := signerSettler{client: client, logger: logger}
	err = settler.Settle(context.Background(), flow.SettleTarget{
		Org: "acme", Repo: "acme/app", PR: 7, BaseRef: "main", DecisionID: "dec-1",
	})
	if err != nil {
		t.Fatalf("Settle 400 = %v, want terminal nil", err)
	}
	out := buf.String()
	for _, want := range []string{`"msg":"signer settle refused as terminal"`, `"status":400`, `"code":"invalid_request"`, `"repo":"acme/app"`, `"pr":7`, `"base_ref":"main"`, `"decision_id":"dec-1"`} {
		if !strings.Contains(out, want) {
			t.Errorf("log missing %q: %s", want, out)
		}
	}
	if strings.Contains(out, "secret detail") {
		t.Errorf("log leaked signer detail: %s", out)
	}
}
