package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/bulkhead-labs/merge-checkers/internal/doctor"
	gh "github.com/bulkhead-labs/merge-checkers/internal/github"
	"github.com/bulkhead-labs/merge-checkers/internal/signer"
)

func s259FakeMintSigner(t *testing.T, status int, code string) *signer.Client {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/problem+json")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"type": "about:blank", "title": http.StatusText(status), "status": status, "code": code,
		})
	}))
	t.Cleanup(srv.Close)
	client, err := signer.NewClient(srv.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	return client
}

func TestS_259_8_DoctorTokenClassification(t *testing.T) {
	ghClient, err := gh.New("http://127.0.0.1:1", nil)
	if err != nil {
		t.Fatal(err)
	}
	run := func(client *signer.Client) doctor.ReportFinding {
		t.Helper()
		rep, err := doctor.Run(t.Context(), doctor.Request{
			Org: "acme", Repo: "acme/app",
			Client: ghClient, Tokens: signerDoctorTokens{client: client},
		})
		if err != nil {
			t.Fatalf("doctor.Run: %v", err)
		}
		for _, f := range rep.Findings {
			if f.ID == doctor.ProbeAppInstallation {
				return f
			}
		}
		t.Fatalf("MC-D-010 missing from %+v", rep.Findings)
		return doctor.ReportFinding{}
	}

	unavailable := run(s259FakeMintSigner(t, http.StatusBadGateway, "github_unavailable"))
	if unavailable.Status != doctor.StatusUnknown || unavailable.Evidence != "the signer or GitHub didn't answer" {
		t.Errorf("github_unavailable MC-D-010 = %+v, want unknown with didn't-answer evidence", unavailable)
	}
	refused := run(s259FakeMintSigner(t, http.StatusBadGateway, "github_error"))
	if refused.Status != doctor.StatusFinding || !strings.Contains(refused.Evidence, "signer refused") {
		t.Errorf("github_error MC-D-010 = %+v, want finding", refused)
	}
	missing := run(s259FakeMintSigner(t, http.StatusNotFound, "not_found"))
	if missing.Status != doctor.StatusFinding || !strings.Contains(missing.Evidence, "not installed") {
		t.Errorf("not_found MC-D-010 = %+v, want not-installed finding", missing)
	}
}
