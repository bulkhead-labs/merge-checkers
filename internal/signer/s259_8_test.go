package signer

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"
)

func isMintAppPath(r *http.Request) bool {
	p := r.URL.Path
	return strings.Contains(p, "/installation") || strings.HasSuffix(p, "/access_tokens")
}

func TestS_259_8_MintUnavailableVsRefused(t *testing.T) {
	t.Run("5xx and 429 are github_unavailable", func(t *testing.T) {
		for _, status := range []int{http.StatusInternalServerError, http.StatusServiceUnavailable, http.StatusBadGateway, http.StatusTooManyRequests} {
			status := status
			env := newTestEnv(t, func(next http.Handler) http.Handler {
				return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if !isMintAppPath(r) {
						next.ServeHTTP(w, r)
						return
					}
					w.WriteHeader(status)
					_, _ = w.Write([]byte(`{"message":"unavailable"}`))
				})
			})
			_, apiErr := env.service.MintReadToken(context.Background(), MintRequest{Repo: "acme/app", Purpose: "doctor"})
			if apiErr == nil || apiErr.Status != 502 || apiErr.Code != "github_unavailable" {
				t.Errorf("GitHub %d = %+v, want 502 github_unavailable", status, apiErr)
			}
		}
	})

	t.Run("timeout is github_unavailable", func(t *testing.T) {
		env := newTestEnv(t, func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if !isMintAppPath(r) {
					next.ServeHTTP(w, r)
					return
				}
				select {
				case <-r.Context().Done():
				case <-time.After(2 * time.Second):
				}
			})
		})
		ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
		defer cancel()
		_, apiErr := env.service.MintReadToken(ctx, MintRequest{Repo: "acme/app", Purpose: "doctor"})
		if apiErr == nil || apiErr.Status != 502 || apiErr.Code != "github_unavailable" {
			t.Fatalf("timeout = %+v, want 502 github_unavailable", apiErr)
		}
	})

	t.Run("403 stays github_error so a suspended App is a finding", func(t *testing.T) {
		env := newTestEnv(t, func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if !isMintAppPath(r) {
					next.ServeHTTP(w, r)
					return
				}
				w.WriteHeader(http.StatusForbidden)
				_, _ = w.Write([]byte(`{"message":"This installation has been suspended"}`))
			})
		})
		_, apiErr := env.service.MintReadToken(context.Background(), MintRequest{Repo: "acme/app", Purpose: "doctor"})
		if apiErr == nil || apiErr.Status != 502 || apiErr.Code != "github_error" {
			t.Fatalf("403 = %+v, want 502 github_error", apiErr)
		}
	})

	t.Run("404 stays not_found", func(t *testing.T) {
		env := newTestEnv(t, nil)
		_, apiErr := env.service.MintReadToken(context.Background(), MintRequest{Repo: "acme/missing", Purpose: "doctor"})
		if apiErr == nil || apiErr.Status != 404 || apiErr.Code != "not_found" {
			t.Fatalf("uninstalled repo = %+v, want 404 not_found", apiErr)
		}
	})

	t.Run("settle keeps github_error for 5xx", func(t *testing.T) {
		apiErr := mapGitHubError("post check run", &timeoutError{})
		if apiErr == nil || apiErr.Status != 502 || apiErr.Code != "github_error" {
			t.Fatalf("settle mapping = %+v, want 502 github_error", apiErr)
		}
	})
}

type timeoutError struct{}

func (*timeoutError) Error() string { return "timeout" }
func (*timeoutError) Timeout() bool { return true }

var _ error = (*timeoutError)(nil)
