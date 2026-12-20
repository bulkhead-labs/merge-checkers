// Package httpapi serves the REST API generated from api/openapi.yaml.
package httpapi

import (
	"context"
	"errors"
	"io/fs"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/bulkhead-labs/merge-checkers/internal/api"
	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
	"github.com/bulkhead-labs/merge-checkers/internal/webui"
)

const (
	defaultPollInterval      = time.Second
	defaultKeepAliveInterval = 15 * time.Second
	defaultWriteTimeout      = 30 * time.Second
	defaultMaxStreams        = 64
)

// Options tunes the SSE server. Tests shorten the intervals; roles never read
// these from the environment.
type Options struct {
	PollInterval      time.Duration
	KeepAliveInterval time.Duration
	WriteTimeout      time.Duration
	MaxStreams        int
	// UIFS is the embedded UI filesystem. Tests inject a deterministic
	// filesystem; nil uses the embedded UI (placeholder in a clean checkout).
	UIFS fs.FS
}

// DefaultOptions returns the production defaults: poll every 1s, keepalive
// every 15s, a 30s per-write deadline and at most 64 concurrent streams.
func DefaultOptions() Options {
	return Options{
		PollInterval:      defaultPollInterval,
		KeepAliveInterval: defaultKeepAliveInterval,
		WriteTimeout:      defaultWriteTimeout,
		MaxStreams:        defaultMaxStreams,
	}
}

func (o Options) withDefaults() Options {
	if o.PollInterval <= 0 {
		o.PollInterval = defaultPollInterval
	}
	if o.KeepAliveInterval <= 0 {
		o.KeepAliveInterval = defaultKeepAliveInterval
	}
	if o.WriteTimeout <= 0 {
		o.WriteTimeout = defaultWriteTimeout
	}
	if o.MaxStreams <= 0 {
		o.MaxStreams = defaultMaxStreams
	}
	return o
}

// Server implements the generated API server interface.
type Server struct {
	service       *api.Service
	authenticator *api.Authenticator
	opts          Options

	streamsMu     sync.Mutex
	activeStreams int
}

// NewServer returns a Server backed by pool.
func NewServer(pool *pgxpool.Pool, opts Options) *Server {
	return &Server{
		service:       api.NewService(pool),
		authenticator: api.NewAuthenticator(pool),
		opts:          opts.withDefaults(),
	}
}

type principalKey struct{}

// PrincipalFromContext returns the authenticated principal placed by Auth.
func PrincipalFromContext(ctx context.Context) (api.Principal, bool) {
	p, ok := ctx.Value(principalKey{}).(api.Principal)
	return p, ok
}

// Auth authenticates the bearer token on every /v1 request before routing or
// parameter binding, stores the Principal in the request context, and refuses
// an operation whose table scope the token lacks.
func (s *Server) Auth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token, ok := bearerToken(r)
		if !ok {
			unauthorized(w)
			return
		}
		p, err := s.authenticator.Authenticate(r.Context(), token)
		if err != nil {
			if errors.Is(err, api.ErrUnauthenticated) {
				unauthorized(w)
				return
			}
			writeProblem(w, http.StatusInternalServerError, apigen.Internal, "internal error")
			return
		}
		if scope, known := api.RequiredScope(r.Method, r.URL.Path); known && !p.Scope.Allows(scope) {
			writeProblem(w, http.StatusForbidden, apigen.InsufficientScope, "token scope does not allow this operation")
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), principalKey{}, p)))
	})
}

// RequireScope wraps a handler and refuses a principal whose scope does not
// allow required. The real routes also check the same scope through
// operationScopes and the service layer; tests use this on a synthetic
// propose route.
func (s *Server) RequireScope(required api.Scope, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p, ok := PrincipalFromContext(r.Context())
		if !ok {
			unauthorized(w)
			return
		}
		if !p.Scope.Allows(required) {
			writeProblem(w, http.StatusForbidden, apigen.InsufficientScope, "token scope does not allow this operation")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func bearerToken(r *http.Request) (string, bool) {
	values := r.Header.Values("Authorization")
	if len(values) != 1 {
		return "", false
	}
	scheme, token, ok := strings.Cut(values[0], " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") || token == "" || strings.ContainsAny(token, " \t,") {
		return "", false
	}
	return token, true
}

func unauthorized(w http.ResponseWriter) {
	w.Header().Set("WWW-Authenticate", "Bearer")
	writeProblem(w, http.StatusUnauthorized, apigen.Unauthenticated, "authentication required")
}

// Handler returns the root handler serving /v1 with bearer authentication
// wrapped around the whole /v1 mux.
func (s *Server) Handler() http.Handler {
	apiMux := http.NewServeMux()
	apigen.HandlerWithOptions(s, apigen.StdHTTPServerOptions{
		BaseURL:          "/v1",
		BaseRouter:       apiMux,
		ErrorHandlerFunc: generatedParamError,
	})
	// The generated mux only registers method-qualified operation patterns.
	// Path-only fallbacks turn method mismatches and unknown paths into
	// problem+json responses.
	for _, pattern := range []string{
		"/v1/events",
		"/v1/prs",
		"/v1/prs/{owner}/{repo}/{number}",
		"/v1/decisions/{decision_id}",
	} {
		apiMux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Allow", http.MethodGet)
			writeProblem(w, http.StatusMethodNotAllowed, apigen.MethodNotAllowed, "method not allowed")
		})
	}
	apiMux.HandleFunc("/v1/", func(w http.ResponseWriter, r *http.Request) {
		writeProblem(w, http.StatusNotFound, apigen.NotFound, "not found")
	})

	root := http.NewServeMux()
	root.Handle("/v1/", s.Auth(apiMux))
	root.Handle("/", webui.NewHandler(s.opts.UIFS))
	return root
}
