// Package httpapi serves the REST API generated from api/openapi.yaml.
package httpapi

import (
	"context"
	"errors"
	"io/fs"
	"net/http"
	"sort"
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

// sessionKey marks a context that already carries an authenticated browser
// session. Until #55 verifies the __Host-mc_session cookie nothing in
// production populates it; in-package tests inject it to exercise the
// session-only route stubs behind the real credential gate. No HTTP input can
// set a context value, so this is not a request-reachable bypass.
type sessionKey struct{}

func hasSession(ctx context.Context) bool {
	v, _ := ctx.Value(sessionKey{}).(bool)
	return v
}

// Auth authenticates and authorizes every /v1 request before routing or
// parameter binding. It looks up the matched operation in the credential
// table: operations declaring no credential are public; operations declaring
// only session reject a bearer with 403 insufficient_scope and require the
// session seam; operations declaring bearer accept a valid token with enough
// scope (or a session until #55 wires cookies). A valid bearer presented to
// an operation that does not declare bearer is always 403 insufficient_scope;
// a missing, malformed, expired or revoked bearer is 401 unauthenticated.
func (s *Server) Auth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		op, known := api.LookupOperation(r.Method, r.URL.Path)
		hasAuth := len(r.Header.Values("Authorization")) > 0
		var (
			principal api.Principal
			authErr   error
		)
		if hasAuth {
			token, ok := bearerToken(r)
			if !ok {
				authErr = api.ErrUnauthenticated
			} else {
				principal, authErr = s.authenticator.Authenticate(r.Context(), token)
			}
			if authErr != nil {
				if errors.Is(authErr, api.ErrUnauthenticated) {
					unauthorized(w)
					return
				}
				writeProblem(w, http.StatusInternalServerError, apigen.ProblemCodeInternal, "internal error")
				return
			}
		}

		if known {
			if hasAuth {
				if !op.AllowsBearer() || !principal.Scope.Allows(op.BearerScope) {
					writeProblem(w, http.StatusForbidden, apigen.ProblemCodeInsufficientScope, "token scope does not allow this operation")
					return
				}
				next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), principalKey{}, principal)))
				return
			}
			if op.Public() {
				next.ServeHTTP(w, r)
				return
			}
			if op.AllowsSession() && hasSession(r.Context()) {
				next.ServeHTTP(w, r)
				return
			}
			unauthorized(w)
			return
		}

		// No operation matches this method+path (an unknown path, a wrong
		// method, or a synthetic route): authenticate any bearer as before and
		// let the mux produce 404/405 or the synthetic handler.
		if hasAuth {
			next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), principalKey{}, principal)))
			return
		}
		if hasSession(r.Context()) {
			next.ServeHTTP(w, r)
			return
		}
		unauthorized(w)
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
			writeProblem(w, http.StatusForbidden, apigen.ProblemCodeInsufficientScope, "token scope does not allow this operation")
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
	writeProblem(w, http.StatusUnauthorized, apigen.ProblemCodeUnauthenticated, "authentication required")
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
	// Path-only fallbacks generated from the credential table turn method
	// mismatches and unknown paths into problem+json responses with an exact
	// Allow header covering every operation declared for the path.
	byPath := map[string]map[string]bool{}
	for _, op := range api.OperationScopes() {
		if byPath[op.Path] == nil {
			byPath[op.Path] = map[string]bool{}
		}
		byPath[op.Path][op.Method] = true
	}
	patterns := make([]string, 0, len(byPath))
	for pattern := range byPath {
		patterns = append(patterns, pattern)
	}
	sort.Strings(patterns)
	methodOrder := []string{
		http.MethodGet,
		http.MethodPost,
		http.MethodPut,
		http.MethodPatch,
		http.MethodDelete,
		http.MethodHead,
		http.MethodOptions,
	}
	for _, pattern := range patterns {
		allowed := make([]string, 0, len(byPath[pattern]))
		for _, method := range methodOrder {
			if byPath[pattern][method] {
				allowed = append(allowed, method)
			}
		}
		allow := strings.Join(allowed, ", ")
		apiMux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Allow", allow)
			writeProblem(w, http.StatusMethodNotAllowed, apigen.ProblemCodeMethodNotAllowed, "method not allowed")
		})
	}
	apiMux.HandleFunc("/v1/", func(w http.ResponseWriter, r *http.Request) {
		writeProblem(w, http.StatusNotFound, apigen.ProblemCodeNotFound, "not found")
	})

	root := http.NewServeMux()
	root.Handle("/v1/", s.Auth(apiMux))
	root.Handle("/", webui.NewHandler(s.opts.UIFS))
	return root
}
