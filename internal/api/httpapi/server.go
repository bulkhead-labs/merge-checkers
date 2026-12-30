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
	"github.com/bulkhead-labs/merge-checkers/internal/authz"
	"github.com/bulkhead-labs/merge-checkers/internal/blob"
	"github.com/bulkhead-labs/merge-checkers/internal/blob/pgblob"
	"github.com/bulkhead-labs/merge-checkers/internal/doctor"
	"github.com/bulkhead-labs/merge-checkers/internal/enroll"
	"github.com/bulkhead-labs/merge-checkers/internal/github"
	"github.com/bulkhead-labs/merge-checkers/internal/mds3"
	"github.com/bulkhead-labs/merge-checkers/internal/queue"
	"github.com/bulkhead-labs/merge-checkers/internal/webui"
)

const (
	defaultPollInterval      = time.Second
	defaultKeepAliveInterval = 15 * time.Second
	defaultWriteTimeout      = 30 * time.Second
	defaultMaxStreams        = 64
)

// Options tunes the HTTP server. Tests shorten intervals and inject clock/TTLs;
// roles never read these from the environment.
type Options struct {
	PollInterval      time.Duration
	KeepAliveInterval time.Duration
	WriteTimeout      time.Duration
	MaxStreams        int
	// UIFS is the embedded UI filesystem. Tests inject a deterministic
	// filesystem; nil uses the embedded UI (placeholder in a clean checkout).
	UIFS fs.FS
	// Now supplies the clock for session/challenge expiry. Nil means time.Now.
	Now func() time.Time
	// SessionTTL is the absolute browser session lifetime (12h default).
	SessionTTL time.Duration
	// SignInChallengeTTL is how long a sign-in challenge stays valid (5m default).
	SignInChallengeTTL time.Duration
	// OAuth is the GitHub App user OAuth client for enrollment GitHub linking.
	// Nil keeps enrollment link operations fail-closed 500.
	OAuth *github.OAuth
	// InviteTTL is how long an enrollment invite stays valid (15m default).
	InviteTTL time.Duration
	// EnrollChallengeTTL is how long a registration challenge stays valid
	// (10m default).
	EnrollChallengeTTL time.Duration
	// OAuthCookieTTL is how long the sealed __Host-mc_oauth cookie lives.
	OAuthCookieTTL time.Duration
	// ProofCookieTTL is how long the sealed __Host-mc_enroll sign-in proof
	// cookie lives (also capped by the invite expiry).
	ProofCookieTTL time.Duration
	// MDS3 verifies offline FIDO metadata and direct attestation for
	// allowlisted AAGUIDs during enrollment. Nil fails closed when a policy
	// allowlist applies; tests inject synthetic fixtures and roots.
	MDS3 *mds3.Verifier
	// Producer enqueues flow jobs (decision.combine on release approval).
	// Tests pass a real queue producer; nil makes approvals fail closed 500.
	Producer *queue.Client
	// Blobs is the content-addressed blob store used by getPRContent. Nil
	// defaults to a pgblob store over the server's pool.
	Blobs blob.Store
	// DoctorClient and DoctorTokens are the existing GitHub read client and
	// signer doctor-purpose token source used by runDoctor. Nil fails closed.
	DoctorClient *github.Client
	DoctorTokens doctor.TokenSource
	// DoctorAppID is the pinned GitHub App id for the doctor check-pin probe.
	DoctorAppID int64
}

// DefaultOptions returns the production defaults: poll every 1s, keepalive
// every 15s, a 30s per-write deadline, at most 64 concurrent streams, a 12h
// session TTL, a 5m sign-in challenge TTL and the system clock.
func DefaultOptions() Options {
	return Options{
		PollInterval:       defaultPollInterval,
		KeepAliveInterval:  defaultKeepAliveInterval,
		WriteTimeout:       defaultWriteTimeout,
		MaxStreams:         defaultMaxStreams,
		Now:                time.Now,
		SessionTTL:         api.DefaultSessionTTL,
		SignInChallengeTTL: api.DefaultChallengeTTL,
		InviteTTL:          enroll.DefaultInviteTTL,
		EnrollChallengeTTL: enroll.DefaultChallengeTTL,
		OAuthCookieTTL:     enroll.DefaultOAuthCookieTTL,
		ProofCookieTTL:     enroll.DefaultProofCookieTTL,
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
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.SessionTTL <= 0 {
		o.SessionTTL = api.DefaultSessionTTL
	}
	if o.SignInChallengeTTL <= 0 {
		o.SignInChallengeTTL = api.DefaultChallengeTTL
	}
	if o.InviteTTL <= 0 {
		o.InviteTTL = enroll.DefaultInviteTTL
	}
	if o.EnrollChallengeTTL <= 0 {
		o.EnrollChallengeTTL = enroll.DefaultChallengeTTL
	}
	if o.OAuthCookieTTL <= 0 {
		o.OAuthCookieTTL = enroll.DefaultOAuthCookieTTL
	}
	if o.ProofCookieTTL <= 0 {
		o.ProofCookieTTL = enroll.DefaultProofCookieTTL
	}
	return o
}

// Server implements the generated API server interface.
type Server struct {
	service       *api.Service
	signIn        *api.SignInService
	enroll        *enroll.Service
	authenticator *api.Authenticator
	csrf          *http.CrossOriginProtection
	opts          Options

	streamsMu     sync.Mutex
	activeStreams int

	streamsClosed    chan struct{}
	closeStreamsOnce sync.Once
}

// CloseStreams ends every open event stream so a server shutdown does not wait
// for them. Ordinary requests already in progress are unaffected. It is safe
// to call more than once.
func (s *Server) CloseStreams() {
	if s == nil {
		return
	}
	s.closeStreamsOnce.Do(func() {
		if s.streamsClosed != nil {
			close(s.streamsClosed)
		}
	})
}

func (s *Server) streamClosed() <-chan struct{} {
	if s == nil {
		return nil
	}
	return s.streamsClosed
}

// NewServer returns a Server backed by pool.
func NewServer(pool *pgxpool.Pool, opts Options) *Server {
	opts = opts.withDefaults()
	blobs := opts.Blobs
	if blobs == nil {
		if store, err := pgblob.New(pool); err == nil {
			blobs = store
		}
	}
	enrollService := enroll.NewService(pool, enroll.Options{Now: opts.Now, OAuth: opts.OAuth, InviteTTL: opts.InviteTTL, ChallengeTTL: opts.EnrollChallengeTTL, OAuthCookieTTL: opts.OAuthCookieTTL, ProofCookieTTL: opts.ProofCookieTTL, MDS3: opts.MDS3})
	return &Server{
		service: api.NewServiceWithOptions(pool, api.Options{
			Now: opts.Now, Producer: opts.Producer, Blobs: blobs,
			DoctorClient: opts.DoctorClient, DoctorTokens: opts.DoctorTokens, DoctorAppID: opts.DoctorAppID,
			Enroll: enrollService,
		}),
		signIn:        api.NewSignInService(pool, api.SignInOptions{Now: opts.Now, SessionTTL: opts.SessionTTL, ChallengeTTL: opts.SignInChallengeTTL}),
		enroll:        enrollService,
		authenticator: api.NewAuthenticatorWithClock(pool, opts.Now),
		csrf:          http.NewCrossOriginProtection(),
		opts:          opts,
		streamsClosed: make(chan struct{}),
	}
}

// Service returns the shared service layer used by the /v1 handlers. Other
// front doors (the MCP handler) call the same instance so every tool goes
// through the one door and its authorization checks.
func (s *Server) Service() *api.Service { return s.service }

// Authenticator returns the bearer/session authenticator shared with other
// front doors (the MCP handler revalidates bearer tokens through it).
func (s *Server) Authenticator() *api.Authenticator { return s.authenticator }

type principalKey struct{}

// PrincipalFromContext returns the authenticated principal placed by Auth.
func PrincipalFromContext(ctx context.Context) (api.Principal, bool) {
	p, ok := ctx.Value(principalKey{}).(api.Principal)
	return p, ok
}

// Auth authenticates and authorizes every /v1 request before routing or
// parameter binding. A request presents either a bearer token or the browser
// session cookie, never both. Public operations ignore any session cookie.
// Session-authenticated writes require http.CrossOriginProtection and an exact
// Origin matching the org's verified gate.rp_configured origin.
func (s *Server) Auth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		op, known := api.LookupOperation(r.Method, r.URL.Path)
		hasAuth := len(r.Header.Values("Authorization")) > 0
		cookieValue, hasCookie, cookieBad := readSessionCookie(r)
		if hasAuth && hasCookie {
			writeProblem(w, http.StatusBadRequest, apigen.ProblemCodeInvalidParameter, "cookie and bearer credentials are mutually exclusive")
			return
		}
		if cookieBad {
			writeProblem(w, http.StatusBadRequest, apigen.ProblemCodeInvalidParameter, "malformed session cookie")
			return
		}
		if hasAuth {
			token, ok := bearerToken(r)
			var (
				principal api.Principal
				authErr   error
			)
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
			if known && (!op.AllowsBearer() || !api.ScopeAllowsPermission(principal.Scope, op.Permission)) {
				writeProblem(w, http.StatusForbidden, apigen.ProblemCodeInsufficientScope, "token scope does not allow this operation")
				return
			}
			p := principal
			if !s.crossOriginCheck(w, r, &p) {
				return
			}
			next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), principalKey{}, principal)))
			return
		}
		if known && op.Public() {
			if !s.crossOriginCheck(w, r, nil) {
				return
			}
			next.ServeHTTP(w, r)
			return
		}
		if hasCookie {
			principal, err := s.authenticator.AuthenticateSession(r.Context(), cookieValue)
			if err != nil {
				writeAuthError(w, err)
				return
			}
			if known && !op.AllowsSession() {
				writeProblem(w, http.StatusForbidden, apigen.ProblemCodeForbidden, "session does not allow this operation")
				return
			}
			p := principal
			if !s.crossOriginCheck(w, r, &p) {
				return
			}
			next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), principalKey{}, principal)))
			return
		}
		if known {
			unauthorized(w)
			return
		}
		unauthorized(w)
	})
}

func writeAuthError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, api.ErrInvalidParameter):
		writeProblem(w, http.StatusBadRequest, apigen.ProblemCodeInvalidParameter, "invalid request parameter")
	case errors.Is(err, api.ErrUnauthenticated):
		unauthorized(w)
	case errors.Is(err, api.ErrInsufficientScope):
		writeProblem(w, http.StatusForbidden, apigen.ProblemCodeInsufficientScope, "token scope does not allow this operation")
	case errors.Is(err, api.ErrForbidden):
		writeProblem(w, http.StatusForbidden, apigen.ProblemCodeForbidden, "caller is not allowed to perform this operation")
	case errors.Is(err, api.ErrChainInvalid):
		writeProblem(w, http.StatusInternalServerError, apigen.ProblemCodeChainInvalid, "event log chain verification failed")
	default:
		writeProblem(w, http.StatusInternalServerError, apigen.ProblemCodeInternal, "internal error")
	}
}

func isSafeMethod(method string) bool {
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return true
	default:
		return false
	}
}

// crossOriginCheck applies http.CrossOriginProtection and the exact gate
// Origin requirement to session-authenticated browser writes. Bearer and
// public writes keep their API-client behavior and need no Origin header.
func (s *Server) crossOriginCheck(w http.ResponseWriter, r *http.Request, p *api.Principal) bool {
	if isSafeMethod(r.Method) {
		return true
	}
	if p == nil || p.Kind != api.KindSession {
		return true
	}
	if err := s.csrf.Check(r); err != nil {
		writeProblem(w, http.StatusForbidden, apigen.ProblemCodeForbidden, "cross-origin request refused")
		return false
	}
	origin, err := s.authenticator.VerifiedRPOrigin(r.Context(), p.Org)
	if err != nil {
		writeAuthError(w, err)
		return false
	}
	values := r.Header.Values("Origin")
	if len(values) != 1 || values[0] != origin {
		writeProblem(w, http.StatusForbidden, apigen.ProblemCodeForbidden, "origin does not match")
		return false
	}
	return true
}

// readSessionCookie extracts the __Host-mc_session cookie strictly. Duplicate
// or malformed cookie pairs are reported so Auth can return 400 invalid_parameter.
func readSessionCookie(r *http.Request) (value string, present, malformed bool) {
	count := 0
	for _, header := range r.Header.Values("Cookie") {
		for _, part := range strings.Split(header, ";") {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			name, val, ok := strings.Cut(part, "=")
			name = strings.TrimSpace(name)
			if !ok || name == "" || strings.ContainsAny(name, " \t\r\n\"\\") {
				malformed = true
				continue
			}
			if name != api.SessionCookieName {
				continue
			}
			present = true
			if strings.ContainsAny(val, " \t\r\n\"\\,") {
				malformed = true
				continue
			}
			if count == 0 {
				value = val
			}
			count++
			if count > 1 {
				malformed = true
			}
		}
	}
	return value, present, malformed
}

// RequirePermission wraps a handler and refuses a principal that lacks the
// given authz permission. The real routes also check the same permission
// through operationScopes and the service layer; tests use this on a synthetic
// propose route.
func (s *Server) RequirePermission(required authz.Permission, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p, ok := PrincipalFromContext(r.Context())
		if !ok {
			unauthorized(w)
			return
		}
		if err := s.service.RequirePermission(r.Context(), p, required); err != nil {
			writeServiceError(w, err)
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

// Handler returns the root handler serving /v1 with bearer/session
// authentication wrapped around the whole /v1 mux.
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
