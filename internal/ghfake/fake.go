package ghfake

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/exec"
	"sync"
	"time"
)

// Config configures a ghfake instance. StateDir is required and has no
// default, so parallel tasks never share state.
type Config struct {
	StateDir string
	Now      func() time.Time
	Logger   *slog.Logger
	GitPath  string
	// ControlToken guards the /_ghfake/v1/ control surface. It is set by the
	// process runner from stdin and is never written to disk, logs, argv or
	// the environment. In-process callers normally use the Go control methods
	// directly; without a token the HTTP control surface refuses requests.
	ControlToken string
}

// Fake is one ghfake instance: state store, git runner and HTTP handler.
type Fake struct {
	cfg          Config
	nowFunc      func() time.Time
	log          *slog.Logger
	git          *gitRunner
	controlToken string

	mu    sync.Mutex
	store *stateStore

	repoLocksMu sync.Mutex
	repoLocks   map[string]*sync.Mutex

	subsMu sync.Mutex
	subs   []func(Event)

	hookSecrets map[int64]string
	appSecrets  map[int64]string
	wh          *webhookWorker

	nextRefActor *refActorOverride
	activityLags map[string]int

	oauthMu      sync.Mutex
	oauthPending map[string]*oauthPendingRequest
	oauthCodes   map[string]*oauthAuthCode

	manifestMu      sync.Mutex
	manifestPending map[string]*manifestPending

	closed bool
}

// Open opens or creates ghfake state in cfg.StateDir, taking an exclusive
// lock on the directory.
func Open(cfg Config) (*Fake, error) {
	if cfg.StateDir == "" {
		return nil, errors.New("ghfake: Config.StateDir is required")
	}
	gitPath := cfg.GitPath
	if gitPath == "" {
		found, err := exec.LookPath("git")
		if err != nil {
			return nil, fmt.Errorf("ghfake: git not found on PATH: %w", err)
		}
		gitPath = found
	} else if _, err := os.Stat(gitPath); err != nil {
		return nil, fmt.Errorf("ghfake: git binary %q: %w", gitPath, err)
	}
	store, err := openStateStore(cfg.StateDir)
	if err != nil {
		return nil, err
	}
	gitRunner := &gitRunner{path: gitPath, stateDir: cfg.StateDir}
	if err := gitRunner.checkVersion(); err != nil {
		store.close()
		return nil, err
	}
	nowFunc := cfg.Now
	if nowFunc == nil {
		nowFunc = time.Now
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	f := &Fake{
		cfg:             cfg,
		nowFunc:         nowFunc,
		log:             logger,
		git:             gitRunner,
		controlToken:    cfg.ControlToken,
		store:           store,
		repoLocks:       map[string]*sync.Mutex{},
		hookSecrets:     map[int64]string{},
		appSecrets:      map[int64]string{},
		activityLags:    map[string]int{},
		oauthPending:    map[string]*oauthPendingRequest{},
		oauthCodes:      map[string]*oauthAuthCode{},
		manifestPending: map[string]*manifestPending{},
	}
	f.wh = newWebhookWorker(f)
	return f, nil
}

// Now returns the fake's clock.
func (f *Fake) Now() time.Time { return f.nowFunc() }

// StateDir returns the directory holding bare repos and state.json.
func (f *Fake) StateDir() string { return f.store.dir }

// Close releases the state directory lock. It is safe to call more than once.
func (f *Fake) Close() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed {
		return nil
	}
	f.closed = true
	f.stopWebhookWorker()
	f.store.close()
	return nil
}

// Handler returns the HTTP handler serving /api/v3/, git smart HTTP and the
// control surface.
func (f *Fake) Handler() http.Handler {
	return http.HandlerFunc(f.serveHTTP)
}

// Subscribe registers a callback for push, pull_request and check_run events.
// The returned function unsubscribes.
func (f *Fake) Subscribe(fn func(Event)) func() {
	f.subsMu.Lock()
	defer f.subsMu.Unlock()
	idx := len(f.subs)
	f.subs = append(f.subs, fn)
	cancelled := false
	return func() {
		f.subsMu.Lock()
		defer f.subsMu.Unlock()
		if cancelled || idx >= len(f.subs) {
			return
		}
		cancelled = true
		f.subs[idx] = nil
	}
}

func (f *Fake) emit(ev Event) {
	f.subsMu.Lock()
	subs := make([]func(Event), len(f.subs))
	copy(subs, f.subs)
	f.subsMu.Unlock()
	for _, fn := range subs {
		if fn != nil {
			fn(ev)
		}
	}
	f.enqueueWebhookEvent(ev)
}

// persistLocked saves state; callers hold f.mu.
func (f *Fake) persistLocked() error {
	return f.store.writeLocked()
}

func (f *Fake) repoLock(key string) func() {
	f.repoLocksMu.Lock()
	m, ok := f.repoLocks[key]
	if !ok {
		m = &sync.Mutex{}
		f.repoLocks[key] = m
	}
	f.repoLocksMu.Unlock()
	m.Lock()
	return m.Unlock
}

// Lookup helpers. Callers hold f.mu unless noted.

func (f *Fake) orgLocked(login string) *Org {
	if o, ok := f.store.state.Orgs[lower(login)]; ok {
		return o
	}
	return nil
}

func (f *Fake) userLocked(login string) *User {
	if u, ok := f.store.state.Users[lower(login)]; ok {
		return u
	}
	return nil
}

func (f *Fake) repoByOwnerNameLocked(owner, name string) *Repo {
	return f.store.state.Repos[repoKey(owner, name)]
}

func (f *Fake) repoByIDLocked(id int64) *Repo {
	for _, r := range f.store.state.Repos {
		if r.ID == id {
			return r
		}
	}
	return nil
}

func (f *Fake) userByLogin(login string) *User {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.userLocked(login)
}
