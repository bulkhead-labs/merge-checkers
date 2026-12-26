package ghfake

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

const stateVersion = 1

// State is everything ghfake persists under <state-dir>/state.json. It never
// contains a plaintext token: only SHA-256 hashes and expiries are kept.
type State struct {
	Version           int                          `json:"version"`
	NextID            map[string]int64             `json:"next_id"`
	Orgs              map[string]*Org              `json:"orgs"`
	Users             map[string]*User             `json:"users"`
	Apps              map[int64]*App               `json:"apps"`
	Installations     map[int64]*Installation      `json:"installations"`
	Repos             map[string]*Repo             `json:"repos"`
	PullRequests      map[string]*PullRequest      `json:"pull_requests"`
	Reviews           map[string][]*PullReview     `json:"reviews,omitempty"`
	CheckRuns         map[string]*CheckRun         `json:"check_runs"`
	Tokens            map[string]*TokenRecord      `json:"tokens"`
	RateLimits        map[string]*RateLimit        `json:"rate_limits"`
	OrgRoles          map[string]map[string]string `json:"org_roles"`
	RepoRoles         map[string]map[string]string `json:"repo_roles"`
	Rulesets          map[int64]*Ruleset           `json:"rulesets"`
	BranchProtections map[string]*BranchProtection `json:"branch_protections,omitempty"`
	Hooks             map[int64]*Hook              `json:"hooks"`
	AppHookConfig     map[int64]*AppHookConfig     `json:"app_hook_config"`
	Activities        map[string][]*Activity       `json:"activities,omitempty"`
}

// Ruleset is a repository ruleset stored by ghfake. Only rules ghfake can
// enforce are ever stored; see rulesets.go.
type Ruleset struct {
	ID           int64             `json:"id"`
	Repo         string            `json:"repo,omitempty"`
	Org          string            `json:"org,omitempty"`
	Name         string            `json:"name"`
	Target       string            `json:"target"`
	SourceType   string            `json:"source_type"`
	Source       string            `json:"source"`
	Enforcement  string            `json:"enforcement"`
	BypassActors []BypassActor     `json:"bypass_actors"`
	Conditions   RulesetConditions `json:"conditions"`
	Rules        []RulesetRule     `json:"rules"`
	CreatedAt    time.Time         `json:"created_at"`
	UpdatedAt    time.Time         `json:"updated_at"`
}

type RulesetConditions struct {
	RefName        *RefNameCondition        `json:"ref_name,omitempty"`
	RepositoryName *RepositoryNameCondition `json:"repository_name,omitempty"`
}

type RefNameCondition struct {
	Include []string `json:"include,omitempty"`
	Exclude []string `json:"exclude,omitempty"`
}

type RepositoryNameCondition struct {
	Include   []string `json:"include,omitempty"`
	Exclude   []string `json:"exclude,omitempty"`
	Protected *bool    `json:"protected,omitempty"`
}

// BranchProtection is legacy branch protection stored by ghfake (seeded by
// control for doctor tests; PUT/DELETE remain 501 stubs).
type BranchProtection struct {
	Repo                 string                `json:"repo"`
	Branch               string                `json:"branch"`
	RequiredStatusChecks []RequiredStatusCheck `json:"required_status_checks,omitempty"`
	Contexts             []string              `json:"contexts,omitempty"`
	Strict               bool                  `json:"strict,omitempty"`
	EnforceAdmins        *bool                 `json:"enforce_admins,omitempty"`
	BypassUsers          []string              `json:"bypass_users,omitempty"`
	AllowForcePushes     bool                  `json:"allow_force_pushes,omitempty"`
	AllowDeletions       bool                  `json:"allow_deletions,omitempty"`
}

type BypassActor struct {
	ActorID    *int64 `json:"actor_id,omitempty"`
	ActorType  string `json:"actor_type"`
	BypassMode string `json:"bypass_mode"`
}

type RulesetRule struct {
	Type       string                 `json:"type"`
	Parameters *RulesetRuleParameters `json:"parameters,omitempty"`
}

type RulesetRuleParameters struct {
	// required_status_checks
	RequiredStatusChecks             []RequiredStatusCheck `json:"required_status_checks,omitempty"`
	StrictRequiredStatusChecksPolicy *bool                 `json:"strict_required_status_checks_policy,omitempty"`
	DoNotEnforceOnCreate             *bool                 `json:"do_not_enforce_on_create,omitempty"`

	// pull_request
	AllowedMergeMethods            []string `json:"allowed_merge_methods,omitempty"`
	DismissStaleReviewsOnPush      bool     `json:"dismiss_stale_reviews_on_push,omitempty"`
	RequireCodeOwnerReview         bool     `json:"require_code_owner_review,omitempty"`
	RequireLastPushApproval        bool     `json:"require_last_push_approval,omitempty"`
	RequiredApprovingReviewCount   int      `json:"required_approving_review_count,omitempty"`
	RequiredReviewThreadResolution bool     `json:"require_review_thread_resolution,omitempty"`
}

type RequiredStatusCheck struct {
	Context       string `json:"context"`
	IntegrationID *int64 `json:"integration_id,omitempty"`
}

// Hook is a repository webhook. The secret itself is never persisted here:
// SecretConfigured records that one was set so deliveries after a reopen are
// refused instead of silently becoming unsigned.
type Hook struct {
	ID               int64     `json:"id"`
	Repo             string    `json:"repo"`
	Type             string    `json:"type"`
	Name             string    `json:"name"`
	Active           bool      `json:"active"`
	Events           []string  `json:"events"`
	URL              string    `json:"url"`
	ContentType      string    `json:"content_type"`
	InsecureSSL      string    `json:"insecure_ssl"`
	SecretConfigured bool      `json:"secret_configured"`
	CreatedAt        time.Time `json:"created_at"`
	UpdatedAt        time.Time `json:"updated_at"`
}

// AppHookConfig is an App webhook configuration. Like Hook, SecretConfigured
// records presence of a secret without storing the secret on disk.
type AppHookConfig struct {
	AppID            int64     `json:"app_id"`
	URL              string    `json:"url"`
	ContentType      string    `json:"content_type"`
	InsecureSSL      string    `json:"insecure_ssl"`
	SecretConfigured bool      `json:"secret_configured"`
	UpdatedAt        time.Time `json:"updated_at"`
}

type Org struct {
	ID        int64     `json:"id"`
	Login     string    `json:"login"`
	Name      string    `json:"name,omitempty"`
	Plan      string    `json:"plan,omitempty"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

type User struct {
	ID        int64     `json:"id"`
	Login     string    `json:"login"`
	Name      string    `json:"name,omitempty"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

type App struct {
	ID                int64             `json:"id"`
	Slug              string            `json:"slug"`
	Name              string            `json:"name"`
	ExternalURL       string            `json:"external_url,omitempty"`
	ClientID          string            `json:"client_id"`
	ClientSecretHash  string            `json:"client_secret_hash,omitempty"`
	CallbackURLs      []string          `json:"callback_urls,omitempty"`
	DeviceFlowEnabled bool              `json:"device_flow_enabled,omitempty"`
	PublicKeyPEM      string            `json:"public_key_pem"`
	Permissions       map[string]string `json:"permissions"`
	Events            []string          `json:"events"`
	CreatedAt         time.Time         `json:"created_at"`
	UpdatedAt         time.Time         `json:"updated_at"`
}

type Installation struct {
	ID                  int64             `json:"id"`
	AppID               int64             `json:"app_id"`
	Account             string            `json:"account"`
	AccountType         string            `json:"account_type"`
	RepositorySelection string            `json:"repository_selection"`
	Repos               []string          `json:"repos,omitempty"` // full names when selection is "selected"
	Permissions         map[string]string `json:"permissions"`
	Suspended           bool              `json:"suspended"`
	SuspendedAt         *time.Time        `json:"suspended_at,omitempty"`
	CreatedAt           time.Time         `json:"created_at"`
	UpdatedAt           time.Time         `json:"updated_at"`
}

type Repo struct {
	ID            int64      `json:"id"`
	Owner         string     `json:"owner"`
	Name          string     `json:"name"`
	Private       bool       `json:"private"`
	Description   string     `json:"description,omitempty"`
	DefaultBranch string     `json:"default_branch"`
	PRNext        int        `json:"pr_next"`
	CreatedAt     time.Time  `json:"created_at"`
	UpdatedAt     time.Time  `json:"updated_at"`
	PushedAt      *time.Time `json:"pushed_at,omitempty"`
}

type PullRequest struct {
	ID             int64      `json:"id"`
	Number         int        `json:"number"`
	Repo           string     `json:"repo"`
	Title          string     `json:"title"`
	Body           *string    `json:"body,omitempty"`
	State          string     `json:"state"`
	User           string     `json:"user"`
	HeadRef        string     `json:"head_ref"`
	HeadSHA        string     `json:"head_sha"`
	BaseRef        string     `json:"base_ref"`
	BaseSHA        string     `json:"base_sha"`
	HeadRepo       string     `json:"head_repo,omitempty"` // "owner/name" when the head lives in another repo (fork)
	Draft          bool       `json:"draft,omitempty"`
	Merged         bool       `json:"merged"`
	MergedAt       *time.Time `json:"merged_at,omitempty"`
	MergedBy       string     `json:"merged_by,omitempty"`
	MergeCommitSHA string     `json:"merge_commit_sha,omitempty"`
	ClosedAt       *time.Time `json:"closed_at,omitempty"`
	CreatedAt      time.Time  `json:"created_at"`
	UpdatedAt      time.Time  `json:"updated_at"`
}

type PullReview struct {
	ID          int64     `json:"id"`
	Repo        string    `json:"repo"`
	Number      int       `json:"number"`
	User        string    `json:"user"`
	Body        string    `json:"body"`
	State       string    `json:"state"`
	CommitID    string    `json:"commit_id,omitempty"`
	SubmittedAt time.Time `json:"submitted_at"`
}

type CheckOutput struct {
	Title   *string `json:"title,omitempty"`
	Summary *string `json:"summary,omitempty"`
	Text    *string `json:"text,omitempty"`
}

type CheckRun struct {
	ID           int64        `json:"id"`
	CheckSuiteID int64        `json:"check_suite_id"`
	Repo         string       `json:"repo"`
	AppID        int64        `json:"app_id"`
	Name         string       `json:"name"`
	HeadSHA      string       `json:"head_sha"`
	Status       string       `json:"status"`
	Conclusion   *string      `json:"conclusion,omitempty"`
	StartedAt    *time.Time   `json:"started_at,omitempty"`
	CompletedAt  *time.Time   `json:"completed_at,omitempty"`
	DetailsURL   *string      `json:"details_url,omitempty"`
	ExternalID   *string      `json:"external_id,omitempty"`
	Output       *CheckOutput `json:"output,omitempty"`
	CreatedAt    time.Time    `json:"created_at"`
	UpdatedAt    time.Time    `json:"updated_at"`
}

type RateLimit struct {
	Limit     int       `json:"limit"`
	Remaining int       `json:"remaining"`
	Reset     time.Time `json:"reset"`
}

type TokenRecord struct {
	Hash           string            `json:"hash"`
	Kind           string            `json:"kind"` // "installation", "user" or "user_oauth"
	InstallationID int64             `json:"installation_id,omitempty"`
	AppID          int64             `json:"app_id,omitempty"`
	UserLogin      string            `json:"user_login,omitempty"`
	Permissions    map[string]string `json:"permissions,omitempty"`
	AllRepos       bool              `json:"all_repos,omitempty"`
	RepoIDs        []int64           `json:"repo_ids,omitempty"`
	ExpiresAt      time.Time         `json:"expires_at"`
	RateKey        string            `json:"rate_key"`
}

func newState() *State {
	return &State{
		Version:           stateVersion,
		NextID:            map[string]int64{},
		Orgs:              map[string]*Org{},
		Users:             map[string]*User{},
		Apps:              map[int64]*App{},
		Installations:     map[int64]*Installation{},
		Repos:             map[string]*Repo{},
		PullRequests:      map[string]*PullRequest{},
		Reviews:           map[string][]*PullReview{},
		CheckRuns:         map[string]*CheckRun{},
		Tokens:            map[string]*TokenRecord{},
		RateLimits:        map[string]*RateLimit{},
		OrgRoles:          map[string]map[string]string{},
		RepoRoles:         map[string]map[string]string{},
		Rulesets:          map[int64]*Ruleset{},
		BranchProtections: map[string]*BranchProtection{},
		Hooks:             map[int64]*Hook{},
		AppHookConfig:     map[int64]*AppHookConfig{},
		Activities:        map[string][]*Activity{},
	}
}

func (s *State) ensureMaps() {
	if s.NextID == nil {
		s.NextID = map[string]int64{}
	}
	if s.Orgs == nil {
		s.Orgs = map[string]*Org{}
	}
	if s.Users == nil {
		s.Users = map[string]*User{}
	}
	if s.Apps == nil {
		s.Apps = map[int64]*App{}
	}
	if s.Installations == nil {
		s.Installations = map[int64]*Installation{}
	}
	if s.Repos == nil {
		s.Repos = map[string]*Repo{}
	}
	if s.PullRequests == nil {
		s.PullRequests = map[string]*PullRequest{}
	}
	if s.Reviews == nil {
		s.Reviews = map[string][]*PullReview{}
	}
	if s.CheckRuns == nil {
		s.CheckRuns = map[string]*CheckRun{}
	}
	if s.Tokens == nil {
		s.Tokens = map[string]*TokenRecord{}
	}
	if s.RateLimits == nil {
		s.RateLimits = map[string]*RateLimit{}
	}
	if s.OrgRoles == nil {
		s.OrgRoles = map[string]map[string]string{}
	}
	if s.RepoRoles == nil {
		s.RepoRoles = map[string]map[string]string{}
	}
	if s.Rulesets == nil {
		s.Rulesets = map[int64]*Ruleset{}
	}
	if s.BranchProtections == nil {
		s.BranchProtections = map[string]*BranchProtection{}
	}
	if s.Hooks == nil {
		s.Hooks = map[int64]*Hook{}
	}
	if s.AppHookConfig == nil {
		s.AppHookConfig = map[int64]*AppHookConfig{}
	}
	if s.Activities == nil {
		s.Activities = map[string][]*Activity{}
	}
}

func (s *State) nextID(kind string) int64 {
	s.NextID[kind]++
	if s.NextID[kind] == 0 {
		s.NextID[kind] = 1
	}
	return s.NextID[kind]
}

func repoKey(owner, name string) string {
	return lower(owner) + "/" + lower(name)
}

func prKey(repo string, number int) string {
	return repo + "#" + fmt.Sprintf("%d", number)
}

func checkRunKey(repo string, id int64) string {
	return repo + "#" + fmt.Sprintf("%d", id)
}

func lower(s string) string {
	b := []byte(s)
	for i := range b {
		if b[i] >= 'A' && b[i] <= 'Z' {
			b[i] += 'a' - 'A'
		}
	}
	return string(b)
}

type stateStore struct {
	dir      string
	lockFile *os.File
	state    *State
}

func openStateStore(dir string) (*stateStore, error) {
	if dir == "" {
		return nil, errors.New("ghfake: StateDir is required")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("ghfake: create state dir: %w", err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return nil, fmt.Errorf("ghfake: chmod state dir: %w", err)
	}
	for _, sub := range []string{"repos", "home"} {
		p := filepath.Join(dir, sub)
		if err := os.MkdirAll(p, 0o700); err != nil {
			return nil, fmt.Errorf("ghfake: create %s: %w", sub, err)
		}
	}
	lockPath := filepath.Join(dir, "ghfake.lock")
	lockFile, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("ghfake: open lock file: %w", err)
	}
	if err := syscall.Flock(int(lockFile.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = lockFile.Close()
		return nil, fmt.Errorf("ghfake: state directory %s is already in use", dir)
	}
	st := &stateStore{dir: dir, lockFile: lockFile, state: newState()}
	statePath := filepath.Join(dir, "state.json")
	data, err := os.ReadFile(statePath)
	switch {
	case err == nil:
		var s State
		if err := json.Unmarshal(data, &s); err != nil {
			st.close()
			return nil, fmt.Errorf("ghfake: parse %s: %w", statePath, err)
		}
		if s.Version != stateVersion {
			st.close()
			return nil, fmt.Errorf("ghfake: unsupported state version %d", s.Version)
		}
		s.ensureMaps()
		st.state = &s
		_ = os.Chmod(statePath, 0o600)
	case errors.Is(err, os.ErrNotExist):
		if err := st.writeLocked(); err != nil {
			st.close()
			return nil, err
		}
	default:
		st.close()
		return nil, fmt.Errorf("ghfake: read state: %w", err)
	}
	return st, nil
}

func (st *stateStore) writeLocked() error {
	data, err := json.MarshalIndent(st.state, "", " ")
	if err != nil {
		return fmt.Errorf("ghfake: encode state: %w", err)
	}
	tmp, err := os.CreateTemp(st.dir, "state.json.tmp-*")
	if err != nil {
		return fmt.Errorf("ghfake: create temp state: %w", err)
	}
	name := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(name)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("ghfake: chmod temp state: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("ghfake: write temp state: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("ghfake: sync temp state: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("ghfake: close temp state: %w", err)
	}
	if err := os.Rename(name, filepath.Join(st.dir, "state.json")); err != nil {
		return fmt.Errorf("ghfake: replace state: %w", err)
	}
	cleanup = false
	return nil
}

func (st *stateStore) close() {
	if st.lockFile != nil {
		_ = syscall.Flock(int(st.lockFile.Fd()), syscall.LOCK_UN)
		_ = st.lockFile.Close()
		st.lockFile = nil
	}
}

func (st *stateStore) repoDir(owner, name string) string {
	return filepath.Join(st.dir, "repos", lower(owner), lower(name)+".git")
}
