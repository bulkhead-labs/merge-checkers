package play

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// StateFileName is the non-secret playground state file under the stack
// directory.
const StateFileName = "play-state.json"

// StateVersion is the schema version of play-state.json. Version 3 changed the
// journey stages: mc play follows the person's setup and release instead of
// posting the setup policy and release request itself.
const StateVersion = 3

// Playground stages, in order. State records the last completed stage so a
// resumed mc play run replays the verified event stream and continues from
// there. Stages through pr3_settled are the demo steps 1 to 9; the rest are
// steps 10 and 11 (step 12 is the Activity log screen, which mc play cannot see).
const (
	StageWorld         = "world"
	StageStarterSigned = "starter_signed"
	StagePR1Opened     = "pr1_opened"
	StagePR2Opened     = "pr2_opened"
	StagePRSSettled    = "prs_settled"
	StageMergeRefused  = "merge_refused"
	StagePR1Merged     = "pr1_merged"
	StageAIProposed    = "ai_proposed"
	StageAIApplied     = "ai_applied"
	StagePR3Opened     = "pr3_opened"
	StagePR3Settled    = "pr3_settled"
	StageCarolReady    = "carol_ready"
	StagePR4Opened     = "pr4_opened"
	StagePR4Settled    = "pr4_settled"
	StagePR4Merged     = "pr4_merged"
)

// ErrNoState means the stack has no play-state.json.
var ErrNoState = errors.New("play: no state file")

// ErrOldState means the state file was written by an older playground world
// (a different schema version, org or repo). The stack is never changed or
// deleted automatically; run mc play --fresh to reset it.
var ErrOldState = errors.New("play: old playground state")

// OldStateError describes a state file from an older playground version or
// another org/repo. It unwraps to ErrOldState.
type OldStateError struct {
	Version int
	Org     string
	Repo    string
}

func (e *OldStateError) Error() string {
	return fmt.Sprintf("play: playground state is from an older version (%s/%s)", e.Org, e.Repo)
}

// Unwrap returns ErrOldState so callers test errors.Is(err, ErrOldState).
func (e *OldStateError) Unwrap() error { return ErrOldState }

// State is the persisted non-secret playground progress: IDs, URLs, hashes,
// PR numbers and merge facts only. It never carries an invite URL or token,
// API token, user token or any other secret.
type State struct {
	V                int    `json:"v"`
	Stage            string `json:"stage,omitempty"`
	Org              string `json:"org,omitempty"`
	Repo             string `json:"repo,omitempty"`
	WorldReady       bool   `json:"world_ready,omitempty"`
	BaseSHA          string `json:"base_sha,omitempty"`
	RulesetID        int64  `json:"ruleset_id,omitempty"`
	PersonID         string `json:"person_id,omitempty"`
	StarterHash      string `json:"starter_hash,omitempty"`
	PolicyHash       string `json:"policy_hash,omitempty"`
	AIProposalID     string `json:"ai_proposal_id,omitempty"`
	AIProposalURL    string `json:"ai_proposal_url,omitempty"`
	AIProposalExpiry string `json:"ai_proposal_expires_at,omitempty"`
	PR1              int    `json:"pr1,omitempty"`
	PR1Head          string `json:"pr1_head,omitempty"`
	PR1DecisionID    string `json:"pr1_decision_id,omitempty"`
	PR2              int    `json:"pr2,omitempty"`
	PR2Head          string `json:"pr2_head,omitempty"`
	PR2DecisionID    string `json:"pr2_decision_id,omitempty"`
	PR3              int    `json:"pr3,omitempty"`
	PR3Head          string `json:"pr3_head,omitempty"`
	PR3DecisionID    string `json:"pr3_decision_id,omitempty"`
	PR1MergeSHA      string `json:"pr1_merge_sha,omitempty"`

	PR4               int    `json:"pr4,omitempty"`
	PR4Head           string `json:"pr4_head,omitempty"`
	PR4DecisionID     string `json:"pr4_decision_id,omitempty"`
	PR4HeldPolicyHash string `json:"pr4_held_policy_hash,omitempty"`
	PR4MergeSHA       string `json:"pr4_merge_sha,omitempty"`
	// Merge answers saved by the merge stages: whether the merged PR was
	// released by a person. A state file from before steps 10 to 12 lacks them;
	// resume fills them in once.
	PR1MergeReleased *bool `json:"pr1_merge_released,omitempty"`
	PR4MergeReleased *bool `json:"pr4_merge_released,omitempty"`
}

// StatePath returns <stackDir>/play-state.json.
func StatePath(stackDir string) string {
	return filepath.Join(stackDir, StateFileName)
}

// LoadState reads play-state.json from stackDir. A missing file returns
// ErrNoState.
func LoadState(stackDir string) (*State, error) {
	if strings.TrimSpace(stackDir) == "" {
		return nil, errors.New("play: stack directory is required")
	}
	path := StatePath(stackDir)
	info, err := os.Lstat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, ErrNoState
		}
		return nil, fmt.Errorf("inspect play state: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return nil, fmt.Errorf("play state %s is not a regular file", path)
	}
	if info.Size() > 1<<20 {
		return nil, fmt.Errorf("play state %s is too large", path)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read play state: %w", err)
	}
	var st State
	if err := json.Unmarshal(data, &st); err != nil {
		return nil, fmt.Errorf("parse play state: %w", err)
	}
	if st.V != StateVersion {
		org, repo := st.Org, st.Repo
		if org == "" {
			org = "local"
		}
		if repo == "" {
			repo = "app"
		}
		return nil, &OldStateError{Version: st.V, Org: org, Repo: repo}
	}
	if st.Org == "" || st.Repo == "" {
		return nil, errors.New("play state is missing its org or repo")
	}
	if st.Org != Org || st.Repo != Repo {
		return nil, &OldStateError{Version: st.V, Org: st.Org, Repo: st.Repo}
	}
	if st.Stage == "" {
		if st.WorldReady {
			st.Stage = StageWorld
		} else {
			return nil, errors.New("play state is missing its stage")
		}
	}
	if !validStage(st.Stage) {
		return nil, fmt.Errorf("play state has unknown stage %q", st.Stage)
	}
	return &st, nil
}

// SaveState writes st atomically to <stackDir>/play-state.json with mode
// 0600, creating stackDir mode 0700 when needed.
func SaveState(stackDir string, st *State) error {
	if strings.TrimSpace(stackDir) == "" {
		return errors.New("play: stack directory is required")
	}
	if st == nil {
		return errors.New("play: state is required")
	}
	if st.V == 0 {
		st.V = StateVersion
	}
	if st.V != StateVersion {
		return fmt.Errorf("play: state version %d is not supported", st.V)
	}
	if st.Org != Org || st.Repo != Repo {
		return fmt.Errorf("play: state org/repo %s/%s does not match %s/%s", st.Org, st.Repo, Org, Repo)
	}
	if !validStage(st.Stage) {
		return fmt.Errorf("play: invalid state stage %q", st.Stage)
	}
	if err := os.MkdirAll(stackDir, 0o700); err != nil {
		return fmt.Errorf("create stack directory: %w", err)
	}
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return fmt.Errorf("encode play state: %w", err)
	}
	data = append(data, '\n')
	if err := writeFileAtomic(StatePath(stackDir), data, 0o600); err != nil {
		return fmt.Errorf("write play state: %w", err)
	}
	return nil
}

func validStage(stage string) bool {
	switch stage {
	case StageWorld, StageStarterSigned, StagePR1Opened, StagePR2Opened,
		StagePRSSettled, StageMergeRefused, StagePR1Merged, StageAIProposed,
		StageAIApplied, StagePR3Opened, StagePR3Settled, StageCarolReady,
		StagePR4Opened, StagePR4Settled, StagePR4Merged:
		return true
	default:
		return false
	}
}

// writeFileAtomic writes data to a temporary file in the same directory with
// mode perm and renames it over path, syncing the file and directory.
func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	done := false
	defer func() {
		if !done {
			_ = tmp.Close()
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(perm); err != nil {
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	done = true
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}
