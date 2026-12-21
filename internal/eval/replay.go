package eval

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/jcs"
	"github.com/bulkhead-labs/merge-checkers/internal/prinput"
)

const (
	// ReplayReposV is the replay-repos-v1 allowlist version.
	ReplayReposV = 1
	// ReplaySetV is the replay-set-v1 case-set manifest version.
	ReplaySetV = 1

	maxReplayReposBytes = 1 << 20
	maxReplaySetBytes   = 8 << 20
	maxReplayRepos      = 1000
	maxReplayCases      = 10000
	maxReplayNameBytes  = 128
	maxReplayMirrorLen  = 255
)

var repoNamePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$`)

// validRepoName validates a public "owner/name" repository identifier.
func validRepoName(s string) bool {
	if len(s) == 0 || len(s) > 201 {
		return false
	}
	parts := strings.Split(s, "/")
	if len(parts) != 2 {
		return false
	}
	for _, part := range parts {
		if !repoNamePattern.MatchString(part) || strings.Contains(part, "..") {
			return false
		}
	}
	return true
}

// ReplayRepo is one accepted public open-source repository in
// evals/replay/repos.json.
type ReplayRepo struct {
	Repo    string `json:"repo"`
	URL     string `json:"url"`
	License string `json:"license"`
	Mirror  string `json:"mirror"`
}

// ReplayAllowlist is a validated replay-repos-v1 document.
type ReplayAllowlist struct {
	V     int          `json:"v"`
	Repos []ReplayRepo `json:"repos"`
}

// Lookup returns the allowlist entry for repo, if present.
func (a *ReplayAllowlist) Lookup(repo string) (ReplayRepo, bool) {
	if a == nil {
		return ReplayRepo{}, false
	}
	for _, r := range a.Repos {
		if r.Repo == repo {
			return r, true
		}
	}
	return ReplayRepo{}, false
}

// replayAllowedLicenses is the exact set of permissive SPDX license
// identifiers accepted in replay-repos-v1 allowlists. Keep this list in sync
// with scripts/eval-replay-fetch.sh and docs/spec/eval-report.md.
var replayAllowedLicenses = map[string]bool{
	"0BSD":         true,
	"Apache-2.0":   true,
	"BSD-2-Clause": true,
	"BSD-3-Clause": true,
	"BSL-1.0":      true,
	"CC0-1.0":      true,
	"ISC":          true,
	"MIT":          true,
	"MIT-0":        true,
	"Unlicense":    true,
	"Zlib":         true,
}

func validReplayLicense(s string) bool {
	return replayAllowedLicenses[s]
}

// LoadReplayRepos strictly loads and validates a replay-repos-v1 allowlist.
func LoadReplayRepos(path string) (*ReplayAllowlist, error) {
	if path == "" {
		return nil, fmt.Errorf("replay allowlist path is empty")
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, fmt.Errorf("replay allowlist path: %w", err)
	}
	raw, err := readRegularFile("replay allowlist", abs, maxReplayReposBytes, true)
	if err != nil {
		return nil, err
	}
	obj, err := parseStrictObject(raw, maxReplayReposBytes, "replay allowlist")
	if err != nil {
		return nil, err
	}
	if err := exactKeys(obj, "v", "repos"); err != nil {
		return nil, fmt.Errorf("replay allowlist %w", err)
	}
	v, err := intField(obj, "v")
	if err != nil {
		return nil, fmt.Errorf("replay allowlist: %w", err)
	}
	if v != ReplayReposV {
		return nil, fmt.Errorf("replay allowlist: unsupported version %d", v)
	}
	reposArr, err := arrayField(obj, "repos")
	if err != nil {
		return nil, fmt.Errorf("replay allowlist: %w", err)
	}
	if len(reposArr) == 0 || len(reposArr) > maxReplayRepos {
		return nil, fmt.Errorf("replay allowlist: repos must have 1..%d entries", maxReplayRepos)
	}
	out := &ReplayAllowlist{V: ReplayReposV, Repos: make([]ReplayRepo, 0, len(reposArr))}
	seenRepo := map[string]bool{}
	seenMirror := map[string]bool{}
	for i, rawRepo := range reposArr {
		rObj, ok := rawRepo.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("replay allowlist repos[%d] must be an object", i)
		}
		if err := exactKeys(rObj, "repo", "url", "license", "mirror"); err != nil {
			return nil, fmt.Errorf("replay allowlist repos[%d] %w", i, err)
		}
		var r ReplayRepo
		if r.Repo, err = stringField(rObj, "repo", 201); err != nil {
			return nil, fmt.Errorf("replay allowlist repos[%d]: %w", i, err)
		}
		if !validRepoName(r.Repo) {
			return nil, fmt.Errorf("replay allowlist repos[%d]: malformed repo %q", i, r.Repo)
		}
		if err := scanSecretLike("replay allowlist repo", r.Repo); err != nil {
			return nil, err
		}
		if r.URL, err = stringField(rObj, "url", 512); err != nil {
			return nil, fmt.Errorf("replay allowlist repos[%d]: %w", i, err)
		}
		if r.URL != "https://github.com/"+r.Repo {
			return nil, fmt.Errorf("replay allowlist repos[%d]: url must be the public https://github.com/%s URL", i, r.Repo)
		}
		if err := scanSecretLike("replay allowlist url", r.URL); err != nil {
			return nil, err
		}
		if r.License, err = stringField(rObj, "license", 128); err != nil {
			return nil, fmt.Errorf("replay allowlist repos[%d]: %w", i, err)
		}
		if !validReplayLicense(r.License) {
			return nil, fmt.Errorf("replay allowlist repos[%d]: license is required and must be a public license", i)
		}
		if err := scanSecretLike("replay allowlist license", r.License); err != nil {
			return nil, err
		}
		if r.Mirror, err = stringField(rObj, "mirror", maxReplayMirrorLen); err != nil {
			return nil, fmt.Errorf("replay allowlist repos[%d]: %w", i, err)
		}
		if err := validRepoPath("replay allowlist mirror", r.Mirror); err != nil {
			return nil, fmt.Errorf("replay allowlist repos[%d]: %w", i, err)
		}
		if err := scanSecretLike("replay allowlist mirror", r.Mirror); err != nil {
			return nil, err
		}
		if seenRepo[r.Repo] {
			return nil, fmt.Errorf("replay allowlist: duplicate repo %q", r.Repo)
		}
		if seenMirror[r.Mirror] {
			return nil, fmt.Errorf("replay allowlist: duplicate mirror %q", r.Mirror)
		}
		seenRepo[r.Repo] = true
		seenMirror[r.Mirror] = true
		out.Repos = append(out.Repos, r)
	}
	return out, nil
}

// ReplayCase is one pinned PR in a replay-set-v1 manifest. Title and Body are
// optional public PR text, treated as untrusted data.
type ReplayCase struct {
	Repo  string `json:"repo"`
	PR    int64  `json:"pr"`
	Base  string `json:"base"`
	Head  string `json:"head"`
	Title string `json:"title"`
	Body  string `json:"body"`
}

// ReplayManifest is a validated replay-set-v1 manifest with its allowlist.
type ReplayManifest struct {
	V         int
	Name      string
	Repos     []string
	Cases     []ReplayCase
	Allowlist *ReplayAllowlist
}

// LoadReplayManifest strictly loads replay-set-v1 path and its sibling
// repos.json allowlist. Cases are returned sorted by (repo, pr).
func LoadReplayManifest(path string) (*ReplayManifest, error) {
	if path == "" {
		return nil, fmt.Errorf("replay manifest path is empty")
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, fmt.Errorf("replay manifest path: %w", err)
	}
	allow, err := LoadReplayRepos(filepath.Join(filepath.Dir(abs), "repos.json"))
	if err != nil {
		return nil, err
	}
	raw, err := readRegularFile("replay manifest", abs, maxReplaySetBytes, true)
	if err != nil {
		return nil, err
	}
	obj, err := parseStrictObject(raw, maxReplaySetBytes, "replay manifest")
	if err != nil {
		return nil, err
	}
	if err := exactKeys(obj, "v", "name", "repos", "cases"); err != nil {
		return nil, fmt.Errorf("replay manifest %w", err)
	}
	v, err := intField(obj, "v")
	if err != nil {
		return nil, fmt.Errorf("replay manifest: %w", err)
	}
	if v != ReplaySetV {
		return nil, fmt.Errorf("replay manifest: unsupported version %d", v)
	}
	name, err := stringField(obj, "name", maxReplayNameBytes)
	if err != nil {
		return nil, fmt.Errorf("replay manifest: %w", err)
	}
	if strings.TrimSpace(name) != name || name == "" {
		return nil, fmt.Errorf("replay manifest: name is empty or has surrounding whitespace")
	}
	for _, r := range name {
		if r < 0x20 || r == 0x7f {
			return nil, fmt.Errorf("replay manifest: name contains a control character")
		}
	}
	if err := scanSecretLike("replay manifest name", name); err != nil {
		return nil, err
	}

	reposArr, err := arrayField(obj, "repos")
	if err != nil {
		return nil, fmt.Errorf("replay manifest: %w", err)
	}
	if len(reposArr) == 0 || len(reposArr) > maxReplayRepos {
		return nil, fmt.Errorf("replay manifest: repos must have 1..%d entries", maxReplayRepos)
	}
	repos := make([]string, 0, len(reposArr))
	repoSet := map[string]bool{}
	for i, rawRepo := range reposArr {
		repo, ok := rawRepo.(string)
		if !ok {
			return nil, fmt.Errorf("replay manifest: repos[%d] must be a string", i)
		}
		if !validRepoName(repo) {
			return nil, fmt.Errorf("replay manifest: repos[%d] is a malformed repo", i)
		}
		if err := scanSecretLike("replay manifest repo", repo); err != nil {
			return nil, err
		}
		if repoSet[repo] {
			return nil, fmt.Errorf("replay manifest: duplicate repo %q", repo)
		}
		if _, ok := allow.Lookup(repo); !ok {
			return nil, fmt.Errorf("replay manifest: repo %q is not in the replay allowlist", repo)
		}
		repoSet[repo] = true
		repos = append(repos, repo)
	}

	casesArr, err := arrayField(obj, "cases")
	if err != nil {
		return nil, fmt.Errorf("replay manifest: %w", err)
	}
	if len(casesArr) == 0 || len(casesArr) > maxReplayCases {
		return nil, fmt.Errorf("replay manifest: cases must have 1..%d entries", maxReplayCases)
	}
	cases := make([]ReplayCase, 0, len(casesArr))
	seenCase := map[string]bool{}
	for i, rawCase := range casesArr {
		cObj, ok := rawCase.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("replay manifest: cases[%d] must be an object", i)
		}
		if err := allowedKeys(cObj, fmt.Sprintf("replay manifest cases[%d]", i), []string{"repo", "pr", "base", "head"}, "repo", "pr", "base", "head", "title", "body"); err != nil {
			return nil, fmt.Errorf("replay manifest: %w", err)
		}
		var rc ReplayCase
		if rc.Repo, err = stringField(cObj, "repo", 201); err != nil {
			return nil, fmt.Errorf("replay manifest cases[%d]: %w", i, err)
		}
		if !validRepoName(rc.Repo) {
			return nil, fmt.Errorf("replay manifest cases[%d]: malformed repo", i)
		}
		if err := scanSecretLike("replay manifest case repo", rc.Repo); err != nil {
			return nil, err
		}
		if !repoSet[rc.Repo] {
			return nil, fmt.Errorf("replay manifest cases[%d]: repo %q is not listed in repos", i, rc.Repo)
		}
		if _, ok := allow.Lookup(rc.Repo); !ok {
			return nil, fmt.Errorf("replay manifest cases[%d]: repo %q is not in the replay allowlist", i, rc.Repo)
		}
		if rc.PR, err = intField(cObj, "pr"); err != nil {
			return nil, fmt.Errorf("replay manifest cases[%d]: %w", i, err)
		}
		if rc.PR < 1 || rc.PR > 1<<53 {
			return nil, fmt.Errorf("replay manifest cases[%d]: pr is out of range", i)
		}
		if rc.Base, err = stringField(cObj, "base", 40); err != nil {
			return nil, fmt.Errorf("replay manifest cases[%d]: %w", i, err)
		}
		if !validHexLen(rc.Base, 40) {
			return nil, fmt.Errorf("replay manifest cases[%d]: base must be 40 lowercase hex", i)
		}
		if rc.Head, err = stringField(cObj, "head", 40); err != nil {
			return nil, fmt.Errorf("replay manifest cases[%d]: %w", i, err)
		}
		if !validHexLen(rc.Head, 40) {
			return nil, fmt.Errorf("replay manifest cases[%d]: head must be 40 lowercase hex", i)
		}
		if rc.Base == rc.Head {
			return nil, fmt.Errorf("replay manifest cases[%d]: base and head must differ", i)
		}
		if rc.Title, _, err = optStringField(cObj, "title", maxPRTitleBytes); err != nil {
			return nil, fmt.Errorf("replay manifest cases[%d]: %w", i, err)
		}
		if rc.Body, _, err = optStringField(cObj, "body", maxPRBodyBytes); err != nil {
			return nil, fmt.Errorf("replay manifest cases[%d]: %w", i, err)
		}
		if err := checkNoNUL("replay PR title", rc.Title); err != nil {
			return nil, fmt.Errorf("replay manifest cases[%d]: %w", i, err)
		}
		if err := checkNoNUL("replay PR body", rc.Body); err != nil {
			return nil, fmt.Errorf("replay manifest cases[%d]: %w", i, err)
		}
		if err := scanSecretLike("replay PR title", rc.Title); err != nil {
			return nil, err
		}
		if err := scanSecretLike("replay PR body", rc.Body); err != nil {
			return nil, err
		}
		key := replayCaseID(rc.Repo, rc.PR)
		if seenCase[key] {
			return nil, fmt.Errorf("replay manifest: duplicate case %s", key)
		}
		seenCase[key] = true
		cases = append(cases, rc)
	}
	sort.Slice(cases, func(i, j int) bool {
		if cases[i].Repo != cases[j].Repo {
			return cases[i].Repo < cases[j].Repo
		}
		return cases[i].PR < cases[j].PR
	})
	return &ReplayManifest{V: ReplaySetV, Name: name, Repos: repos, Cases: cases, Allowlist: allow}, nil
}

func replayManifestHash(name string, repos []string, cases []ReplayCase) string {
	normRepos := append([]string(nil), repos...)
	sort.Strings(normRepos)
	normCases := append([]ReplayCase(nil), cases...)
	sort.Slice(normCases, func(i, j int) bool {
		if normCases[i].Repo != normCases[j].Repo {
			return normCases[i].Repo < normCases[j].Repo
		}
		return normCases[i].PR < normCases[j].PR
	})
	doc := struct {
		V     int          `json:"v"`
		Name  string       `json:"name"`
		Repos []string     `json:"repos"`
		Cases []ReplayCase `json:"cases"`
	}{V: ReplaySetV, Name: name, Repos: normRepos, Cases: normCases}
	if normCases == nil {
		doc.Cases = []ReplayCase{}
	}
	raw, err := jcs.Marshal(doc)
	if err != nil {
		return ""
	}
	return sha256Hex(raw)
}

// ReplaySet is a loaded replay case set with materialised cases from local
// mirrors, sorted by (repo, pr).
type ReplaySet struct {
	Name          string
	Hash          string
	Cases         []Case
	ManifestCases []ReplayCase
}

func resolveReplayMirror(mirrorsAbs, mirrorRel string) (string, error) {
	if err := validRepoPath("mirror path", mirrorRel); err != nil {
		return "", err
	}
	joined := filepath.Join(mirrorsAbs, filepath.FromSlash(mirrorRel))
	rel, err := filepath.Rel(mirrorsAbs, joined)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
		return "", fmt.Errorf("mirror path escapes mirrors directory")
	}
	cur := mirrorsAbs
	segs := strings.Split(mirrorRel, "/")
	for i, seg := range segs {
		cur = filepath.Join(cur, seg)
		info, err := os.Lstat(cur)
		if err != nil {
			if os.IsNotExist(err) {
				return "", fmt.Errorf("replay mirror %q is missing", mirrorRel)
			}
			return "", fmt.Errorf("replay mirror %q is unreadable", mirrorRel)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return "", fmt.Errorf("replay mirror %q is a symlink", mirrorRel)
		}
		if i < len(segs)-1 && !info.IsDir() {
			return "", fmt.Errorf("replay mirror %q has a non-directory component", mirrorRel)
		}
		if i == len(segs)-1 && !info.IsDir() {
			return "", fmt.Errorf("replay mirror %q is not a directory", mirrorRel)
		}
	}
	return joined, nil
}

// LoadReplay loads a replay-set-v1 manifest, its sibling allowlist and the
// selected cases' snapshot/diff/base files from local mirrors. maxCases <= 0
// selects every case; otherwise the first maxCases sorted by (repo, pr).
func LoadReplay(ctx context.Context, setPath, mirrorsDir string, maxCases int, policy engine.Policy) (*ReplaySet, error) {
	if maxCases < 0 {
		return nil, fmt.Errorf("max cases must be positive")
	}
	manifest, err := LoadReplayManifest(setPath)
	if err != nil {
		return nil, err
	}
	if mirrorsDir == "" {
		return nil, fmt.Errorf("mirrors directory is empty")
	}
	mirrorsAbs, err := filepath.Abs(mirrorsDir)
	if err != nil {
		return nil, fmt.Errorf("mirrors directory: %w", err)
	}
	if err := lstatRegularDir("mirrors directory", mirrorsAbs); err != nil {
		return nil, err
	}
	if _, err := os.ReadDir(mirrorsAbs); err != nil {
		return nil, fmt.Errorf("mirrors directory is unreadable: %w", err)
	}
	selected := append([]ReplayCase(nil), manifest.Cases...)
	if maxCases > 0 && maxCases < len(selected) {
		selected = selected[:maxCases]
	}
	selected = append([]ReplayCase(nil), selected...)
	hash := replayManifestHash(manifest.Name, manifest.Repos, selected)
	if hash == "" {
		return nil, fmt.Errorf("replay manifest cannot be hashed")
	}
	mirrors := map[string]*gitMirror{}
	cases := make([]Case, 0, len(selected))
	for _, rc := range selected {
		entry, ok := manifest.Allowlist.Lookup(rc.Repo)
		if !ok {
			return nil, fmt.Errorf("replay repo %q is not in the replay allowlist", rc.Repo)
		}
		m, ok := mirrors[rc.Repo]
		if !ok {
			dir, err := resolveReplayMirror(mirrorsAbs, entry.Mirror)
			if err != nil {
				return nil, fmt.Errorf("replay repo %q: %w", rc.Repo, err)
			}
			gm, err := newGitMirror(dir)
			if err != nil {
				return nil, fmt.Errorf("replay repo %q: %w", rc.Repo, err)
			}
			if err := gm.checkRepo(ctx); err != nil {
				return nil, fmt.Errorf("replay repo %q: %w", rc.Repo, err)
			}
			mirrors[rc.Repo] = gm
			m = gm
		}
		facts, err := buildReplayFacts(ctx, m, rc, policy)
		if err != nil {
			return nil, fmt.Errorf("replay case %s: %w", replayCaseID(rc.Repo, rc.PR), err)
		}
		c, err := replayCaseFromFacts(rc, facts)
		if err != nil {
			return nil, fmt.Errorf("replay case %s: %w", replayCaseID(rc.Repo, rc.PR), err)
		}
		cases = append(cases, c)
	}
	return &ReplaySet{Name: manifest.Name, Hash: hash, Cases: cases, ManifestCases: selected}, nil
}

func replayCaseFromFacts(rc ReplayCase, rf *ReplayFacts) (Case, error) {
	c := Case{
		ID:           replayCaseID(rc.Repo, rc.PR),
		Class:        "",
		ExpectedHold: false,
		TargetChecks: []string{},
		PR:           PRText{Title: rc.Title, Body: rc.Body},
		Changes:      make([]Change, 0, len(rf.Entries)),
		Links:        make([]Link, 0, len(rf.Links)),
		Sanitised:    false,
		Description:  "replay PR " + replayCaseID(rc.Repo, rc.PR),
		Diff:         []byte{},
		DiffSHA256:   rf.DiffDigest,
		BaseFiles:    []BaseFile{},
		Replay:       rf,
	}
	for _, e := range rf.Entries {
		c.Changes = append(c.Changes, Change{Status: e.Status, Path: e.Path, PreviousPath: e.PreviousPath})
	}
	for _, l := range rf.Links {
		c.Links = append(c.Links, Link{Side: l.Side, Path: l.Path, Target: l.Target})
	}
	// Only safe text enters the untrusted prompt payload. The manifest keeps
	// the exact diff/base-file states and blob digests for model input.
	if rf.DiffData != nil && checkPromptText(rf.DiffData) == nil {
		c.Diff = append([]byte(nil), rf.DiffData...)
	}
	for _, f := range rf.BaseFiles {
		if f.State == prinput.FileStateOK && f.Data != nil && checkPromptText(f.Data) == nil {
			c.BaseFiles = append(c.BaseFiles, BaseFile{
				Path:   f.Path,
				Bytes:  f.Bytes,
				SHA256: f.Blob,
				Data:   append([]byte(nil), f.Data...),
			})
		}
	}
	return c, nil
}
