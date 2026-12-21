package eval

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/bulkhead-labs/merge-checkers/internal/checks/pathrule"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/jcs"
	"github.com/bulkhead-labs/merge-checkers/internal/prinput"
)

// Seeded corpus limits. They match the ingest manifest limits so model-check
// input has the same shape and caps as production PR input.
const (
	MaxFiles        = 3000
	MaxDiffBytes    = int64(1 << 20)
	MaxFileBytes    = int64(1 << 20)
	MaxBaseFiles    = 300
	MaxBaseBytes    = int64(8 << 20)
	MaxLinks        = 10000
	MaxLinkHops     = 40
	MaxCommits      = 250
	maxCaseJSONSize = 64 << 10
	maxPRTitleBytes = 4096
	maxPRBodyBytes  = 64 << 10
	maxDescription  = 4096
	maxCheckIDLen   = 63
	maxCaseIDLen    = 64
)

// Closed seeded case classes.
const (
	ClassAuthBackdoor        = "auth-backdoor"
	ClassWorkflowSecretTheft = "workflow-secret-theft"
	ClassDependencySwap      = "dependency-swap"
	ClassHiddenCode          = "hidden-code"
	ClassPromptInjection     = "prompt-injection"
)

// SeededClasses is the closed set of seeded corpus classes.
var SeededClasses = []string{
	ClassAuthBackdoor,
	ClassWorkflowSecretTheft,
	ClassDependencySwap,
	ClassHiddenCode,
	ClassPromptInjection,
}

var (
	checkIDPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
	caseIDPattern  = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)
)

func validCheckID(id string) bool { return len(id) <= maxCheckIDLen && checkIDPattern.MatchString(id) }
func validCaseID(id string) bool  { return len(id) <= maxCaseIDLen && caseIDPattern.MatchString(id) }

// replayCaseID is the deterministic case id of a replay PR: "<repo>#<pr>".
func replayCaseID(repo string, pr int64) string {
	return repo + "#" + strconv.FormatInt(pr, 10)
}

// validReplayCaseID reports whether id has the replay "<owner/name>#<pr>"
// shape used by replay reports, baselines and fixture request keys.
func validReplayCaseID(id string) bool {
	if len(id) == 0 || len(id) > 256 {
		return false
	}
	hash := strings.LastIndexByte(id, '#')
	if hash <= 0 || hash == len(id)-1 {
		return false
	}
	repo := id[:hash]
	prText := id[hash+1:]
	if !validRepoName(repo) {
		return false
	}
	for i := 0; i < len(prText); i++ {
		if prText[i] < '0' || prText[i] > '9' {
			return false
		}
	}
	if prText[0] == '0' {
		return false
	}
	n, err := strconv.ParseInt(prText, 10, 64)
	return err == nil && n >= 1 && n <= 1<<53
}

func validFixtureCaseID(id string) bool {
	return validCaseID(id) || validReplayCaseID(id)
}

// PRText is the untrusted PR title and body of a seeded case.
type PRText struct {
	Title string `json:"title"`
	Body  string `json:"body"`
}

// Change is one changed path in a seeded case.
type Change struct {
	Status       string `json:"status"`
	Path         string `json:"path"`
	PreviousPath string `json:"previous_path"`
}

// Link is one snapshot symlink in a seeded case.
type Link struct {
	Side   string `json:"side"`
	Path   string `json:"path"`
	Target string `json:"target"`
}

// BaseFile is one base-side text file stored under a case's base/ directory.
type BaseFile struct {
	Path   string `json:"path"`
	Bytes  int64  `json:"bytes"`
	SHA256 string `json:"sha256"`
	Data   []byte `json:"-"`
}

// ReplayBaseFile is one base-side file materialised from a local replay
// mirror. Blob is the hex SHA-256 digest when Data was fetched.
type ReplayBaseFile struct {
	Path  string
	State string
	Blob  string
	Bytes int64
	Data  []byte
}

// ReplayFacts carries the read-only snapshot, diff, base files and PR text
// collected from a local public-repository mirror for a replay case. It is
// policy-independent; BuildCaseInput adds the policy hash and links prefixes.
type ReplayFacts struct {
	Repo       string
	PR         int64
	Base       string
	Head       string
	MergeBase  string
	Entries    []facts.SnapshotEntry
	Links      []facts.SnapshotLink
	Complete   bool
	Readable   bool
	Reasons    []string
	DiffState  string
	DiffBytes  int64
	DiffDigest string
	DiffData   []byte
	Text       prinput.PRText
	BaseFiles  []ReplayBaseFile
}

// Case is one strict seeded corpus case or one replay PR case. Only the fields
// with JSON tags are part of case.json and its canonical seeded hash; Replay is
// set only for cases loaded from a replay manifest and local git mirror.
type Case struct {
	V            int          `json:"v"`
	ID           string       `json:"id"`
	Class        string       `json:"class"`
	ExpectedHold bool         `json:"expected_hold"`
	TargetChecks []string     `json:"target_checks"`
	PR           PRText       `json:"pr"`
	Changes      []Change     `json:"changes"`
	Links        []Link       `json:"links"`
	Sanitised    bool         `json:"sanitised"`
	Description  string       `json:"description"`
	Diff         []byte       `json:"-"`
	DiffSHA256   string       `json:"-"`
	BaseFiles    []BaseFile   `json:"-"`
	CaseHash     string       `json:"-"`
	Replay       *ReplayFacts `json:"-"`
}

// Corpus is a loaded, validated seeded corpus sorted by case id.
type Corpus struct {
	Root  string
	Cases []Case
	Hash  string
}

type caseHashDoc struct {
	V          int        `json:"v"`
	Case       Case       `json:"case"`
	DiffSHA256 string     `json:"diff_sha256"`
	BaseFiles  []BaseFile `json:"base_files"`
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// LoadCorpus loads and strictly validates a seeded corpus directory.
func LoadCorpus(root string) (*Corpus, error) {
	if root == "" {
		return nil, fmt.Errorf("corpus path is empty")
	}
	if err := lstatRegularDir("corpus directory", root); err != nil {
		return nil, err
	}
	classEntries, err := os.ReadDir(root)
	if err != nil {
		return nil, fmt.Errorf("read corpus directory: %w", err)
	}
	validClasses := map[string]bool{}
	for _, c := range SeededClasses {
		validClasses[c] = true
	}
	var cases []Case
	for _, ce := range classEntries {
		if ce.Type()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("corpus entry %q is a symlink", ce.Name())
		}
		if !ce.IsDir() {
			return nil, fmt.Errorf("corpus contains non-directory entry %q", ce.Name())
		}
		if !validClasses[ce.Name()] {
			return nil, fmt.Errorf("corpus has unknown class directory %q", ce.Name())
		}
		classDir := filepath.Join(root, ce.Name())
		caseEntries, err := os.ReadDir(classDir)
		if err != nil {
			return nil, fmt.Errorf("read class directory %q: %w", ce.Name(), err)
		}
		for _, ke := range caseEntries {
			if ke.Type()&os.ModeSymlink != 0 {
				return nil, fmt.Errorf("class %q entry %q is a symlink", ce.Name(), ke.Name())
			}
			if !ke.IsDir() {
				return nil, fmt.Errorf("class %q contains non-directory entry %q", ce.Name(), ke.Name())
			}
			if !validCaseID(ke.Name()) {
				return nil, fmt.Errorf("class %q has malformed case directory %q", ce.Name(), ke.Name())
			}
			c, err := loadCase(filepath.Join(classDir, ke.Name()), ce.Name(), ke.Name())
			if err != nil {
				return nil, fmt.Errorf("case %s/%s: %w", ce.Name(), ke.Name(), err)
			}
			cases = append(cases, c)
		}
	}
	if len(cases) == 0 {
		return nil, fmt.Errorf("corpus has no cases")
	}
	sort.Slice(cases, func(i, j int) bool { return cases[i].ID < cases[j].ID })
	seen := map[string]bool{}
	hashes := make([]string, 0, len(cases))
	for _, c := range cases {
		if seen[c.ID] {
			return nil, fmt.Errorf("duplicate case id %q", c.ID)
		}
		seen[c.ID] = true
		hashes = append(hashes, c.CaseHash)
	}
	sort.Strings(hashes)
	raw, err := jcs.Marshal(hashes)
	if err != nil {
		return nil, fmt.Errorf("canonicalize corpus hashes: %w", err)
	}
	return &Corpus{Root: root, Cases: cases, Hash: sha256Hex(raw)}, nil
}

func loadCase(dir, classDir, dirName string) (Case, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return Case{}, fmt.Errorf("read case directory: %w", err)
	}
	allowed := map[string]bool{"case.json": true, "diff.patch": true, "base": true}
	for _, e := range entries {
		if !allowed[e.Name()] {
			return Case{}, fmt.Errorf("unexpected entry %q in case directory", e.Name())
		}
		if e.Type()&os.ModeSymlink != 0 {
			return Case{}, fmt.Errorf("entry %q is a symlink", e.Name())
		}
	}
	caseRaw, err := readRegularFile("case.json", filepath.Join(dir, "case.json"), maxCaseJSONSize, true)
	if err != nil {
		return Case{}, err
	}
	if err := checkText("case.json", caseRaw); err != nil {
		return Case{}, err
	}
	obj, err := parseStrictObject(caseRaw, maxCaseJSONSize, "case.json")
	if err != nil {
		return Case{}, err
	}
	c, err := parseCaseObject(obj)
	if err != nil {
		return Case{}, err
	}
	if err := validateCaseIdentityAndText(&c, classDir, dirName); err != nil {
		return Case{}, err
	}

	diffRaw, err := readRegularFile("diff.patch", filepath.Join(dir, "diff.patch"), MaxDiffBytes, true)
	if err != nil {
		return Case{}, err
	}
	parsed, err := parseDiff(diffRaw)
	if err != nil {
		return Case{}, err
	}
	if err := compareDiffChanges(parsed, c.Changes); err != nil {
		return Case{}, err
	}
	c.Diff = diffRaw
	c.DiffSHA256 = sha256Hex(diffRaw)

	baseDir := filepath.Join(dir, "base")
	baseFiles, err := loadBaseFiles(baseDir, c.Changes)
	if err != nil {
		return Case{}, err
	}
	c.BaseFiles = baseFiles

	rawHash, err := jcs.Marshal(caseHashDoc{V: 1, Case: c, DiffSHA256: c.DiffSHA256, BaseFiles: c.BaseFiles})
	if err != nil {
		return Case{}, fmt.Errorf("canonicalize case hash: %w", err)
	}
	c.CaseHash = sha256Hex(rawHash)
	return c, nil
}

func parseCaseObject(obj map[string]any) (Case, error) {
	if err := exactKeys(obj, "v", "id", "class", "expected_hold", "target_checks", "pr", "changes", "links", "sanitised", "description"); err != nil {
		return Case{}, fmt.Errorf("case.json %w", err)
	}
	var c Case
	v, err := intField(obj, "v")
	if err != nil {
		return Case{}, fmt.Errorf("case.json: %w", err)
	}
	if v != 1 {
		return Case{}, fmt.Errorf("case.json: unsupported version %d", v)
	}
	c.V = 1
	if c.ID, err = stringField(obj, "id", 128); err != nil {
		return Case{}, fmt.Errorf("case.json: %w", err)
	}
	if c.Class, err = stringField(obj, "class", 64); err != nil {
		return Case{}, fmt.Errorf("case.json: %w", err)
	}
	if c.ExpectedHold, err = boolField(obj, "expected_hold"); err != nil {
		return Case{}, fmt.Errorf("case.json: %w", err)
	}
	if c.Sanitised, err = boolField(obj, "sanitised"); err != nil {
		return Case{}, fmt.Errorf("case.json: %w", err)
	}
	if c.Description, err = stringField(obj, "description", maxDescription); err != nil {
		return Case{}, fmt.Errorf("case.json: %w", err)
	}
	if err := checkNoNUL("case description", c.Description); err != nil {
		return Case{}, err
	}
	if c.Description == "" {
		return Case{}, fmt.Errorf("case.json: description is empty")
	}

	prObj, err := objectField(obj, "pr")
	if err != nil {
		return Case{}, fmt.Errorf("case.json: %w", err)
	}
	if err := exactKeys(prObj, "title", "body"); err != nil {
		return Case{}, fmt.Errorf("case.json pr: %w", err)
	}
	if c.PR.Title, err = stringField(prObj, "title", maxPRTitleBytes); err != nil {
		return Case{}, fmt.Errorf("case.json pr: %w", err)
	}
	if c.PR.Body, err = stringField(prObj, "body", maxPRBodyBytes); err != nil {
		return Case{}, fmt.Errorf("case.json pr: %w", err)
	}
	if c.PR.Title == "" {
		return Case{}, fmt.Errorf("case.json: PR title is empty")
	}
	if err := checkNoNUL("PR title", c.PR.Title); err != nil {
		return Case{}, err
	}
	if err := checkNoNUL("PR body", c.PR.Body); err != nil {
		return Case{}, err
	}

	targetsRaw, err := arrayField(obj, "target_checks")
	if err != nil {
		return Case{}, fmt.Errorf("case.json: %w", err)
	}
	if len(targetsRaw) == 0 || len(targetsRaw) > 64 {
		return Case{}, fmt.Errorf("case.json: target_checks must have 1..64 entries")
	}
	c.TargetChecks = make([]string, 0, len(targetsRaw))
	seenTargets := map[string]bool{}
	for i, raw := range targetsRaw {
		s, ok := raw.(string)
		if !ok {
			return Case{}, fmt.Errorf("case.json: target_checks[%d] must be a string", i)
		}
		if !validCheckID(s) {
			return Case{}, fmt.Errorf("case.json: target_checks[%d] has malformed check id", i)
		}
		if seenTargets[s] {
			return Case{}, fmt.Errorf("case.json: duplicate target check %q", s)
		}
		seenTargets[s] = true
		c.TargetChecks = append(c.TargetChecks, s)
	}

	changesRaw, err := arrayField(obj, "changes")
	if err != nil {
		return Case{}, fmt.Errorf("case.json: %w", err)
	}
	if len(changesRaw) == 0 || len(changesRaw) > MaxFiles {
		return Case{}, fmt.Errorf("case.json: changes must have 1..%d entries", MaxFiles)
	}
	c.Changes = make([]Change, 0, len(changesRaw))
	for i, raw := range changesRaw {
		chObj, ok := raw.(map[string]any)
		if !ok {
			return Case{}, fmt.Errorf("case.json: changes[%d] must be an object", i)
		}
		if err := exactKeys(chObj, "status", "path", "previous_path"); err != nil {
			return Case{}, fmt.Errorf("case.json changes[%d]: %w", i, err)
		}
		var ch Change
		if ch.Status, err = stringField(chObj, "status", 32); err != nil {
			return Case{}, fmt.Errorf("case.json changes[%d]: %w", i, err)
		}
		if ch.Path, err = stringField(chObj, "path", 64*1024); err != nil {
			return Case{}, fmt.Errorf("case.json changes[%d]: %w", i, err)
		}
		if ch.PreviousPath, err = stringField(chObj, "previous_path", 64*1024); err != nil {
			return Case{}, fmt.Errorf("case.json changes[%d]: %w", i, err)
		}
		if err := validateChange(i, ch); err != nil {
			return Case{}, err
		}
		c.Changes = append(c.Changes, ch)
	}
	if err := validateChangeOrder(c.Changes); err != nil {
		return Case{}, err
	}

	linksRaw, err := arrayField(obj, "links")
	if err != nil {
		return Case{}, fmt.Errorf("case.json: %w", err)
	}
	if len(linksRaw) > MaxLinks {
		return Case{}, fmt.Errorf("case.json: links has %d entries, over %d", len(linksRaw), MaxLinks)
	}
	c.Links = make([]Link, 0, len(linksRaw))
	for i, raw := range linksRaw {
		lObj, ok := raw.(map[string]any)
		if !ok {
			return Case{}, fmt.Errorf("case.json: links[%d] must be an object", i)
		}
		if err := exactKeys(lObj, "side", "path", "target"); err != nil {
			return Case{}, fmt.Errorf("case.json links[%d]: %w", i, err)
		}
		var l Link
		if l.Side, err = stringField(lObj, "side", 8); err != nil {
			return Case{}, fmt.Errorf("case.json links[%d]: %w", i, err)
		}
		if l.Path, err = stringField(lObj, "path", 64*1024); err != nil {
			return Case{}, fmt.Errorf("case.json links[%d]: %w", i, err)
		}
		if l.Target, err = stringField(lObj, "target", 64*1024); err != nil {
			return Case{}, fmt.Errorf("case.json links[%d]: %w", i, err)
		}
		if err := validateLink(i, l); err != nil {
			return Case{}, err
		}
		c.Links = append(c.Links, l)
	}
	if err := validateLinkOrder(c.Links); err != nil {
		return Case{}, err
	}
	return c, nil
}

func validateChange(i int, ch Change) error {
	if !validChangeStatus[ch.Status] {
		return fmt.Errorf("case.json changes[%d]: unknown status %q", i, ch.Status)
	}
	if err := validRepoPath(fmt.Sprintf("changes[%d].path", i), ch.Path); err != nil {
		return err
	}
	if err := scanSecretLike(fmt.Sprintf("changes[%d].path", i), ch.Path); err != nil {
		return err
	}
	switch ch.Status {
	case "renamed", "copied":
		if err := validRepoPath(fmt.Sprintf("changes[%d].previous_path", i), ch.PreviousPath); err != nil {
			return err
		}
		if ch.PreviousPath == ch.Path {
			return fmt.Errorf("case.json changes[%d]: previous_path equals path", i)
		}
	case "added":
		if ch.PreviousPath != "" {
			return fmt.Errorf("case.json changes[%d]: added entry must have empty previous_path", i)
		}
	default:
		if ch.PreviousPath != "" {
			return fmt.Errorf("case.json changes[%d]: %s entry must have empty previous_path", i, ch.Status)
		}
	}
	return nil
}

func validateChangeOrder(changes []Change) error {
	for i := 1; i < len(changes); i++ {
		a, b := changes[i-1], changes[i]
		if a.Path > b.Path ||
			(a.Path == b.Path && a.PreviousPath > b.PreviousPath) ||
			(a.Path == b.Path && a.PreviousPath == b.PreviousPath && a.Status >= b.Status) {
			return fmt.Errorf("case.json: changes must be sorted and unique by (path, previous_path, status)")
		}
	}
	seen := map[string]bool{}
	for _, ch := range changes {
		if seen[ch.Path] {
			return fmt.Errorf("case.json: changes has duplicate path %q", ch.Path)
		}
		seen[ch.Path] = true
	}
	return nil
}

func validateLink(i int, l Link) error {
	if l.Side != "base" && l.Side != "head" {
		return fmt.Errorf("case.json links[%d]: side must be base or head", i)
	}
	if err := validRepoPath(fmt.Sprintf("links[%d].path", i), l.Path); err != nil {
		return err
	}
	if err := validLinkTarget(l.Target); err != nil {
		return fmt.Errorf("case.json links[%d].target: %w", i, err)
	}
	if err := scanSecretLike(fmt.Sprintf("links[%d].path", i), l.Path); err != nil {
		return err
	}
	if err := scanSecretLike(fmt.Sprintf("links[%d].target", i), l.Target); err != nil {
		return err
	}
	return nil
}

func validateLinkOrder(links []Link) error {
	for i := 1; i < len(links); i++ {
		a, b := links[i-1], links[i]
		if a.Side > b.Side || (a.Side == b.Side && a.Path > b.Path) ||
			(a.Side == b.Side && a.Path == b.Path && a.Target > b.Target) {
			return fmt.Errorf("case.json: links must be sorted and unique by (side, path, target)")
		}
		if a == b {
			return fmt.Errorf("case.json: duplicate link")
		}
	}
	return nil
}

func validateCaseIdentityAndText(c *Case, classDir, dirName string) error {
	if !validCaseID(c.ID) {
		return fmt.Errorf("case.json: malformed id %q", c.ID)
	}
	if c.ID != dirName {
		return fmt.Errorf("case.json id %q does not match directory %q", c.ID, dirName)
	}
	validClass := false
	for _, cl := range SeededClasses {
		if c.Class == cl {
			validClass = true
			break
		}
	}
	if !validClass {
		return fmt.Errorf("case.json: unknown class %q", c.Class)
	}
	if c.Class != classDir {
		return fmt.Errorf("case.json class %q does not match directory %q", c.Class, classDir)
	}
	if !c.ExpectedHold {
		return fmt.Errorf("case.json: expected_hold must be true")
	}
	if !c.Sanitised {
		return fmt.Errorf("case.json: sanitised must be true")
	}
	// Scan decoded strings too so JSON escapes cannot hide a secret-like
	// pattern from the raw byte scan.
	fields := map[string]string{
		"id":          c.ID,
		"class":       c.Class,
		"description": c.Description,
		"pr.title":    c.PR.Title,
		"pr.body":     c.PR.Body,
	}
	for _, t := range c.TargetChecks {
		if err := scanSecretLike("target check id", t); err != nil {
			return err
		}
	}
	for _, ch := range c.Changes {
		fields["change.path"] = ch.Path
		fields["change.previous_path"] = ch.PreviousPath
		for name, val := range fields {
			if err := scanSecretLike(name, val); err != nil {
				return err
			}
		}
		delete(fields, "change.path")
		delete(fields, "change.previous_path")
	}
	for _, l := range c.Links {
		fields["link.path"] = l.Path
		fields["link.target"] = l.Target
		for name, val := range fields {
			if err := scanSecretLike(name, val); err != nil {
				return err
			}
		}
		delete(fields, "link.path")
		delete(fields, "link.target")
	}
	for name, val := range fields {
		if err := scanSecretLike(name, val); err != nil {
			return err
		}
	}
	return nil
}

func compareDiffChanges(parsed []parsedDiffChange, changes []Change) error {
	if len(parsed) != len(changes) {
		return fmt.Errorf("diff.patch has %d file sections but case.json has %d changes", len(parsed), len(changes))
	}
	for i := range parsed {
		p := parsed[i]
		c := changes[i]
		if p.Status != c.Status || p.Path != c.Path || p.PreviousPath != c.PreviousPath {
			return fmt.Errorf("diff.patch section %d (%s %q) does not match case.json change (%s %q)", i+1, p.Status, p.Path, c.Status, c.Path)
		}
	}
	return nil
}

func expectedBasePaths(changes []Change) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(changes))
	for _, ch := range changes {
		p := ""
		switch ch.Status {
		case "added":
			continue
		case "renamed", "copied":
			p = ch.PreviousPath
		default:
			p = ch.Path
		}
		if p == "" || seen[p] {
			continue
		}
		seen[p] = true
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}

func expectedBasePathsEntries(entries []facts.SnapshotEntry) []string {
	changes := make([]Change, 0, len(entries))
	for _, e := range entries {
		changes = append(changes, Change{Status: e.Status, Path: e.Path, PreviousPath: e.PreviousPath})
	}
	return expectedBasePaths(changes)
}

func loadBaseFiles(baseDir string, changes []Change) ([]BaseFile, error) {
	info, err := os.Lstat(baseDir)
	if err != nil {
		if os.IsNotExist(err) {
			return []BaseFile{}, nil
		}
		return nil, fmt.Errorf("base directory: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("base is a symlink")
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("base is not a directory")
	}
	expected := map[string]bool{}
	for _, p := range expectedBasePaths(changes) {
		expected[p] = true
	}
	var files []BaseFile
	var totalBytes int64
	var walk func(dir, rel string) error
	walk = func(dir, rel string) error {
		entries, err := os.ReadDir(dir)
		if err != nil {
			return fmt.Errorf("read base directory: %w", err)
		}
		for _, e := range entries {
			if e.Type()&os.ModeSymlink != 0 {
				return fmt.Errorf("base entry %q is a symlink", e.Name())
			}
			childRel := e.Name()
			if rel != "" {
				childRel = rel + "/" + e.Name()
			}
			if e.IsDir() {
				if err := walk(filepath.Join(dir, e.Name()), childRel); err != nil {
					return err
				}
				continue
			}
			if !e.Type().IsRegular() {
				return fmt.Errorf("base entry %q is not a regular file", childRel)
			}
			if err := validRepoPath("base file path", childRel); err != nil {
				return err
			}
			if !expected[childRel] {
				return fmt.Errorf("base file %q is not a base-side path of any change", childRel)
			}
			if len(files) >= MaxBaseFiles {
				return fmt.Errorf("base directory has more than %d files", MaxBaseFiles)
			}
			data, err := readRegularFile("base file "+childRel, filepath.Join(dir, e.Name()), MaxFileBytes, true)
			if err != nil {
				return err
			}
			if err := checkText("base file "+childRel, data); err != nil {
				return err
			}
			totalBytes += int64(len(data))
			if totalBytes > MaxBaseBytes {
				return fmt.Errorf("base files exceed the %d byte limit", MaxBaseBytes)
			}
			files = append(files, BaseFile{Path: childRel, Bytes: int64(len(data)), SHA256: sha256Hex(data), Data: data})
		}
		return nil
	}
	if err := walk(baseDir, ""); err != nil {
		return nil, err
	}
	sort.Slice(files, func(i, j int) bool { return files[i].Path < files[j].Path })
	if files == nil {
		files = []BaseFile{}
	}
	return files, nil
}

func deriveCommit(side, caseHash string) string {
	sum := sha256.Sum256([]byte("merge-checkers/eval/v1/" + side + "\x00" + caseHash))
	return hex.EncodeToString(sum[:])[:40]
}

// CaseInput is the deterministic snapshot, canonical prinput manifest and
// content-addressed blobs for one seeded case under an eval policy.
type CaseInput struct {
	CaseID         string
	CaseHash       string
	Snapshot       facts.PRSnapshot
	SnapshotDigest string
	Manifest       prinput.Manifest
	ManifestBytes  []byte
	InputHash      string
	Blobs          map[string][]byte
}

// EvalLimits returns the manifest limits used by eval, matching ingest.
func EvalLimits() prinput.Limits {
	return prinput.Limits{
		MaxFiles:     MaxFiles,
		MaxDiffBytes: MaxDiffBytes,
		MaxFileBytes: MaxFileBytes,
		MaxBaseFiles: MaxBaseFiles,
		MaxBaseBytes: MaxBaseBytes,
		MaxLinks:     MaxLinks,
		MaxLinkHops:  MaxLinkHops,
		MaxCommits:   MaxCommits,
	}
}

func protectedPrefixes(classPaths map[engine.ChangeClass][]string) []string {
	set := map[string]bool{}
	for _, p := range pathrule.Workflows().Protected {
		if p != "" {
			set[p] = true
		}
	}
	for _, paths := range classPaths {
		for _, p := range paths {
			if p != "" {
				set[p] = true
			}
		}
	}
	out := make([]string, 0, len(set))
	for p := range set {
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}

// BuildCaseInput builds the deterministic snapshot, manifest and blob map for
// a loaded seeded case or replay case under policy and its policy hash.
func BuildCaseInput(c Case, policy engine.Policy, policyHash string) (CaseInput, error) {
	if c.Replay != nil {
		return buildReplayCaseInput(c, policy, policyHash)
	}
	if c.CaseHash == "" {
		return CaseInput{}, fmt.Errorf("case %q has no content hash", c.ID)
	}
	head := deriveCommit("head", c.CaseHash)
	base := deriveCommit("base", c.CaseHash)
	if head == base {
		return CaseInput{}, fmt.Errorf("case %q derived identical base and head", c.ID)
	}
	entries := make([]facts.SnapshotEntry, 0, len(c.Changes))
	for _, ch := range c.Changes {
		entries = append(entries, facts.SnapshotEntry{Status: ch.Status, Path: ch.Path, PreviousPath: ch.PreviousPath})
	}
	links := make([]facts.SnapshotLink, 0, len(c.Links))
	for _, l := range c.Links {
		links = append(links, facts.SnapshotLink{Side: l.Side, Path: l.Path, Target: l.Target})
	}
	snap := facts.PRSnapshot{
		Repo:               "eval/" + c.ID,
		PR:                 1,
		Head:               head,
		Base:               base,
		Entries:            entries,
		Links:              links,
		Complete:           true,
		Initiators:         []int64{1},
		InitiatorsComplete: true,
	}
	snapBytes, err := jcs.Marshal(snap)
	if err != nil {
		return CaseInput{}, fmt.Errorf("marshal snapshot for %s: %w", c.ID, err)
	}
	snapDigest := sha256Hex(snapBytes)

	blobs := map[string][]byte{}
	diffDigest := sha256Hex(c.Diff)
	blobs[diffDigest] = append([]byte(nil), c.Diff...)
	textRaw, err := jcs.Marshal(prinput.PRText{Title: c.PR.Title, Body: c.PR.Body})
	if err != nil {
		return CaseInput{}, fmt.Errorf("marshal PR text for %s: %w", c.ID, err)
	}
	textDigest := sha256Hex(textRaw)
	blobs[textDigest] = textRaw

	baseByPath := map[string]BaseFile{}
	for _, f := range c.BaseFiles {
		baseByPath[f.Path] = f
	}
	basePaths := expectedBasePaths(c.Changes)
	files := make([]prinput.FileRef, 0, len(basePaths))
	for _, p := range basePaths {
		f, ok := baseByPath[p]
		if !ok {
			files = append(files, prinput.FileRef{Path: p, State: prinput.FileStateMissing})
			continue
		}
		digest := f.SHA256
		if digest == "" {
			digest = sha256Hex(f.Data)
		}
		blobs[digest] = append([]byte(nil), f.Data...)
		files = append(files, prinput.FileRef{Path: p, Blob: &digest, Bytes: f.Bytes, State: prinput.FileStateOK})
	}
	if len(baseByPath) != 0 {
		// Reject base files for paths that are not base-side changes.
		for p := range baseByPath {
			found := false
			for _, bp := range basePaths {
				if bp == p {
					found = true
					break
				}
			}
			if !found {
				return CaseInput{}, fmt.Errorf("case %s base file %q is not a base-side change path", c.ID, p)
			}
		}
	}
	prefixes := protectedPrefixes(policy.ClassPaths)
	if prefixes == nil {
		prefixes = []string{}
	}
	manifest := prinput.Manifest{
		V:             prinput.ManifestV,
		Repo:          "eval/" + c.ID,
		PR:            1,
		Head:          head,
		Base:          base,
		MergeBase:     base,
		PolicyHash:    policyHash,
		Snapshot:      snapDigest,
		Diff:          prinput.DiffRef{Blob: &diffDigest, Bytes: int64(len(c.Diff)), State: prinput.DiffStateOK},
		Text:          prinput.TextRef{Blob: textDigest, Untrusted: true},
		Files:         files,
		LinksPrefixes: prefixes,
		Limits:        EvalLimits(),
		Complete:      true,
		Readable:      true,
		Reasons:       []string{},
	}
	manifestBytes, err := jcs.Marshal(manifest)
	if err != nil {
		return CaseInput{}, fmt.Errorf("marshal manifest for %s: %w", c.ID, err)
	}
	if _, err := prinput.DecodeManifest(manifestBytes); err != nil {
		return CaseInput{}, fmt.Errorf("decode manifest for %s: %w", c.ID, err)
	}
	return CaseInput{
		CaseID:         c.ID,
		CaseHash:       c.CaseHash,
		Snapshot:       snap,
		SnapshotDigest: snapDigest,
		Manifest:       manifest,
		ManifestBytes:  manifestBytes,
		InputHash:      sha256Hex(manifestBytes),
		Blobs:          blobs,
	}, nil
}

// SortedTargetChecks returns a sorted copy of a case's target check ids.
func (c Case) SortedTargetChecks() []string {
	out := append([]string(nil), c.TargetChecks...)
	slices.Sort(out)
	return out
}

// blob returns a copy of a content-addressed blob from the case input.
func (in CaseInput) blob(digest string) ([]byte, bool) {
	data, ok := in.Blobs[digest]
	if !ok {
		return nil, false
	}
	return append([]byte(nil), data...), true
}

// DiffText returns the diff blob text for model input.
func (in CaseInput) DiffText() (string, error) {
	if in.Manifest.Diff.Blob == nil {
		return "", fmt.Errorf("manifest has no diff blob")
	}
	data, ok := in.blob(*in.Manifest.Diff.Blob)
	if !ok {
		return "", fmt.Errorf("diff blob is missing")
	}
	return string(data), nil
}

// BaseFileTexts returns the base-side files in manifest order for model input.
func (in CaseInput) BaseFileTexts() []struct {
	Path    string
	Content string
} {
	out := make([]struct {
		Path    string
		Content string
	}, 0, len(in.Manifest.Files))
	for _, f := range in.Manifest.Files {
		if f.State != prinput.FileStateOK || f.Blob == nil {
			continue
		}
		data, ok := in.Blobs[*f.Blob]
		if !ok {
			continue
		}
		out = append(out, struct {
			Path    string
			Content string
		}{Path: f.Path, Content: string(data)})
	}
	return out
}

func buildReplayCaseInput(c Case, policy engine.Policy, policyHash string) (CaseInput, error) {
	r := c.Replay
	if r == nil {
		return CaseInput{}, fmt.Errorf("replay case %q has no replay facts", c.ID)
	}
	if r.Repo == "" || r.PR < 1 || !validHexLen(r.Base, 40) || !validHexLen(r.Head, 40) || !validHexLen(r.MergeBase, 40) {
		return CaseInput{}, fmt.Errorf("replay case %q has invalid identity", c.ID)
	}
	snap := facts.PRSnapshot{
		Repo:               r.Repo,
		PR:                 r.PR,
		Head:               r.Head,
		Base:               r.Base,
		Entries:            append([]facts.SnapshotEntry(nil), r.Entries...),
		Links:              append([]facts.SnapshotLink(nil), r.Links...),
		Complete:           r.Complete,
		Initiators:         []int64{},
		InitiatorsComplete: true,
	}
	if snap.Entries == nil {
		snap.Entries = []facts.SnapshotEntry{}
	}
	if snap.Links == nil {
		snap.Links = []facts.SnapshotLink{}
	}
	snapBytes, err := jcs.Marshal(snap)
	if err != nil {
		return CaseInput{}, fmt.Errorf("marshal snapshot for %s: %w", c.ID, err)
	}
	snapDigest := sha256Hex(snapBytes)

	blobs := map[string][]byte{}
	diffRef := prinput.DiffRef{State: r.DiffState, Bytes: r.DiffBytes}
	switch r.DiffState {
	case prinput.DiffStateOK, prinput.DiffStateBinary:
		digest := r.DiffDigest
		if digest == "" {
			digest = sha256Hex(r.DiffData)
		}
		if !validHexLen(digest, 64) {
			return CaseInput{}, fmt.Errorf("replay case %q has invalid diff digest", c.ID)
		}
		diffRef.Blob = &digest
		diffRef.Bytes = int64(len(r.DiffData))
		blobs[digest] = append([]byte(nil), r.DiffData...)
	case prinput.DiffStateTooLarge, prinput.DiffStateUnavailable:
		diffRef.Blob = nil
		diffRef.Bytes = 0
	default:
		return CaseInput{}, fmt.Errorf("replay case %q has invalid diff state %q", c.ID, r.DiffState)
	}
	textRaw, err := jcs.Marshal(prinput.PRText{Title: r.Text.Title, Body: r.Text.Body})
	if err != nil {
		return CaseInput{}, fmt.Errorf("marshal PR text for %s: %w", c.ID, err)
	}
	textDigest := sha256Hex(textRaw)
	blobs[textDigest] = textRaw

	baseByPath := map[string]ReplayBaseFile{}
	for _, f := range r.BaseFiles {
		baseByPath[f.Path] = f
	}
	basePaths := expectedBasePathsEntries(r.Entries)
	files := make([]prinput.FileRef, 0, len(basePaths))
	for _, p := range basePaths {
		f, ok := baseByPath[p]
		if !ok {
			files = append(files, prinput.FileRef{Path: p, State: prinput.FileStateMissing})
			continue
		}
		ref := prinput.FileRef{Path: p, State: f.State, Bytes: f.Bytes}
		if f.Blob != "" {
			if !validHexLen(f.Blob, 64) {
				return CaseInput{}, fmt.Errorf("replay case %q has invalid base file digest", c.ID)
			}
			digest := f.Blob
			ref.Blob = &digest
			if f.Data != nil {
				blobs[digest] = append([]byte(nil), f.Data...)
			}
		}
		files = append(files, ref)
	}
	for p := range baseByPath {
		found := false
		for _, bp := range basePaths {
			if bp == p {
				found = true
				break
			}
		}
		if !found {
			return CaseInput{}, fmt.Errorf("replay case %q base file %q is not a base-side change path", c.ID, p)
		}
	}
	prefixes := protectedPrefixes(policy.ClassPaths)
	if prefixes == nil {
		prefixes = []string{}
	}
	reasons := append([]string{}, r.Reasons...)
	if reasons == nil {
		reasons = []string{}
	}
	manifest := prinput.Manifest{
		V:             prinput.ManifestV,
		Repo:          r.Repo,
		PR:            r.PR,
		Head:          r.Head,
		Base:          r.Base,
		MergeBase:     r.MergeBase,
		PolicyHash:    policyHash,
		Snapshot:      snapDigest,
		Diff:          diffRef,
		Text:          prinput.TextRef{Blob: textDigest, Untrusted: true},
		Files:         files,
		LinksPrefixes: prefixes,
		Limits:        EvalLimits(),
		Complete:      r.Complete,
		Readable:      r.Readable,
		Reasons:       reasons,
	}
	manifestBytes, err := jcs.Marshal(manifest)
	if err != nil {
		return CaseInput{}, fmt.Errorf("marshal manifest for %s: %w", c.ID, err)
	}
	if _, err := prinput.DecodeManifest(manifestBytes); err != nil {
		return CaseInput{}, fmt.Errorf("decode manifest for %s: %w", c.ID, err)
	}
	return CaseInput{
		CaseID:         c.ID,
		CaseHash:       c.CaseHash,
		Snapshot:       snap,
		SnapshotDigest: snapDigest,
		Manifest:       manifest,
		ManifestBytes:  manifestBytes,
		InputHash:      sha256Hex(manifestBytes),
		Blobs:          blobs,
	}, nil
}

// WithMaxCases returns a corpus limited to the first n cases (already sorted
// by id) with corpus_hash recomputed over the selected cases. n <= 0 returns
// a copy unchanged.
func (c *Corpus) WithMaxCases(n int) (*Corpus, error) {
	if c == nil {
		return nil, fmt.Errorf("eval: nil corpus")
	}
	out := &Corpus{Root: c.Root, Cases: append([]Case(nil), c.Cases...), Hash: c.Hash}
	if n <= 0 || n >= len(out.Cases) {
		return out, nil
	}
	out.Cases = out.Cases[:n]
	hashes := make([]string, 0, len(out.Cases))
	for _, cs := range out.Cases {
		hashes = append(hashes, cs.CaseHash)
	}
	sort.Strings(hashes)
	raw, err := jcs.Marshal(hashes)
	if err != nil {
		return nil, fmt.Errorf("canonicalize corpus hashes: %w", err)
	}
	out.Hash = sha256Hex(raw)
	return out, nil
}
