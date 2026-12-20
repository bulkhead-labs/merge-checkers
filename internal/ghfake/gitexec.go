package ghfake

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

type gitRunner struct {
	path     string
	stateDir string
}

func (g *gitRunner) env(extra ...string) []string {
	base := []string{
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL=/dev/null",
		"HOME=" + filepath.Join(g.stateDir, "home"),
		"GIT_TERMINAL_PROMPT=0",
		"LC_ALL=C",
	}
	if p := os.Getenv("PATH"); p != "" {
		base = append(base, "PATH="+p)
	}
	base = append(base, extra...)
	return base
}

func (g *gitRunner) run(repoDir string, stdin []byte, extraEnv []string, args ...string) ([]byte, []byte, error) {
	full := append([]string{}, args...)
	if repoDir != "" {
		full = append([]string{"-C", repoDir}, full...)
	}
	cmd := exec.Command(g.path, full...)
	cmd.Env = g.env(extraEnv...)
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	var out, errBuf bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &errBuf
	err := cmd.Run()
	return out.Bytes(), errBuf.Bytes(), err
}

var ownerNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$`)

func validateOwnerOrRepoName(kind, name string) error {
	if name == "" || !ownerNameRe.MatchString(name) || strings.Contains(name, "..") || name == "." || name == ".." {
		return fmt.Errorf("invalid %s name %q", kind, name)
	}
	return nil
}

func validateBranchName(branch string) error {
	if branch == "" || strings.HasPrefix(branch, "-") || strings.ContainsAny(branch, "\x00\r\n") || strings.Contains(branch, "..") {
		return fmt.Errorf("invalid branch name %q", branch)
	}
	return nil
}

func (g *gitRunner) checkRefFormat(ref string) error {
	if ref == "" || strings.HasPrefix(ref, "-") || strings.ContainsAny(ref, "\x00\r\n") {
		return fmt.Errorf("invalid ref %q", ref)
	}
	_, _, err := g.run("", nil, nil, "check-ref-format", ref)
	if err != nil {
		return fmt.Errorf("invalid ref %q", ref)
	}
	return nil
}

func validateContentPath(p string) error {
	if p == "" || strings.HasPrefix(p, "/") || strings.ContainsRune(p, '\x00') || strings.Contains(p, "\r") || strings.Contains(p, "\n") || strings.Contains(p, "\\") {
		return fmt.Errorf("invalid path")
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return fmt.Errorf("invalid path")
		}
	}
	return nil
}

func (g *gitRunner) checkVersion() error {
	out, errOut, err := g.run("", nil, nil, "--version")
	if err != nil {
		return fmt.Errorf("ghfake: git --version: %v: %s", err, strings.TrimSpace(string(errOut)))
	}
	version := strings.TrimSpace(string(out))
	m := regexp.MustCompile(`^git version (\d+)\.(\d+)`).FindStringSubmatch(version)
	if m == nil {
		return fmt.Errorf("ghfake: cannot parse git version %q", version)
	}
	major, _ := strconv.Atoi(m[1])
	minor, _ := strconv.Atoi(m[2])
	if major < 2 || (major == 2 && minor < 40) {
		return fmt.Errorf("ghfake: git >= 2.40 required, found %s", version)
	}
	return nil
}

func (g *gitRunner) initBareRepo(dir string) error {
	if err := os.MkdirAll(filepath.Dir(dir), 0o700); err != nil {
		return err
	}
	if _, err := os.Stat(dir); err == nil {
		return fmt.Errorf("repo already exists")
	}
	_, errOut, err := g.run("", nil, nil, "init", "--bare", "--initial-branch="+defaultBranch, dir)
	if err != nil {
		return fmt.Errorf("git init --bare: %v: %s", err, strings.TrimSpace(string(errOut)))
	}
	// Ensure HEAD points at the default branch and hooks are not inherited.
	_, _, _ = g.run(dir, nil, nil, "symbolic-ref", "HEAD", "refs/heads/"+defaultBranch)
	return nil
}

const defaultBranch = "main"

func isHexSHA(s string) bool {
	if len(s) != 40 && len(s) != 64 {
		return false
	}
	for _, c := range s {
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

func (g *gitRunner) resolveCommit(repoDir, rev string) (string, error) {
	if rev == "" || strings.HasPrefix(rev, "-") || strings.ContainsAny(rev, "\x00\r\n ") {
		return "", fmt.Errorf("invalid revision %q", rev)
	}
	out, errOut, err := g.run(repoDir, nil, nil, "rev-parse", "--verify", "--end-of-options", rev+"^{commit}")
	if err != nil {
		return "", fmt.Errorf("resolve %q: %v: %s", rev, err, strings.TrimSpace(string(errOut)))
	}
	sha := strings.TrimSpace(string(out))
	if !isHexSHA(sha) {
		return "", fmt.Errorf("resolve %q: bad sha", rev)
	}
	return sha, nil
}

func (g *gitRunner) resolveTree(repoDir, rev string) (string, error) {
	if rev == "" || strings.HasPrefix(rev, "-") || strings.ContainsAny(rev, "\x00\r\n ") {
		return "", fmt.Errorf("invalid revision %q", rev)
	}
	out, errOut, err := g.run(repoDir, nil, nil, "rev-parse", "--verify", "--end-of-options", rev+"^{tree}")
	if err != nil {
		return "", fmt.Errorf("resolve tree %q: %v: %s", rev, err, strings.TrimSpace(string(errOut)))
	}
	sha := strings.TrimSpace(string(out))
	if !isHexSHA(sha) {
		return "", fmt.Errorf("resolve tree %q: bad sha", rev)
	}
	return sha, nil
}

func (g *gitRunner) resolveBranch(repoDir, branch string) (string, error) {
	if err := validateBranchName(branch); err != nil {
		return "", err
	}
	full := "refs/heads/" + branch
	if err := g.checkRefFormat(full); err != nil {
		return "", err
	}
	return g.resolveCommit(repoDir, full)
}

func (g *gitRunner) mergeBase(repoDir, a, b string) (string, error) {
	if !isHexSHA(a) || !isHexSHA(b) {
		return "", errors.New("invalid sha")
	}
	out, errOut, err := g.run(repoDir, nil, nil, "merge-base", "--end-of-options", a, b)
	if err != nil {
		return "", fmt.Errorf("merge-base: %v: %s", err, strings.TrimSpace(string(errOut)))
	}
	sha := strings.TrimSpace(string(out))
	if !isHexSHA(sha) {
		return "", errors.New("merge-base returned bad sha")
	}
	return sha, nil
}

func (g *gitRunner) revListRange(repoDir, from, to string) ([]string, error) {
	if !isHexSHA(from) || !isHexSHA(to) {
		return nil, errors.New("invalid sha")
	}
	out, errOut, err := g.run(repoDir, nil, nil, "rev-list", "--reverse", "--end-of-options", from+".."+to)
	if err != nil {
		return nil, fmt.Errorf("rev-list: %v: %s", err, strings.TrimSpace(string(errOut)))
	}
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	if len(lines) == 1 && lines[0] == "" {
		return nil, nil
	}
	return lines, nil
}

type DiffFile struct {
	Filename         string
	PreviousFilename string
	Status           string
	Additions        int
	Deletions        int
	Changes          int
	SHA              string
	Patch            string
	Binary           bool
}

type rawDiffEntry struct {
	OldSHA, NewSHA string
	Status         string
	OldPath        string
	NewPath        string
	Mode           string
}

func (g *gitRunner) diffEntries(repoDir, baseSHA, headSHA string) ([]*DiffFile, error) {
	if !isHexSHA(baseSHA) || !isHexSHA(headSHA) {
		return nil, errors.New("invalid sha")
	}
	// One command yields the raw section followed by the numstat section.
	out, errOut, err := g.run(repoDir, nil, nil, "-c", "core.quotepath=false", "diff", "--raw", "-z", "--numstat", "-M", baseSHA, headSHA)
	if err != nil {
		return nil, fmt.Errorf("git diff: %v: %s", err, strings.TrimSpace(string(errOut)))
	}
	tokens := bytes.Split(out, []byte{0})
	if len(tokens) > 0 && len(tokens[len(tokens)-1]) == 0 {
		tokens = tokens[:len(tokens)-1]
	}
	var entries []*rawDiffEntry
	i := 0
	for ; i < len(tokens); i++ {
		tok := string(tokens[i])
		if !strings.HasPrefix(tok, ":") {
			break
		}
		meta := strings.SplitN(tok[1:], " ", 5)
		if len(meta) < 5 {
			return nil, errors.New("malformed raw diff")
		}
		e := &rawDiffEntry{Mode: meta[1], OldSHA: meta[2], NewSHA: meta[3], Status: meta[4]}
		statusLetter := e.Status[:1]
		if statusLetter == "R" || statusLetter == "C" {
			if i+2 >= len(tokens) {
				return nil, errors.New("malformed raw rename diff")
			}
			i++
			e.OldPath = string(tokens[i])
			i++
			e.NewPath = string(tokens[i])
		} else {
			if i+1 >= len(tokens) {
				return nil, errors.New("malformed raw diff path")
			}
			i++
			e.OldPath = string(tokens[i])
			e.NewPath = e.OldPath
		}
		entries = append(entries, e)
	}
	type numstatEntry struct {
		Add, Del int
		Binary   bool
		OldPath  string
		NewPath  string
	}
	stats := map[string]numstatEntry{}
	for i < len(tokens) {
		tok := string(tokens[i])
		if tok == "" {
			i++
			continue
		}
		parts := strings.SplitN(tok, "\t", 3)
		if len(parts) != 3 {
			return nil, fmt.Errorf("malformed numstat: %q", tok)
		}
		ne := numstatEntry{}
		if parts[0] == "-" && parts[1] == "-" {
			ne.Binary = true
		} else {
			ne.Add, _ = strconv.Atoi(parts[0])
			ne.Del, _ = strconv.Atoi(parts[1])
		}
		if parts[2] == "" {
			if i+2 >= len(tokens) {
				return nil, errors.New("malformed numstat rename")
			}
			ne.OldPath = string(tokens[i+1])
			ne.NewPath = string(tokens[i+2])
			i += 3
		} else {
			ne.OldPath = parts[2]
			ne.NewPath = parts[2]
			i++
		}
		stats[ne.NewPath] = ne
		if ne.OldPath != ne.NewPath {
			stats[ne.OldPath] = ne
		}
	}
	// Per-file patch commands are expensive; GitHub also omits patch for very
	// large file lists, so tests with thousands of files stay fast.
	includePatches := len(entries) <= 100
	var files []*DiffFile
	for _, e := range entries {
		status := diffStatus(e.Status)
		df := &DiffFile{
			Filename: e.NewPath,
			Status:   status,
			SHA:      e.NewSHA,
		}
		if status == "removed" {
			df.SHA = e.OldSHA
		}
		if status == "renamed" || status == "copied" {
			df.PreviousFilename = e.OldPath
		}
		if st, ok := stats[e.NewPath]; ok {
			df.Additions = st.Add
			df.Deletions = st.Del
			df.Binary = st.Binary
		} else if st, ok := stats[e.OldPath]; ok {
			df.Additions = st.Add
			df.Deletions = st.Del
			df.Binary = st.Binary
		}
		df.Changes = df.Additions + df.Deletions
		if !df.Binary && includePatches {
			patch, err := g.filePatch(repoDir, baseSHA, headSHA, e)
			if err != nil {
				return nil, err
			}
			df.Patch = patch
		}
		files = append(files, df)
	}
	sort.SliceStable(files, func(i, j int) bool { return files[i].Filename < files[j].Filename })
	return files, nil
}

func diffStatus(raw string) string {
	if raw == "" {
		return "modified"
	}
	switch raw[0] {
	case 'A':
		return "added"
	case 'D':
		return "removed"
	case 'R':
		return "renamed"
	case 'C':
		return "copied"
	case 'T':
		return "changed"
	case 'M':
		return "modified"
	default:
		return "modified"
	}
}

func (g *gitRunner) filePatch(repoDir, baseSHA, headSHA string, e *rawDiffEntry) (string, error) {
	args := []string{"-c", "core.quotepath=false", "diff", "--no-color", "--no-ext-diff", "-M", baseSHA, headSHA, "--"}
	if e.OldPath != e.NewPath {
		args = append(args, e.OldPath, e.NewPath)
	} else {
		args = append(args, e.NewPath)
	}
	out, errOut, err := g.run(repoDir, nil, nil, args...)
	if err != nil {
		return "", fmt.Errorf("file patch: %v: %s", err, strings.TrimSpace(string(errOut)))
	}
	text := string(out)
	idx := strings.Index(text, "@@")
	if idx < 0 {
		return "", nil
	}
	return text[idx:], nil
}

func (g *gitRunner) diffText(repoDir, baseSHA, headSHA string) (string, error) {
	if !isHexSHA(baseSHA) || !isHexSHA(headSHA) {
		return "", errors.New("invalid sha")
	}
	out, errOut, err := g.run(repoDir, nil, nil, "-c", "core.quotepath=false", "diff", "--no-color", "--no-ext-diff", baseSHA, headSHA)
	if err != nil {
		return "", fmt.Errorf("git diff: %v: %s", err, strings.TrimSpace(string(errOut)))
	}
	return string(out), nil
}

func (g *gitRunner) formatPatch(repoDir, baseSHA, headSHA string) (string, error) {
	if !isHexSHA(baseSHA) || !isHexSHA(headSHA) {
		return "", errors.New("invalid sha")
	}
	out, errOut, err := g.run(repoDir, nil, nil, "-c", "core.quotepath=false", "format-patch", "--stdout", "--no-stat", "--no-signature", baseSHA+".."+headSHA)
	if err != nil {
		return "", fmt.Errorf("git format-patch: %v: %s", err, strings.TrimSpace(string(errOut)))
	}
	return string(out), nil
}

func (g *gitRunner) indexPack(repoDir, quarantineDir string, pack []byte) error {
	env := []string{
		"GIT_OBJECT_DIRECTORY=" + quarantineDir,
		"GIT_ALTERNATE_OBJECT_DIRECTORIES=" + filepath.Join(repoDir, "objects"),
	}
	_, errOut, err := g.run(repoDir, pack, env, "index-pack", "--stdin", "--fix-thin")
	if err != nil {
		return fmt.Errorf("index-pack: %v: %s", err, strings.TrimSpace(string(errOut)))
	}
	return nil
}

// mergeTreeWriteTree runs merge-tree --write-tree and returns the resulting
// tree SHA. conflict is true when git reports a merge conflict.
func (g *gitRunner) mergeTreeWriteTree(repoDir string, env []string, args ...string) (tree string, conflict bool, err error) {
	full := append([]string{"merge-tree", "--write-tree"}, args...)
	out, errOut, err := g.run(repoDir, nil, env, full...)
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) && exitErr.ExitCode() == 1 {
			return "", true, nil
		}
		return "", false, fmt.Errorf("merge-tree: %v: %s", err, strings.TrimSpace(string(errOut)))
	}
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	if len(lines) == 0 || !isHexSHA(strings.TrimSpace(lines[0])) {
		return "", false, fmt.Errorf("merge-tree returned malformed output: %q", string(out))
	}
	return strings.TrimSpace(lines[0]), false, nil
}

type gitAuthor struct {
	Name  string
	Email string
	Date  time.Time
}

func gitEnvDate(t time.Time) string {
	return fmt.Sprintf("%d +0000", t.UTC().Unix())
}

func (g *gitRunner) commitTree(repoDir, tree string, parents []string, message string, author *gitAuthor, now time.Time) (string, error) {
	if !isHexSHA(tree) {
		return "", errors.New("invalid tree")
	}
	args := []string{"commit-tree", tree}
	for _, p := range parents {
		if !isHexSHA(p) {
			return "", errors.New("invalid parent")
		}
		args = append(args, "-p", p)
	}
	a := gitAuthor{Name: "GitHub", Email: "noreply@github.com", Date: now}
	if author != nil {
		a = *author
	}
	env := []string{
		"GIT_AUTHOR_NAME=" + a.Name,
		"GIT_AUTHOR_EMAIL=" + a.Email,
		"GIT_AUTHOR_DATE=" + gitEnvDate(a.Date),
		"GIT_COMMITTER_NAME=GitHub",
		"GIT_COMMITTER_EMAIL=noreply@github.com",
		"GIT_COMMITTER_DATE=" + gitEnvDate(now),
	}
	if message == "" {
		message = "merge"
	}
	if !strings.HasSuffix(message, "\n") {
		message += "\n"
	}
	out, errOut, err := g.run(repoDir, []byte(message), env, args...)
	if err != nil {
		return "", fmt.Errorf("commit-tree: %v: %s", err, strings.TrimSpace(string(errOut)))
	}
	sha := strings.TrimSpace(string(out))
	if !isHexSHA(sha) {
		return "", errors.New("commit-tree returned bad sha")
	}
	return sha, nil
}

func (g *gitRunner) revParseRef(repoDir string, ref string, env []string) (string, error) {
	out, _, err := g.run(repoDir, nil, env, "rev-parse", "--verify", "--quiet", ref)
	if err != nil {
		return "", err
	}
	sha := strings.TrimSpace(string(out))
	if !isHexSHA(sha) {
		return "", errors.New("bad ref value")
	}
	return sha, nil
}

type gitCommitInfo struct {
	SHA            string
	AuthorName     string
	AuthorEmail    string
	AuthorDate     string
	CommitterName  string
	CommitterEmail string
	CommitterDate  string
	Parents        []string
	Message        string
	TreeSHA        string
}

func (g *gitRunner) commitInfo(repoDir, sha string) (*gitCommitInfo, error) {
	if !isHexSHA(sha) {
		return nil, errors.New("invalid sha")
	}
	format := "%H%x00%an%x00%ae%x00%aI%x00%cn%x00%ce%x00%cI%x00%P%x00%T%x00%B"
	out, errOut, err := g.run(repoDir, nil, nil, "show", "-s", "--format="+format, sha)
	if err != nil {
		return nil, fmt.Errorf("git show: %v: %s", err, strings.TrimSpace(string(errOut)))
	}
	parts := strings.Split(string(out), "\x00")
	if len(parts) < 10 {
		return nil, errors.New("malformed git show output")
	}
	info := &gitCommitInfo{
		SHA:            strings.TrimSpace(parts[0]),
		AuthorName:     parts[1],
		AuthorEmail:    parts[2],
		AuthorDate:     parts[3],
		CommitterName:  parts[4],
		CommitterEmail: parts[5],
		CommitterDate:  parts[6],
		TreeSHA:        strings.TrimSpace(parts[8]),
		Message:        strings.TrimRight(parts[9], "\n"),
	}
	if parents := strings.TrimSpace(parts[7]); parents != "" {
		info.Parents = strings.Fields(parents)
	}
	// Normalize dates to GitHub's date-time format.
	for _, pair := range []struct {
		in  string
		out *string
	}{
		{info.AuthorDate, &info.AuthorDate},
		{info.CommitterDate, &info.CommitterDate},
	} {
		if t, err := time.Parse(time.RFC3339, pair.in); err == nil {
			*pair.out = formatTime(t)
		}
	}
	return info, nil
}

type treeEntry struct {
	Mode string
	Type string
	SHA  string
	Path string
}

func (g *gitRunner) lsTree(repoDir, commitSHA, path string) ([]treeEntry, error) {
	if !isHexSHA(commitSHA) {
		return nil, errors.New("invalid sha")
	}
	args := []string{"ls-tree", "-z", commitSHA, "--"}
	if path != "" {
		args = append(args, path)
	}
	out, errOut, err := g.run(repoDir, nil, nil, args...)
	if err != nil {
		return nil, fmt.Errorf("ls-tree: %v: %s", err, strings.TrimSpace(string(errOut)))
	}
	var entries []treeEntry
	for _, tok := range bytes.Split(out, []byte{0}) {
		if len(tok) == 0 {
			continue
		}
		meta, p, ok := strings.Cut(string(tok), "\t")
		if !ok {
			continue
		}
		fields := strings.Fields(meta)
		if len(fields) < 3 {
			continue
		}
		entries = append(entries, treeEntry{Mode: fields[0], Type: fields[1], SHA: fields[2], Path: p})
	}
	return entries, nil
}

func (g *gitRunner) lsTreeRecursive(repoDir, treeSHA string) ([]treeEntry, error) {
	if !isHexSHA(treeSHA) {
		return nil, errors.New("invalid sha")
	}
	out, errOut, err := g.run(repoDir, nil, nil, "ls-tree", "-r", "-t", "-z", treeSHA)
	if err != nil {
		return nil, fmt.Errorf("ls-tree -r: %v: %s", err, strings.TrimSpace(string(errOut)))
	}
	var entries []treeEntry
	for _, tok := range bytes.Split(out, []byte{0}) {
		if len(tok) == 0 {
			continue
		}
		meta, p, ok := strings.Cut(string(tok), "\t")
		if !ok {
			continue
		}
		fields := strings.Fields(meta)
		if len(fields) < 3 {
			continue
		}
		entries = append(entries, treeEntry{Mode: fields[0], Type: fields[1], SHA: fields[2], Path: p})
	}
	return entries, nil
}

func (g *gitRunner) blobSizes(repoDir string, shas []string) map[string]int {
	sizes := make(map[string]int, len(shas))
	if len(shas) == 0 {
		return sizes
	}
	var in strings.Builder
	for _, sha := range shas {
		if !isHexSHA(sha) {
			continue
		}
		in.WriteString(sha)
		in.WriteByte('\n')
	}
	out, _, err := g.run(repoDir, []byte(in.String()), nil, "cat-file", "--batch-check=%(objectname) %(objectsize)")
	if err != nil {
		return sizes
	}
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		fields := strings.Fields(line)
		if len(fields) != 2 {
			continue
		}
		n, err := strconv.Atoi(fields[1])
		if err != nil {
			continue
		}
		sizes[fields[0]] = n
	}
	return sizes
}

func (g *gitRunner) catBlob(repoDir, sha string) ([]byte, error) {
	if !isHexSHA(sha) {
		return nil, errors.New("invalid sha")
	}
	out, errOut, err := g.run(repoDir, nil, nil, "cat-file", "-p", sha)
	if err != nil {
		return nil, fmt.Errorf("cat-file: %v: %s", err, strings.TrimSpace(string(errOut)))
	}
	return out, nil
}
