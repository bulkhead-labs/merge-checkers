package prready

import (
	"fmt"
	"strconv"
	"strings"
)

const (
	minGitMajor = 2
	minGitMinor = 38
)

type commit struct {
	SHA     string
	Message string
}

// gitHardening pins config that would otherwise change git's output format or
// behavior from user or repo config.
var gitHardening = []string{
	"--no-pager",
	"-c", "color.ui=never",
	"-c", "diff.interHunkContext=0",
	"-c", "diff.suppressBlankEmpty=false",
	"-c", "log.showSignature=false",
}

func (r *runner) git(args ...string) (stdout, stderr string, code int, err error) {
	full := make([]string, 0, len(gitHardening)+len(args))
	full = append(full, gitHardening...)
	full = append(full, args...)
	return r.run("git", full...)
}

func (r *runner) headSHA() (string, error) {
	out, errOut, code, err := r.git("rev-parse", "HEAD")
	if err != nil {
		return "", fmt.Errorf("run git rev-parse HEAD: %w", err)
	}
	if code != 0 {
		return "", fmt.Errorf("git rev-parse HEAD failed (exit %d): %s", code, strings.TrimSpace(errOut))
	}
	sha := strings.TrimSpace(out)
	if sha == "" {
		return "", fmt.Errorf("git rev-parse HEAD returned no commit")
	}
	return sha, nil
}

func (r *runner) localBranch() string {
	out, _, code, err := r.git("rev-parse", "--abbrev-ref", "HEAD")
	if err != nil || code != 0 {
		return "(unknown)"
	}
	return strings.TrimSpace(out)
}

func (r *runner) gitStatus() ([]string, error) {
	out, errOut, code, err := r.git("status", "--porcelain", "-z", "--untracked-files=normal")
	if err != nil {
		return nil, fmt.Errorf("run git status: %w", err)
	}
	if code != 0 {
		return nil, fmt.Errorf("git status failed (exit %d): %s", code, strings.TrimSpace(errOut))
	}
	return parseStatusPorcelainZ(out), nil
}

// parseStatusPorcelainZ parses `git status --porcelain -z`: records are
// NUL-terminated, paths are unquoted, and a rename or copy record is followed
// by a separate NUL-terminated original path.
func parseStatusPorcelainZ(out string) []string {
	fields := strings.Split(out, "\x00")
	var lines []string
	for i := 0; i < len(fields); i++ {
		rec := fields[i]
		if rec == "" {
			continue
		}
		if len(rec) < 3 || rec[2] != ' ' {
			lines = append(lines, rec)
			continue
		}
		xy := rec[:2]
		path := rec[3:]
		if (xy[0] == 'R' || xy[0] == 'C' || xy[1] == 'R' || xy[1] == 'C') && i+1 < len(fields) {
			orig := fields[i+1]
			i++
			lines = append(lines, xy+" "+orig+" -> "+path)
			continue
		}
		lines = append(lines, xy+" "+path)
	}
	return lines
}

func (r *runner) fetchBase(baseRef string) (string, error) {
	out, errOut, code, err := r.git("fetch", "--no-tags", "origin", baseRef)
	if err != nil {
		return "", fmt.Errorf("run git fetch origin %s: %w", baseRef, err)
	}
	if code != 0 {
		return "", fmt.Errorf("git fetch origin %s failed (exit %d): %s", baseRef, code, strings.TrimSpace(out+errOut))
	}
	mbOut, errOut, code, err := r.git("merge-base", "HEAD", "FETCH_HEAD")
	if err != nil {
		return "", fmt.Errorf("run git merge-base: %w", err)
	}
	if code != 0 {
		return "", fmt.Errorf("git merge-base HEAD FETCH_HEAD failed (exit %d): %s", code, strings.TrimSpace(errOut))
	}
	base := strings.TrimSpace(mbOut)
	if base == "" {
		return "", fmt.Errorf("git merge-base returned no commit")
	}
	return base, nil
}

func (r *runner) commitMessages(base string) ([]commit, error) {
	out, errOut, code, err := r.git("rev-list", base+"..HEAD")
	if err != nil {
		return nil, fmt.Errorf("run git rev-list: %w", err)
	}
	if code != 0 {
		return nil, fmt.Errorf("git rev-list failed (exit %d): %s", code, strings.TrimSpace(errOut))
	}
	var commits []commit
	for _, sha := range strings.Fields(out) {
		msg, errOut, code, err := r.git("show", "-s", "--no-notes", "--no-show-signature", "--encoding=UTF-8", "--format=%B", sha)
		if err != nil {
			return nil, fmt.Errorf("run git show %s: %w", sha, err)
		}
		if code != 0 {
			return nil, fmt.Errorf("git show %s failed (exit %d): %s", sha, code, strings.TrimSpace(errOut))
		}
		commits = append(commits, commit{SHA: sha, Message: msg})
	}
	return commits, nil
}

func (r *runner) checkGitVersion() error {
	out, errOut, code, err := r.git("--version")
	if err != nil {
		return fmt.Errorf("run git --version: %w", err)
	}
	if code != 0 {
		return fmt.Errorf("git --version failed (exit %d): %s", code, strings.TrimSpace(errOut))
	}
	fields := strings.Fields(strings.TrimSpace(out))
	if len(fields) < 3 || fields[0] != "git" || fields[1] != "version" {
		return fmt.Errorf("unrecognised git --version output %q", strings.TrimSpace(out))
	}
	version := strings.TrimPrefix(fields[2], "v")
	parts := strings.Split(version, ".")
	if len(parts) < 2 {
		return fmt.Errorf("unrecognised git version %q", fields[2])
	}
	major, err := strconv.Atoi(parts[0])
	if err != nil {
		return fmt.Errorf("unrecognised git version %q", fields[2])
	}
	minor, err := strconv.Atoi(parts[1])
	if err != nil {
		return fmt.Errorf("unrecognised git version %q", fields[2])
	}
	if major < minGitMajor || (major == minGitMajor && minor < minGitMinor) {
		return fmt.Errorf("git %s is too old: git merge-tree --write-tree needs git %d.%d or newer", fields[2], minGitMajor, minGitMinor)
	}
	return nil
}

// mergeTreeConflicts returns the conflicting paths against FETCH_HEAD. An empty
// result with a nil error means the merge is clean; any exit other than 0 or 1
// is an error.
func (r *runner) mergeTreeConflicts() ([]string, error) {
	out, errOut, code, err := r.git("merge-tree", "--write-tree", "--name-only", "-z", "HEAD", "FETCH_HEAD")
	if err != nil {
		return nil, fmt.Errorf("run git merge-tree: %w", err)
	}
	switch code {
	case 0:
		return nil, nil
	case 1:
		conflicts := parseMergeTreeConflicts(out)
		if len(conflicts) == 0 {
			return nil, fmt.Errorf("git merge-tree reported conflicts but named no files: %s", strings.TrimSpace(out+"\n"+errOut))
		}
		return conflicts, nil
	default:
		return nil, fmt.Errorf("git merge-tree failed (exit %d): %s", code, strings.TrimSpace(errOut))
	}
}

func parseMergeTreeConflicts(out string) []string {
	fields := strings.Split(out, "\x00")
	var files []string
	// Field 0 is the written tree OID; NUL-terminated conflicted paths follow
	// until the empty field that precedes the informational conflict messages.
	for i := 1; i < len(fields); i++ {
		if fields[i] == "" {
			break
		}
		files = append(files, fields[i])
	}
	return files
}

func (r *runner) changedFiles(base string) ([]string, error) {
	out, errOut, code, err := r.git("diff", "--name-only", "--no-renames", "--no-color", "--no-ext-diff", "--no-textconv", "--no-relative", "--ignore-submodules=none", "-z", base+"..HEAD")
	if err != nil {
		return nil, fmt.Errorf("run git diff: %w", err)
	}
	if code != 0 {
		return nil, fmt.Errorf("git diff failed (exit %d): %s", code, strings.TrimSpace(errOut))
	}
	var files []string
	for _, path := range strings.Split(out, "\x00") {
		if path != "" {
			files = append(files, path)
		}
	}
	return files, nil
}
