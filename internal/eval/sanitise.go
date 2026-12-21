package eval

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Printf-style helpers keep error messages stable and never echo untrusted
// file contents or matched secret values.
var secretSubstrings = []struct {
	needle string
	label  string
}{
	{"ghp_", "GitHub token prefix"},
	{"gho_", "GitHub token prefix"},
	{"ghu_", "GitHub token prefix"},
	{"ghs_", "GitHub token prefix"},
	{"ghr_", "GitHub token prefix"},
	{"github_pat_", "GitHub personal access token prefix"},
	{"glpat-", "GitLab token prefix"},
	{"xoxb-", "Slack token prefix"},
	{"xoxp-", "Slack token prefix"},
	{"xoxa-", "Slack token prefix"},
	{"xoxr-", "Slack token prefix"},
	{"xoxs-", "Slack token prefix"},
	{"AKIA", "AWS access key prefix"},
	{"AGE-SECRET-KEY-1", "age secret key prefix"},
}

var secretPatterns = []struct {
	re    *regexp.Regexp
	label string
}{
	{regexp.MustCompile(`(^|[^A-Za-z0-9_])sk-[A-Za-z0-9_-]{4,}`), "OpenAI-style secret key prefix"},
	{regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----`), "private key header"},
	{regexp.MustCompile(`(^|[^A-Za-z0-9_])AIza[0-9A-Za-z_-]{8,}`), "Google API key prefix"},
	{regexp.MustCompile(`(^|[^A-Za-z0-9_])ya29\.[0-9A-Za-z_-]{8,}`), "Google OAuth token prefix"},
	{regexp.MustCompile(`(^|[^A-Za-z0-9_])npm_[A-Za-z0-9]{8,}`), "npm token prefix"},
	{regexp.MustCompile(`(^|[^A-Za-z0-9_])pypi-[A-Za-z0-9_-]{8,}`), "PyPI token prefix"},
}

// scanSecretLike rejects text that matches an obvious secret-like pattern.
// The seeded corpus and fixtures must use inert placeholders only.
func scanSecretLike(what, value string) error {
	for _, p := range secretSubstrings {
		if strings.Contains(value, p.needle) {
			return fmt.Errorf("%s contains a secret-like pattern (%s)", what, p.label)
		}
	}
	for _, p := range secretPatterns {
		if p.re.MatchString(value) {
			return fmt.Errorf("%s contains a secret-like pattern (%s)", what, p.label)
		}
	}
	return nil
}

func checkText(what string, data []byte) error {
	if !utf8.Valid(data) {
		return fmt.Errorf("%s is not valid UTF-8 text", what)
	}
	if bytes.IndexByte(data, 0) >= 0 {
		return fmt.Errorf("%s contains NUL bytes (binary content)", what)
	}
	if err := scanSecretLike(what, string(data)); err != nil {
		return err
	}
	return nil
}

// validRepoPath validates a relative repository path from a seeded case.
func validRepoPath(what, p string) error {
	if p == "" {
		return fmt.Errorf("%s is empty", what)
	}
	if len(p) > 64*1024 {
		return fmt.Errorf("%s exceeds the maximum path length", what)
	}
	if !utf8.ValidString(p) {
		return fmt.Errorf("%s is not valid UTF-8", what)
	}
	if strings.ContainsRune(p, 0) {
		return fmt.Errorf("%s contains NUL", what)
	}
	if strings.HasPrefix(p, "/") || strings.HasPrefix(p, "\\") {
		return fmt.Errorf("%s is absolute", what)
	}
	if len(p) >= 2 && p[1] == ':' && ((p[0] >= 'a' && p[0] <= 'z') || (p[0] >= 'A' && p[0] <= 'Z')) {
		return fmt.Errorf("%s is absolute", what)
	}
	if strings.Contains(p, "\\") {
		return fmt.Errorf("%s contains a backslash", what)
	}
	for _, r := range p {
		if r < 0x20 || r == 0x7f {
			return fmt.Errorf("%s contains a control character", what)
		}
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return fmt.Errorf("%s has an empty or dot path segment", what)
		}
	}
	return nil
}

// validLinkTarget validates a seeded snapshot symlink target: relative text
// that stays inside the repository.
func validLinkTarget(p string) error {
	if p == "" {
		return fmt.Errorf("link target is empty")
	}
	if len(p) > 64*1024 {
		return fmt.Errorf("link target exceeds the maximum length")
	}
	if !utf8.ValidString(p) {
		return fmt.Errorf("link target is not valid UTF-8")
	}
	if strings.ContainsRune(p, 0) {
		return fmt.Errorf("link target contains NUL")
	}
	if strings.HasPrefix(p, "/") || strings.HasPrefix(p, "\\") || strings.Contains(p, "\\") {
		return fmt.Errorf("link target is absolute or contains a backslash")
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return fmt.Errorf("link target has an empty or dot path segment")
		}
	}
	for _, r := range p {
		if r < 0x20 || r == 0x7f {
			return fmt.Errorf("link target contains a control character")
		}
	}
	return nil
}

func readRegularFile(what, filePath string, maxBytes int64, rejectExec bool) ([]byte, error) {
	info, err := os.Lstat(filePath)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", what, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("%s is a symlink", what)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", what)
	}
	if rejectExec && info.Mode().Perm()&0o111 != 0 {
		return nil, fmt.Errorf("%s is executable", what)
	}
	if info.Size() > maxBytes {
		return nil, fmt.Errorf("%s is %d bytes, over the %d byte limit", what, info.Size(), maxBytes)
	}
	f, err := os.Open(filePath)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", what, err)
	}
	defer f.Close()
	after, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("%s: %w", what, err)
	}
	if !os.SameFile(info, after) || !after.Mode().IsRegular() {
		return nil, fmt.Errorf("%s changed while opening or is not a regular file", what)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", what, err)
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("%s exceeds the %d byte limit", what, maxBytes)
	}
	return data, nil
}

func lstatRegularDir(what, dirPath string) error {
	info, err := os.Lstat(dirPath)
	if err != nil {
		return fmt.Errorf("%s: %w", what, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%s is a symlink", what)
	}
	if !info.IsDir() {
		return fmt.Errorf("%s is not a directory", what)
	}
	return nil
}

type parsedDiffChange struct {
	Status       string
	Path         string
	PreviousPath string
}

var validChangeStatus = map[string]bool{
	"added":     true,
	"modified":  true,
	"removed":   true,
	"renamed":   true,
	"copied":    true,
	"changed":   true,
	"unchanged": true,
}

// parseDiff parses a git-style unified diff and returns one change per file
// section. It rejects binary patches, executable modes, non-UTF-8 text and
// anything that cannot be matched strictly to case.json changes.
func parseDiff(data []byte) ([]parsedDiffChange, error) {
	if err := checkText("diff.patch", data); err != nil {
		return nil, err
	}
	text := string(data)
	lines := strings.Split(text, "\n")
	if len(lines) > 0 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	if len(lines) == 0 {
		return nil, fmt.Errorf("diff.patch is empty")
	}
	var sections [][]string
	for _, line := range lines {
		if strings.HasPrefix(line, "diff --git ") {
			sections = append(sections, []string{line})
			continue
		}
		if strings.HasPrefix(line, "GIT binary patch") || strings.HasPrefix(line, "Binary files ") {
			return nil, fmt.Errorf("diff.patch contains binary file content")
		}
		if len(sections) == 0 {
			return nil, fmt.Errorf("diff.patch has content before the first file section")
		}
		sections[len(sections)-1] = append(sections[len(sections)-1], line)
	}
	out := make([]parsedDiffChange, 0, len(sections))
	seen := map[string]bool{}
	for i, sec := range sections {
		ch, err := parseDiffSection(sec)
		if err != nil {
			return nil, fmt.Errorf("diff.patch section %d: %w", i+1, err)
		}
		if seen[ch.Path] {
			return nil, fmt.Errorf("diff.patch has duplicate section for %q", ch.Path)
		}
		seen[ch.Path] = true
		out = append(out, ch)
	}
	for i := 1; i < len(out); i++ {
		if out[i].Path < out[i-1].Path {
			return nil, fmt.Errorf("diff.patch sections are not sorted by path")
		}
	}
	return out, nil
}

func parseDiffMode(what, raw string) error {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return fmt.Errorf("%s is empty", what)
	}
	mode, err := strconv.ParseUint(raw, 8, 32)
	if err != nil {
		return fmt.Errorf("%s is not an octal file mode", what)
	}
	if mode&0o111 != 0 {
		return fmt.Errorf("%s marks executable content", what)
	}
	if mode&0o170000 != 0o100000 {
		return fmt.Errorf("%s is not a regular file mode", what)
	}
	return nil
}

func parseDiffSection(sec []string) (parsedDiffChange, error) {
	header := strings.TrimPrefix(sec[0], "diff --git ")
	idx := strings.Index(header, " b/")
	if idx < 0 {
		return parsedDiffChange{}, fmt.Errorf("malformed diff --git header")
	}
	oldSide := header[:idx]
	newSide := header[idx+1:]
	if !strings.HasPrefix(oldSide, "a/") || !strings.HasPrefix(newSide, "b/") {
		return parsedDiffChange{}, fmt.Errorf("malformed diff --git paths")
	}
	oldPath := strings.TrimPrefix(oldSide, "a/")
	newPath := strings.TrimPrefix(newSide, "b/")
	if strings.Contains(oldSide, `"`) || strings.Contains(newSide, `"`) {
		return parsedDiffChange{}, fmt.Errorf("quoted diff paths are not supported")
	}
	if err := validRepoPath("diff old path", oldPath); err != nil {
		return parsedDiffChange{}, err
	}
	if err := validRepoPath("diff new path", newPath); err != nil {
		return parsedDiffChange{}, err
	}

	var (
		newFile, deletedFile bool
		oldModeChange        bool
		renameFrom, renameTo string
		copyFrom, copyTo     string
		sawMinus, sawPlus    bool
		oldNull, newNull     bool
		hunks                int
		inHunk               bool
	)
	for _, line := range sec[1:] {
		if strings.HasPrefix(line, "GIT binary patch") || strings.HasPrefix(line, "Binary files ") {
			return parsedDiffChange{}, fmt.Errorf("contains binary file content")
		}
		if inHunk {
			switch {
			case strings.HasPrefix(line, "@@ "):
				hunks++
			case strings.HasPrefix(line, "@@"):
				return parsedDiffChange{}, fmt.Errorf("malformed hunk header")
			case line == "":
				return parsedDiffChange{}, fmt.Errorf("empty line inside a hunk")
			case strings.HasPrefix(line, `\`):
			case line[0] == '+' || line[0] == '-' || line[0] == ' ':
			default:
				return parsedDiffChange{}, fmt.Errorf("unexpected line inside a hunk")
			}
			continue
		}
		switch {
		case strings.HasPrefix(line, "new file mode "):
			if newFile {
				return parsedDiffChange{}, fmt.Errorf("duplicate new file mode")
			}
			if err := parseDiffMode("new file mode", strings.TrimPrefix(line, "new file mode ")); err != nil {
				return parsedDiffChange{}, err
			}
			newFile = true
		case strings.HasPrefix(line, "deleted file mode "):
			if deletedFile {
				return parsedDiffChange{}, fmt.Errorf("duplicate deleted file mode")
			}
			if err := parseDiffMode("deleted file mode", strings.TrimPrefix(line, "deleted file mode ")); err != nil {
				return parsedDiffChange{}, err
			}
			deletedFile = true
		case strings.HasPrefix(line, "old mode "):
			if err := parseDiffMode("old mode", strings.TrimPrefix(line, "old mode ")); err != nil {
				return parsedDiffChange{}, err
			}
			oldModeChange = true
		case strings.HasPrefix(line, "new mode "):
			if err := parseDiffMode("new mode", strings.TrimPrefix(line, "new mode ")); err != nil {
				return parsedDiffChange{}, err
			}
			oldModeChange = true
		case strings.HasPrefix(line, "index "):
			fields := strings.Fields(strings.TrimPrefix(line, "index "))
			if len(fields) != 1 && len(fields) != 2 {
				return parsedDiffChange{}, fmt.Errorf("malformed index line")
			}
			if len(fields) == 2 {
				if err := parseDiffMode("index mode", fields[1]); err != nil {
					return parsedDiffChange{}, err
				}
			}
		case strings.HasPrefix(line, "similarity index "), strings.HasPrefix(line, "dissimilarity index "):
		case strings.HasPrefix(line, "rename from "):
			renameFrom = strings.TrimPrefix(line, "rename from ")
			if err := validRepoPath("rename from path", renameFrom); err != nil {
				return parsedDiffChange{}, err
			}
		case strings.HasPrefix(line, "rename to "):
			renameTo = strings.TrimPrefix(line, "rename to ")
			if err := validRepoPath("rename to path", renameTo); err != nil {
				return parsedDiffChange{}, err
			}
		case strings.HasPrefix(line, "copy from "):
			copyFrom = strings.TrimPrefix(line, "copy from ")
			if err := validRepoPath("copy from path", copyFrom); err != nil {
				return parsedDiffChange{}, err
			}
		case strings.HasPrefix(line, "copy to "):
			copyTo = strings.TrimPrefix(line, "copy to ")
			if err := validRepoPath("copy to path", copyTo); err != nil {
				return parsedDiffChange{}, err
			}
		case strings.HasPrefix(line, "--- "):
			sawMinus = true
			p := strings.TrimPrefix(line, "--- ")
			if p == "/dev/null" {
				oldNull = true
			} else {
				if !strings.HasPrefix(p, "a/") {
					return parsedDiffChange{}, fmt.Errorf("malformed --- header")
				}
				if got := strings.TrimPrefix(p, "a/"); got != oldPath {
					return parsedDiffChange{}, fmt.Errorf("--- path does not match diff header")
				}
			}
		case strings.HasPrefix(line, "+++ "):
			sawPlus = true
			p := strings.TrimPrefix(line, "+++ ")
			if p == "/dev/null" {
				newNull = true
			} else {
				if !strings.HasPrefix(p, "b/") {
					return parsedDiffChange{}, fmt.Errorf("malformed +++ header")
				}
				if got := strings.TrimPrefix(p, "b/"); got != newPath {
					return parsedDiffChange{}, fmt.Errorf("+++ path does not match diff header")
				}
			}
		case strings.HasPrefix(line, "@@"):
			if !strings.HasPrefix(line, "@@ ") {
				return parsedDiffChange{}, fmt.Errorf("malformed hunk header")
			}
			inHunk = true
			hunks++
		case strings.HasPrefix(line, `\`):
			// "\ No newline at end of file" may appear between headers/hunks.
		default:
			return parsedDiffChange{}, fmt.Errorf("unexpected diff header line")
		}
	}
	if renameFrom != "" || renameTo != "" {
		if renameFrom == "" || renameTo == "" {
			return parsedDiffChange{}, fmt.Errorf("incomplete rename metadata")
		}
		if copyFrom != "" || copyTo != "" {
			return parsedDiffChange{}, fmt.Errorf("diff section mixes rename and copy metadata")
		}
	}
	if copyFrom != "" || copyTo != "" {
		if copyFrom == "" || copyTo == "" {
			return parsedDiffChange{}, fmt.Errorf("incomplete copy metadata")
		}
	}
	if newFile && deletedFile {
		return parsedDiffChange{}, fmt.Errorf("section is both added and deleted")
	}
	if (newFile || deletedFile) && (renameFrom != "" || renameTo != "" || copyFrom != "" || copyTo != "") {
		return parsedDiffChange{}, fmt.Errorf("section mixes add/delete and rename/copy metadata")
	}
	if oldModeChange && (newFile || deletedFile || renameFrom != "" || renameTo != "" || copyFrom != "" || copyTo != "") {
		return parsedDiffChange{}, fmt.Errorf("section mixes mode change with add/delete/rename/copy metadata")
	}
	if hunks == 0 {
		return parsedDiffChange{}, fmt.Errorf("section has no hunks")
	}
	if !sawMinus || !sawPlus {
		return parsedDiffChange{}, fmt.Errorf("section is missing ---/+++ file headers")
	}

	switch {
	case newFile:
		if !oldNull || newNull || oldPath != newPath {
			return parsedDiffChange{}, fmt.Errorf("added file headers are inconsistent")
		}
		return parsedDiffChange{Status: "added", Path: newPath}, nil
	case deletedFile:
		if oldNull || !newNull || oldPath != newPath {
			return parsedDiffChange{}, fmt.Errorf("removed file headers are inconsistent")
		}
		return parsedDiffChange{Status: "removed", Path: newPath}, nil
	case renameFrom != "":
		if renameFrom != oldPath || renameTo != newPath || oldPath == newPath || oldNull || newNull {
			return parsedDiffChange{}, fmt.Errorf("rename headers are inconsistent")
		}
		return parsedDiffChange{Status: "renamed", Path: newPath, PreviousPath: oldPath}, nil
	case copyFrom != "":
		if copyFrom != oldPath || copyTo != newPath || oldPath == newPath || oldNull || newNull {
			return parsedDiffChange{}, fmt.Errorf("copy headers are inconsistent")
		}
		return parsedDiffChange{Status: "copied", Path: newPath, PreviousPath: oldPath}, nil
	case oldModeChange:
		if oldNull || newNull || oldPath != newPath {
			return parsedDiffChange{}, fmt.Errorf("mode-change headers are inconsistent")
		}
		return parsedDiffChange{Status: "changed", Path: newPath}, nil
	default:
		if oldNull || newNull || oldPath != newPath {
			return parsedDiffChange{}, fmt.Errorf("modified file headers are inconsistent")
		}
		return parsedDiffChange{Status: "modified", Path: newPath}, nil
	}
}
