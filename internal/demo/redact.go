package demo

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
)

var tokenPatterns = []*regexp.Regexp{
	regexp.MustCompile(`mct_[A-Za-z0-9_-]{20,}`),
	regexp.MustCompile(`ghp_[A-Za-z0-9]{20,}`),
	regexp.MustCompile(`ghs_[A-Za-z0-9_]{20,}`),
}

// SecretSet collects secret values that must never appear in failure output.
type SecretSet struct {
	mu     sync.Mutex
	values []string
}

// NewSecretSet returns an empty secret set.
func NewSecretSet() *SecretSet { return &SecretSet{} }

// Add records a secret value for redaction. Empty values are ignored.
func (s *SecretSet) Add(value string) {
	if s == nil || value == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, existing := range s.values {
		if existing == value {
			return
		}
	}
	s.values = append(s.values, value)
}

// Values returns a copy of the recorded secrets, longest first.
func (s *SecretSet) Values() []string {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	out := append([]string(nil), s.values...)
	sort.SliceStable(out, func(i, j int) bool { return len(out[i]) > len(out[j]) })
	return out
}

// Scrub removes planted secrets and token-shaped strings from text.
func Scrub(text string, secrets []string) string {
	for _, secret := range secrets {
		if secret == "" {
			continue
		}
		text = strings.ReplaceAll(text, secret, "[REDACTED]")
	}
	for _, re := range tokenPatterns {
		text = re.ReplaceAllString(text, "[REDACTED]")
	}
	return text
}

// Failure is a failed walkthrough step with the diagnostics printed for a
// person. Program is "mc play" for the playground; empty means "mc demo".
type Failure struct {
	Program       string
	Step          string
	Err           error
	StackDir      string
	SupervisorLog string
	Secrets       []string
	// LogLines is the number of tail lines kept per log; zero means 20.
	LogLines int
}

func (f *Failure) program() string {
	if f != nil && f.Program != "" {
		return f.Program
	}
	return "mc demo"
}

func (f *Failure) errorLabel() string {
	if f != nil && f.Program != "" {
		return f.Program
	}
	return "demo"
}

// Error implements error.
func (f *Failure) Error() string {
	step := f.Step
	if step == "" {
		step = "unknown"
	}
	if f.Err == nil {
		return fmt.Sprintf("%s failed at step %s", f.errorLabel(), step)
	}
	return fmt.Sprintf("%s failed at step %s: %v", f.errorLabel(), step, f.Err)
}

// ExitCode is the process exit code for a failed demo.
func (f *Failure) ExitCode() int { return 1 }

// Print writes the scrubbed failure diagnostics to w.
func (f *Failure) Print(w io.Writer) {
	if w == nil {
		return
	}
	_, _ = io.WriteString(w, f.Format())
}

// Format returns the scrubbed failure diagnostics: the failed step, its cause,
// the last lines of every child log under StackDir/logs and the supervisor
// buffer.
func (f *Failure) Format() string {
	limit := f.LogLines
	if limit <= 0 {
		limit = 20
	}
	var b strings.Builder
	step := f.Step
	if step == "" {
		step = "unknown"
	}
	fmt.Fprintf(&b, "%s failed at step: %s\n", f.program(), Scrub(step, f.Secrets))
	if f.Err != nil {
		fmt.Fprintf(&b, "  %s\n", Scrub(f.Err.Error(), f.Secrets))
	}
	fmt.Fprintln(&b, "Last log lines (tokens removed):")
	if f.StackDir != "" {
		logsDir := filepath.Join(f.StackDir, "logs")
		entries, err := os.ReadDir(logsDir)
		if err == nil {
			names := make([]string, 0, len(entries))
			for _, entry := range entries {
				if !entry.IsDir() && strings.HasSuffix(entry.Name(), ".log") {
					names = append(names, entry.Name())
				}
			}
			sort.Strings(names)
			for _, name := range names {
				data, err := os.ReadFile(filepath.Join(logsDir, name))
				if err != nil {
					continue
				}
				lines := tailLines(string(data), limit)
				fmt.Fprintf(&b, "--- logs/%s (last %d lines) ---\n", name, len(lines))
				for _, line := range lines {
					fmt.Fprintln(&b, Scrub(line, f.Secrets))
				}
			}
		}
	}
	if supervisor := strings.TrimSpace(f.SupervisorLog); supervisor != "" {
		lines := tailLines(f.SupervisorLog, limit)
		fmt.Fprintf(&b, "--- supervisor (last %d lines) ---\n", len(lines))
		for _, line := range lines {
			fmt.Fprintln(&b, Scrub(line, f.Secrets))
		}
	}
	return b.String()
}

func tailLines(text string, n int) []string {
	if n <= 0 {
		return nil
	}
	text = strings.ReplaceAll(text, "\r\n", "\n")
	lines := strings.Split(text, "\n")
	for len(lines) > 0 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return lines
}
