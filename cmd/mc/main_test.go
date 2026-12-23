package main

import (
	"bytes"
	"errors"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestS_9_5_UnbuiltCommandsSayNotImplemented(t *testing.T) {
	cmds := [][]string{
		{"egress"},
		{"mcp"},
		{"unseal"},
		{"secrets"},
		{"migrate"},
		{"backup"},
	}

	for _, args := range cmds {
		name := strings.Join(args, "_")
		t.Run(name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := run(args, &stdout, &stderr)

			if code != 1 {
				t.Errorf("exit code = %d, want 1", code)
			}
			if stdout.Len() != 0 {
				t.Errorf("stdout = %q, want empty", stdout.String())
			}
			want := "mc " + args[0] + ": not implemented\n"
			if stderr.String() != want {
				t.Errorf("stderr = %q, want %q", stderr.String(), want)
			}
		})
	}
}

func TestS_9_5_UsageForUnknownAndHelp(t *testing.T) {
	for _, args := range [][]string{nil, {"bogus"}} {
		name := "no_args"
		if len(args) > 0 {
			name = args[0]
		}
		t.Run(name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := run(args, &stdout, &stderr)
			if code != 2 {
				t.Errorf("exit code = %d, want 2", code)
			}
			if stdout.Len() != 0 {
				t.Errorf("stdout = %q, want empty", stdout.String())
			}
			if !strings.Contains(stderr.String(), "usage: mc") {
				t.Errorf("stderr = %q, want usage", stderr.String())
			}
		})
	}

	for _, arg := range []string{"help", "-h"} {
		t.Run(arg, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := run([]string{arg}, &stdout, &stderr)
			if code != 0 {
				t.Errorf("exit code = %d, want 0", code)
			}
			if stderr.Len() != 0 {
				t.Errorf("stderr = %q, want empty", stderr.String())
			}
			if !strings.Contains(stdout.String(), "usage: mc") {
				t.Errorf("stdout = %q, want usage", stdout.String())
			}
		})
	}
}

func TestS_9_5_BinaryBuilds(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "mc")
	build := exec.Command("go", "build", "-o", bin, ".")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("go build ./cmd/mc: %v\n%s", err, out)
	}

	runBin := func(args ...string) (int, string, string) {
		cmd := exec.Command(bin, args...)
		var stdout, stderr bytes.Buffer
		cmd.Stdout = &stdout
		cmd.Stderr = &stderr
		err := cmd.Run()
		code := 0
		if err != nil {
			var exitErr *exec.ExitError
			if !errors.As(err, &exitErr) {
				t.Fatalf("running %s %v: %v", bin, args, err)
			}
			code = exitErr.ExitCode()
		}
		return code, stdout.String(), stderr.String()
	}

	code, stdout, stderr := runBin("enforce")
	if code != 2 {
		t.Errorf("mc enforce exit code = %d, want 2", code)
	}
	if stdout != "" {
		t.Errorf("mc enforce stdout = %q, want empty", stdout)
	}
	if !strings.Contains(stderr, "usage: mc enforce") || !strings.Contains(stderr, "--org") {
		t.Errorf("mc enforce stderr = %q, want usage", stderr)
	}

	code, stdout, stderr = runBin("doctor")
	if code != 2 {
		t.Errorf("mc doctor exit code = %d, want 2", code)
	}
	if stdout != "" {
		t.Errorf("mc doctor stdout = %q, want empty", stdout)
	}
	if !strings.Contains(stderr, "usage: mc doctor") || !strings.Contains(stderr, "--org") {
		t.Errorf("mc doctor stderr = %q, want usage", stderr)
	}

	code, stdout, stderr = runBin("help")
	if code != 0 {
		t.Errorf("mc help exit code = %d, want 0", code)
	}
	if stderr != "" {
		t.Errorf("mc help stderr = %q, want empty", stderr)
	}
	if !strings.Contains(stdout, "usage: mc") {
		t.Errorf("mc help stdout = %q, want usage", stdout)
	}
}
