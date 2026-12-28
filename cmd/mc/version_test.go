package main

import (
	"bytes"
	"debug/buildinfo"
	"errors"
	"os/exec"
	"path/filepath"
	"runtime/debug"
	"strings"
	"testing"
)

func TestS_303_1_VersionLine(t *testing.T) {
	cases := []struct {
		name string
		info *debug.BuildInfo
		want string
	}{
		{
			name: "version and revision",
			info: &debug.BuildInfo{
				Main:     debug.Module{Version: "v0.1.0"},
				Settings: []debug.BuildSetting{{Key: "vcs.revision", Value: "abc123"}, {Key: "vcs.modified", Value: "false"}},
			},
			want: "mc v0.1.0 (commit abc123)",
		},
		{
			name: "(devel) with revision and modified",
			info: &debug.BuildInfo{
				Main:     debug.Module{Version: "(devel)"},
				Settings: []debug.BuildSetting{{Key: "vcs.revision", Value: "abc123"}, {Key: "vcs.modified", Value: "true"}},
			},
			want: "mc commit abc123 (dirty)",
		},
		{
			name: "revision only",
			info: &debug.BuildInfo{
				Settings: []debug.BuildSetting{{Key: "vcs.revision", Value: "abc123"}},
			},
			want: "mc commit abc123",
		},
		{
			name: "version and revision with +dirty suffix",
			info: &debug.BuildInfo{
				Main:     debug.Module{Version: "v0.1.0+dirty"},
				Settings: []debug.BuildSetting{{Key: "vcs.revision", Value: "abc123"}},
			},
			want: "mc v0.1.0 (commit abc123, dirty)",
		},
		{
			name: "version only with +dirty suffix",
			info: &debug.BuildInfo{
				Main: debug.Module{Version: "v0.1.0+dirty"},
			},
			want: "mc v0.1.0 (dirty)",
		},
		{
			name: "version only",
			info: &debug.BuildInfo{
				Main: debug.Module{Version: "v0.1.0"},
			},
			want: "mc v0.1.0",
		},
		{
			name: "nil build info",
			info: nil,
			want: versionNoInfo,
		},
		{
			name: "empty module version",
			info: &debug.BuildInfo{},
			want: versionNoInfo,
		},
		{
			name: "(devel) with no revision",
			info: &debug.BuildInfo{
				Main:     debug.Module{Version: "(devel)"},
				Settings: []debug.BuildSetting{{Key: "vcs.modified", Value: "true"}},
			},
			want: versionNoInfo,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := versionLine(tc.info); got != tc.want {
				t.Errorf("versionLine = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestS_303_1_VersionCommand(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, "mc")
	novcs := filepath.Join(dir, "mc-novcs")
	for _, args := range [][]string{
		{"build", "-trimpath", "-o", bin, "."},
		{"build", "-trimpath", "-buildvcs=false", "-o", novcs, "."},
	} {
		cmd := exec.Command("go", args...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("go %s: %v\n%s", strings.Join(args, " "), err, out)
		}
	}

	runBin := func(path string) (int, string, string) {
		t.Helper()
		cmd := exec.Command(path, "version")
		var stdout, stderr bytes.Buffer
		cmd.Stdout = &stdout
		cmd.Stderr = &stderr
		err := cmd.Run()
		code := 0
		if err != nil {
			var exitErr *exec.ExitError
			if !errors.As(err, &exitErr) {
				t.Fatalf("running %s version: %v", path, err)
			}
			code = exitErr.ExitCode()
		}
		return code, stdout.String(), stderr.String()
	}

	// The build with VCS info reports what its own build info holds, or the
	// no-info line when the build has none.
	info, err := buildinfo.ReadFile(bin)
	if err != nil {
		t.Fatalf("read build info of %s: %v", bin, err)
	}
	var wantVersion, wantRevision string
	var wantModified bool
	for _, s := range info.Settings {
		switch s.Key {
		case "vcs.revision":
			wantRevision = s.Value
		case "vcs.modified":
			wantModified = s.Value == "true"
		}
	}
	wantVersion = info.Main.Version
	if wantVersion == "(devel)" {
		wantVersion = ""
	}
	if strings.HasSuffix(wantVersion, "+dirty") {
		wantVersion = strings.TrimSuffix(wantVersion, "+dirty")
		wantModified = true
	}

	code, stdout, stderr := runBin(bin)
	if code != 0 {
		t.Errorf("mc version exit code = %d, want 0", code)
	}
	if stderr != "" {
		t.Errorf("mc version stderr = %q, want empty", stderr)
	}
	if !strings.HasSuffix(stdout, "\n") || strings.Count(stdout, "\n") != 1 {
		t.Errorf("mc version stdout = %q, want exactly one line", stdout)
	}
	if wantVersion == "" && wantRevision == "" {
		if want := versionNoInfo + "\n"; stdout != want {
			t.Errorf("mc version stdout = %q, want %q", stdout, want)
		}
	} else {
		if wantVersion != "" && !strings.Contains(stdout, wantVersion) {
			t.Errorf("mc version stdout = %q, want it to contain version %q", stdout, wantVersion)
		}
		if wantRevision != "" && !strings.Contains(stdout, "commit "+wantRevision) {
			t.Errorf("mc version stdout = %q, want it to contain commit %q", stdout, wantRevision)
		}
		if wantModified != strings.Contains(stdout, "dirty") {
			t.Errorf("mc version stdout = %q, dirty marker = %v, want %v", stdout, strings.Contains(stdout, "dirty"), wantModified)
		}
	}

	// A build with no VCS information must not invent a version or commit.
	code, stdout, stderr = runBin(novcs)
	if code != 0 {
		t.Errorf("mc version (no vcs) exit code = %d, want 0", code)
	}
	if stderr != "" {
		t.Errorf("mc version (no vcs) stderr = %q, want empty", stderr)
	}
	if want := versionNoInfo + "\n"; stdout != want {
		t.Errorf("mc version (no vcs) stdout = %q, want %q", stdout, want)
	}
}

func TestS_303_1_VersionExtraArguments(t *testing.T) {
	for _, args := range [][]string{{"x"}, {"-h"}, {"--help"}} {
		name := strings.Join(args, "_")
		t.Run(name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := run(append([]string{"version"}, args...), &stdout, &stderr)
			if code != 2 {
				t.Errorf("exit code = %d, want 2", code)
			}
			if stdout.Len() != 0 {
				t.Errorf("stdout = %q, want empty", stdout.String())
			}
			if want := "mc version: unexpected argument \"" + args[0] + "\"\n"; !strings.Contains(stderr.String(), want) {
				t.Errorf("stderr = %q, want it to contain %q", stderr.String(), want)
			}
			if !strings.Contains(stderr.String(), "usage: mc version") {
				t.Errorf("stderr = %q, want usage: mc version", stderr.String())
			}
		})
	}
}

func TestS_303_2_HelpListsVersion(t *testing.T) {
	if !isCommand("version") {
		t.Error("isCommand(\"version\") = false, want true")
	}
	var stdout, stderr bytes.Buffer
	code := run([]string{"help"}, &stdout, &stderr)
	if code != 0 {
		t.Errorf("mc help exit code = %d, want 0", code)
	}
	if stderr.Len() != 0 {
		t.Errorf("mc help stderr = %q, want empty", stderr.String())
	}
	var found bool
	for _, line := range strings.Split(stdout.String(), "\n") {
		if strings.HasPrefix(line, "commands: ") && strings.Contains(line, "version") {
			found = true
		}
	}
	if !found {
		t.Errorf("mc help stdout = %q, want a commands line listing version", stdout.String())
	}
}
