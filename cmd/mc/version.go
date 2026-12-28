package main

import (
	"fmt"
	"io"
	"runtime/debug"
	"strings"
)

const versionNoInfo = "mc version unknown (no version or commit information in the build)"

// versionLine formats one build's version from its build info. A "(devel)"
// or empty module version and a "true" vcs.modified setting are reported as
// absent/modified rather than invented.
func versionLine(info *debug.BuildInfo) string {
	if info == nil {
		return versionNoInfo
	}
	version := info.Main.Version
	if version == "(devel)" {
		version = ""
	}
	modified := false
	if strings.HasSuffix(version, "+dirty") {
		version = strings.TrimSuffix(version, "+dirty")
		modified = true
	}
	var revision string
	for _, setting := range info.Settings {
		switch setting.Key {
		case "vcs.revision":
			revision = setting.Value
		case "vcs.modified":
			if setting.Value == "true" {
				modified = true
			}
		}
	}
	dirty := ""
	if modified {
		dirty = ", dirty"
	}
	switch {
	case version != "" && revision != "":
		return fmt.Sprintf("mc %s (commit %s%s)", version, revision, dirty)
	case revision != "":
		if modified {
			return fmt.Sprintf("mc commit %s (dirty)", revision)
		}
		return fmt.Sprintf("mc commit %s", revision)
	case version != "":
		if modified {
			return fmt.Sprintf("mc %s (dirty)", version)
		}
		return fmt.Sprintf("mc %s", version)
	default:
		return versionNoInfo
	}
}

func writeVersionUsage(w io.Writer) {
	fmt.Fprintln(w, "usage: mc version")
}

func runVersion(args []string, stdout, stderr io.Writer) int {
	if len(args) > 0 {
		fmt.Fprintf(stderr, "mc version: unexpected argument %q\n", args[0])
		writeVersionUsage(stderr)
		return 2
	}
	info, ok := debug.ReadBuildInfo()
	if !ok {
		info = nil
	}
	fmt.Fprintln(stdout, versionLine(info))
	return 0
}
