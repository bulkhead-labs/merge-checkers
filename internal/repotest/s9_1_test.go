package repotest

import (
	"regexp"
	"strings"
	"testing"
)

func TestS_9_1_SetupNeedsNoRoot(t *testing.T) {
	script := readRepoFile(t, "scripts/install-make.sh")
	for _, forbidden := range []string{"sudo", "su ", "apt-get install", "apt-get update"} {
		if strings.Contains(script, forbidden) {
			t.Errorf("scripts/install-make.sh contains %q; setup must not need root", forbidden)
		}
	}
	for _, want := range []string{`install_dir="$HOME/.local/opt/make"`, `bin_dir="$HOME/.local/bin"`} {
		if !strings.Contains(script, want) {
			t.Errorf("scripts/install-make.sh missing %q; it must install under $HOME", want)
		}
	}
	absoluteSystemPath := regexp.MustCompile(`(?:^|[\s"'])/(?:usr|opt|etc|var|bin|sbin)/`)
	if match := absoluteSystemPath.FindString(script); match != "" {
		t.Errorf("scripts/install-make.sh writes to a system path %q; install only under $HOME", match)
	}

	makefile := readRepoFile(t, "Makefile")
	if !regexp.MustCompile(`(?m)^\s*export\s+CGO_ENABLED\s*:?=\s*0\s*$`).MatchString(makefile) {
		t.Error("Makefile must export CGO_ENABLED=0 so builds and tests need no gcc")
	}
	needsTool := regexp.MustCompile(`(?i)\b(sudo|gcc|cc|psql|docker)\b`)
	if tool := needsTool.FindString(makefile); tool != "" {
		t.Errorf("Makefile mentions %q; make check and build must not need it", tool)
	}
}
