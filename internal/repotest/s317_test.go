package repotest

import (
	"strings"
	"testing"
)

func TestS_317_1_MakeTestSets120sLimit(t *testing.T) {
	want := "go test -json ./... | go run ./internal/tools/noskip -max-test-time 120s"
	if out := makeDryRun(t, "test"); !strings.Contains(out, want) {
		t.Errorf("make -n test missing %q:\n%s", want, out)
	}
	recipe := targetRecipe(t, readRepoFile(t, "Makefile"), "test")
	if !strings.Contains(recipe, want) {
		t.Errorf("Makefile test recipe = %q, want %q", recipe, want)
	}
}

func TestS_317_3_MakeE2EHasNoTimeLimit(t *testing.T) {
	want := "go test -tags e2e -count=1 -timeout 20m -json ./e2e/... | go run ./internal/tools/noskip"
	out := makeDryRun(t, "e2e")
	if !strings.Contains(out, want) {
		t.Errorf("make -n e2e missing %q:\n%s", want, out)
	}
	if strings.Contains(out, "-max-test-time") {
		t.Errorf("make -n e2e sets a time limit:\n%s", out)
	}
	makefile := readRepoFile(t, "Makefile")
	if recipe := targetRecipe(t, makefile, "e2e"); strings.Contains(recipe, "-max-test-time") {
		t.Errorf("Makefile e2e recipe = %q, want no time limit", recipe)
	}
	if recipe := targetRecipe(t, makefile, "test"); !strings.Contains(recipe, "-max-test-time 120s") {
		t.Errorf("Makefile test recipe = %q, want the 120s limit so e2e stays distinguishable", recipe)
	}
}
