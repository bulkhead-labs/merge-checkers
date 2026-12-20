package webui_test

import (
	"strings"
	"testing"
)

func TestS_51_4_WebCheckTargetAndDocs(t *testing.T) {
	root := repoRoot(t)
	makefile := readRepoFile(t, root, "Makefile")

	checkLine := targetLine(t, makefile, "check:")
	if !strings.Contains(checkLine, "web-check") {
		t.Errorf("check target = %q, want web-check", checkLine)
	}
	buildLine := targetLine(t, makefile, "build:")
	if !strings.Contains(buildLine, "web") {
		t.Errorf("build target = %q, want dependency on web", buildLine)
	}
	if got := targetLine(t, makefile, "web:"); !strings.Contains(got, "web-deps") {
		t.Errorf("web target = %q, want dependency on web-deps", got)
	}
	webDeps := targetBody(t, makefile, "web-deps:")
	if !strings.Contains(webDeps, "npm ci --ignore-scripts") {
		t.Errorf("web-deps does not run npm ci --ignore-scripts:\n%s", webDeps)
	}
	webCheck := targetBody(t, makefile, "web-check:")
	for _, want := range []string{"typecheck", "npm run test", "openapi-typescript", "cmp -s"} {
		if !strings.Contains(webCheck, want) {
			t.Errorf("web-check missing %q:\n%s", want, webCheck)
		}
	}
	web := targetBody(t, makefile, "web:")
	for _, want := range []string{"npm run build", "internal/webui/assets/index.html", "web/dist/assets"} {
		if !strings.Contains(web, want) {
			t.Errorf("web missing %q:\n%s", want, web)
		}
	}

	design := readRepoFile(t, root, "docs/technical-design.md")
	for _, want := range []string{"internal/webui/", "ui_not_built", "openapi-typescript", "#51"} {
		if !strings.Contains(design, want) {
			t.Errorf("docs/technical-design.md missing %q", want)
		}
	}
	readme := readRepoFile(t, root, "README.md")
	for _, want := range []string{"Node", "npm ci --ignore-scripts", "make web"} {
		if !strings.Contains(readme, want) {
			t.Errorf("README.md missing %q", want)
		}
	}
}

func targetLine(t *testing.T, makefile, header string) string {
	t.Helper()
	for _, line := range strings.Split(makefile, "\n") {
		if strings.HasPrefix(line, header) {
			return line
		}
	}
	t.Fatalf("Makefile has no target %q", header)
	return ""
}

func targetBody(t *testing.T, makefile, header string) string {
	t.Helper()
	lines := strings.Split(makefile, "\n")
	start := -1
	for i, line := range lines {
		if strings.HasPrefix(line, header) {
			start = i
			break
		}
	}
	if start < 0 {
		t.Fatalf("Makefile has no target %q", header)
	}
	var out []string
	for i := start + 1; i < len(lines); i++ {
		if lines[i] != "" && !strings.HasPrefix(lines[i], "\t") && !strings.HasPrefix(lines[i], "#") {
			break
		}
		out = append(out, lines[i])
	}
	return strings.Join(out, "\n")
}
