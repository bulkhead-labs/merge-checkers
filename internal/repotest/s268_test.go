package repotest

import (
	"strings"
	"testing"
)

// S-268 CI cost controls: draft-first PR CI runs only on ready_for_review, main
// push runs are never cancelled (#229), and cheaper runners stay an open
// evaluation for the public repository.

func TestS_268_1_DraftPRsRunCIOnlyWhenReady(t *testing.T) {
	ci := ciWorkflow(t)
	if ci == nil {
		t.Fatal("ci workflow missing")
	}
	e2e, _ := e2eWorkflow(t)
	if e2e == nil {
		t.Fatal("e2e workflow missing")
	}

	for _, tc := range []struct {
		name string
		doc  map[string]any
		job  string
	}{
		{name: "ci.yml", doc: ci, job: "check"},
		{name: "e2e.yml", doc: e2e, job: "e2e"},
	} {
		triggers := stringMap(t, tc.doc["on"], tc.name+".on")
		pr := stringMap(t, triggers["pull_request"], tc.name+".on.pull_request")
		requirePRTypes(t, pr, tc.name+".on.pull_request")
		if branches := stringList(t, pr["branches"], tc.name+".on.pull_request.branches"); len(branches) != 1 || branches[0] != "main" {
			t.Errorf("%s on.pull_request.branches = %v, want [main]", tc.name, branches)
		}
		push := stringMap(t, triggers["push"], tc.name+".on.push")
		if _, hasTypes := push["types"]; hasTypes {
			t.Errorf("%s on.push must not filter types", tc.name)
		}
		if branches := stringList(t, push["branches"], tc.name+".on.push.branches"); len(branches) != 1 || branches[0] != "main" {
			t.Errorf("%s on.push.branches = %v, want [main]", tc.name, branches)
		}

		jobs := stringMap(t, tc.doc["jobs"], tc.name+".jobs")
		job := stringMap(t, jobs[tc.job], tc.name+".jobs."+tc.job)
		requireDraftGuard(t, job, tc.name+".jobs."+tc.job)
	}

	// The separate WebKit job carries the same draft guard.
	e2eJobs := stringMap(t, e2e["jobs"], "e2e.jobs")
	webkitJob := stringMap(t, e2eJobs["e2e-webkit"], "e2e.jobs.e2e-webkit")
	requireDraftGuard(t, webkitJob, "e2e.jobs.e2e-webkit")

	e2ePR := stringMap(t, stringMap(t, e2e["on"], "e2e.on")["pull_request"], "e2e.on.pull_request")
	for _, forbidden := range []string{"paths", "paths-ignore"} {
		if _, ok := e2ePR[forbidden]; ok {
			t.Errorf("e2e pull_request trigger must not have %s: every ready PR reports e2e (#284)", forbidden)
		}
	}
}

func TestS_268_2_MainPushRunsAreNeverCancelled(t *testing.T) {
	ci := ciWorkflow(t)
	e2e, _ := e2eWorkflow(t)

	for _, tc := range []struct {
		name string
		doc  map[string]any
	}{
		{name: "ci.yml", doc: ci},
		{name: "e2e.yml", doc: e2e},
	} {
		concurrency := stringMap(t, tc.doc["concurrency"], tc.name+".concurrency")
		requireWorkflowConcurrency(t, concurrency, tc.name+".concurrency")
		group, _ := concurrency["group"].(string)
		// cancel-in-progress: false alone is not enough: GitHub keeps only one
		// pending run per concurrency group by default (queue: single), so a
		// third merge would replace a queued second merge. Non-PR runs need a
		// unique group per run.
		if !strings.Contains(group, "|| github.run_id") {
			t.Errorf("%s concurrency.group = %q, want a per-run fallback (github.run_id) for non-PR runs", tc.name, group)
		}
		if strings.Contains(group, "github.ref") {
			t.Errorf("%s concurrency.group = %q must not share a group across main pushes via github.ref", tc.name, group)
		}
	}
}

func TestS_268_4_SkippedDraftRunIsNotGreenCheck(t *testing.T) {
	ci := ciWorkflow(t)
	if ci == nil {
		t.Fatal("ci workflow missing")
	}
	ciCheck := stringMap(t, stringMap(t, ci["jobs"], "ci.jobs")["check"], "ci.jobs.check")
	requireDraftSafeJobName(t, ciCheck, "ci.jobs.check", workflowCheckJobName, workflowDraftCheckSkippedName, "check")

	e2e, _ := e2eWorkflow(t)
	if e2e == nil {
		t.Fatal("e2e workflow missing")
	}
	e2eJob := stringMap(t, stringMap(t, e2e["jobs"], "e2e.jobs")["e2e"], "e2e.jobs.e2e")
	requireDraftSafeJobName(t, e2eJob, "e2e.jobs.e2e", workflowE2EJobName, workflowDraftE2ESkippedName, "e2e")
	webkitJob := stringMap(t, stringMap(t, e2e["jobs"], "e2e.jobs")["e2e-webkit"], "e2e.jobs.e2e-webkit")
	requireDraftSafeJobName(t, webkitJob, "e2e.jobs.e2e-webkit", workflowE2EWebkitJobName, workflowDraftE2EWebkitSkippedName, "e2e-webkit")

	// Nothing may treat a skipped draft run as green: the docs say a skipped
	// run is not green and that merge needs a real successful `check` and
	// `e2e` on the exact head.
	agents := strings.ToLower(strings.Join(strings.Fields(readRepoFile(t, "AGENTS.md")), " "))
	for _, want := range []string{
		"check-draft-skipped",
		"e2e-webkit-draft-skipped",
		"skipped run is not green",
		"conclusion `success`",
		"exact head",
		"gh pr ready --undo",
	} {
		if !strings.Contains(agents, want) {
			t.Errorf("AGENTS.md missing %q", want)
		}
	}
	process := strings.ToLower(strings.Join(strings.Fields(readRepoFile(t, "docs/process.md")), " "))
	for _, want := range []string{
		"check-draft-skipped",
		"e2e-draft-skipped",
		"e2e-webkit-draft-skipped",
		"skipped run is not green",
		"conclusion `success`",
		"exact head",
		"gh pr ready --undo",
	} {
		if !strings.Contains(process, want) {
			t.Errorf("docs/process.md missing %q", want)
		}
	}
	where := sectionText(readDesign(t, "build-and-ci.md"), "### Where the work runs")
	for _, want := range []string{
		"check-draft-skipped",
		"e2e-draft-skipped",
		"e2e-webkit-draft-skipped",
		"skipped run is not green",
		"conclusion `success`",
		"exact head",
		"gh pr ready --undo",
	} {
		if !strings.Contains(where, want) {
			t.Errorf("docs/design/build-and-ci.md Where the work runs missing %q", want)
		}
	}
	template := strings.ToLower(strings.Join(strings.Fields(readRepoFile(t, ".github/pull_request_template.md")), " "))
	for _, want := range []string{"draft", "check-draft-skipped", "skipped", "success"} {
		if !strings.Contains(template, want) {
			t.Errorf(".github/pull_request_template.md missing %q", want)
		}
	}
}

func TestS_268_3_DocsDescribeDraftFirstPRsAndRunnerNote(t *testing.T) {
	agents := strings.ToLower(strings.Join(strings.Fields(readRepoFile(t, "AGENTS.md")), " "))
	for _, want := range []string{
		"as a **draft**",
		"gh pr ready",
		"ready_for_review",
		"github.event.pull_request.draft != true",
		"draft-first prs skip ci until ready",
		"cancel-in-progress",
		"github.run_id",
		"pending",
		"#229",
		"#268",
		"blacksmith",
		"free standard github-hosted runners",
		"public repositories",
	} {
		if !strings.Contains(agents, want) {
			t.Errorf("AGENTS.md missing %q", want)
		}
	}

	process := strings.ToLower(strings.Join(strings.Fields(readRepoFile(t, "docs/process.md")), " "))
	for _, want := range []string{
		"as a draft",
		"gh pr ready",
		"draft pr pushes do not run ci",
		"make check",
		"make build",
		"ci is green on that head",
		"draft pr is never merged",
	} {
		if !strings.Contains(process, want) {
			t.Errorf("docs/process.md missing %q", want)
		}
	}

	tech := readDesign(t, "build-and-ci.md")
	where := sectionText(tech, "### Where the work runs")
	for _, want := range []string{
		"types: [opened, synchronize, reopened, ready_for_review]",
		"github.event.pull_request.draft != true",
		"gh pr ready",
		"cancel-in-progress: ${{ github.event_name == 'pull_request' }}",
		"${{ github.workflow }}-${{ github.event.pull_request.number || github.run_id }}",
		"queue: single",
		"pending",
		"never cancelled",
		"Blacksmith",
		"free standard GitHub-hosted runners",
	} {
		if !strings.Contains(where, want) {
			t.Errorf("docs/design/build-and-ci.md Where the work runs missing %q", want)
		}
	}
}
