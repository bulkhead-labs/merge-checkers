package demo

import (
	"fmt"
	"github.com/bulkhead-labs/merge-checkers/internal/checkname"
	"io"
	"sort"
	"strings"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
)

// Header is the stack information printed at the top of a demo run.
type Header struct {
	StackDir     string
	StackFile    string
	AppURL       string
	GhfakeAPIURL string
	GhfakeGitURL string
}

// Narrator writes the plain-text walkthrough output.
type Narrator struct {
	w io.Writer
}

// NewNarrator returns a Narrator writing to w.
func NewNarrator(w io.Writer) *Narrator { return &Narrator{w: w} }

func (n *Narrator) Printf(format string, args ...any) {
	if n == nil || n.w == nil {
		return
	}
	fmt.Fprintf(n.w, format, args...)
}

// Header prints the stack paths, URLs and the first-run Postgres note.
func (n *Narrator) Header(h Header) {
	n.Printf("Merge Checkers demo: the M1 gate against ghfake (no GitHub App, no keys, no Docker)\n")
	n.Printf("Stack directory: %s\n", h.StackDir)
	n.Printf("stack.json: %s\n", h.StackFile)
	n.Printf("App API: %s\n", h.AppURL)
	n.Printf("ghfake API: %s (git: %s)\n", h.GhfakeAPIURL, h.GhfakeGitURL)
	n.Printf("First run downloads Postgres (~15 MB) to ~/.cache/mc/postgres; later runs are offline.\n\n")
}

// Step prints a numbered step heading.
func (n *Narrator) Step(num int, title string) {
	n.Printf("%d. %s\n", num, title)
}

// Detail prints an indented line under the current step.
func (n *Narrator) Detail(format string, args ...any) {
	n.Printf("   "+format+"\n", args...)
}

// TokenCurl prints the one-time read token line and the pasteable curl
// command. The token appears here exactly once.
func (n *Narrator) TokenCurl(appURL, token string) {
	n.Detail("Read-only API token issued once through the host-only mc token path (shown only here):")
	n.Detail("curl -N -H 'Authorization: Bearer %s' %s/v1/events?after=0", token, strings.TrimRight(appURL, "/"))
}

// Trail prints the event trail for head: pr.snapshot/pr.input, the decision
// opened for that head, then its run/verdict/decision/signer.settled events.
func (n *Narrator) Trail(events []apigen.EventRecord, head string) {
	open := DecisionOpenedForHead(events, head)
	decisionID := ""
	if open != nil {
		decisionID = open.Subject
		if decisionID == "" {
			decisionID = payloadString(*open, "decision_id")
		}
	}
	n.Detail("Event trail for head %s:", ShortSHA(head))
	printed := 0
	for _, ev := range events {
		include := false
		switch ev.Type {
		case "pr.snapshot", "pr.input":
			include = payloadString(ev, "head") == head
		case "decision.opened":
			include = payloadKeyHead(ev) == head
		case "run.recorded", "verdict.recorded", "decision.recorded", "signer.settled":
			include = decisionID != "" && (ev.Subject == decisionID || payloadString(ev, "decision_id") == decisionID)
		}
		if !include {
			continue
		}
		n.Detail("  seq %-3d %-18s %s", ev.Seq, ev.Type, trailDetail(ev))
		printed++
	}
	if printed == 0 {
		n.Detail("  (no events found for head %s)", ShortSHA(head))
	}
}

func trailDetail(ev apigen.EventRecord) string {
	switch ev.Type {
	case "pr.snapshot":
		complete, _ := payloadBool(ev, "complete")
		return fmt.Sprintf("pr=%d head=%s base=%s complete=%v", payloadInt(ev, "pr"), ShortSHA(payloadString(ev, "head")), ShortSHA(payloadString(ev, "base")), complete)
	case "pr.input":
		readable, _ := payloadBool(ev, "readable")
		return fmt.Sprintf("pr=%d head=%s readable=%v input_hash=%s", payloadInt(ev, "pr"), ShortSHA(payloadString(ev, "head")), readable, ShortSHA(payloadString(ev, "input_hash")))
	case "decision.opened":
		checks := []string{}
		if ev.Payload != nil {
			if raw, ok := ev.Payload["checks"].([]any); ok {
				for _, item := range raw {
					if s, ok := item.(string); ok {
						checks = append(checks, s)
					}
				}
			}
		}
		return fmt.Sprintf("decision=%s pr=%d class=%s checks=%s", ShortSHA(ev.Subject), payloadInt(ev, "pr"), payloadString(ev, "class"), strings.Join(checks, ","))
	case "run.recorded":
		return fmt.Sprintf("check=%s outcome=%s", payloadString(ev, "check"), payloadString(ev, "outcome"))
	case "verdict.recorded":
		return fmt.Sprintf("check=%s kind=%s", payloadString(ev, "check"), payloadString(ev, "kind"))
	case "decision.recorded":
		passes, _ := payloadBool(ev, "passes")
		return fmt.Sprintf("outcome=%s passes=%v", payloadString(ev, "outcome"), passes)
	case "signer.settled":
		return fmt.Sprintf("conclusion=%s check_run=%d", payloadString(ev, "conclusion"), payloadInt(ev, "check_run_id"))
	default:
		return ""
	}
}

// CheckRun prints the per-base merge-checkers check run conclusion and external id.
func (n *Narrator) CheckRun(head, status, conclusion, externalID string) {
	n.Detail("Check run %s for head %s: %s/%s external_id=%s", checkname.ContextFor("main"), ShortSHA(head), status, conclusion, externalID)
}

// MergeRefused prints a refused merge and the unchanged main commit.
func (n *Narrator) MergeRefused(pr, status int, mainSHA string) {
	n.Detail("Merge PR #%d refused: HTTP %d; main stays %s", pr, status, mainSHA)
}

// MergeMerged prints a successful merge and the new main commit.
func (n *Narrator) MergeMerged(pr, status int, mainSHA string) {
	n.Detail("Merge PR #%d succeeded: HTTP %d; main is now %s", pr, status, mainSHA)
}

// Audit prints the mc audit verify output line.
func (n *Narrator) Audit(line string) {
	n.Detail("mc audit verify: %s", strings.TrimSpace(line))
}

// EventCounts prints the number of events seen per type, sorted by type.
func (n *Narrator) EventCounts(events []apigen.EventRecord) {
	counts := map[string]int{}
	for _, ev := range events {
		counts[ev.Type]++
	}
	types := make([]string, 0, len(counts))
	for typ := range counts {
		types = append(types, typ)
	}
	sort.Strings(types)
	parts := make([]string, 0, len(types))
	for _, typ := range types {
		parts = append(parts, fmt.Sprintf("%s=%d", typ, counts[typ]))
	}
	n.Detail("Events by type: %s", strings.Join(parts, ", "))
}

// Footer prints the elapsed time.
func (n *Narrator) Footer(elapsed time.Duration) {
	n.Printf("\nElapsed: %.1fs (target: under 2 minutes once Postgres is cached).\n", elapsed.Seconds())
}

// KeepInstructions prints how to inspect the kept stack. It never repeats the
// read token, which was printed once above.
func (n *Narrator) KeepInstructions(name, stackDir, appURL, ghfakeAPIURL, dsn string) {
	n.Printf("\nInspect the kept stack while it is up:\n")
	n.Printf("  events:  use the curl command above with the read token (shown once)\n")
	n.Printf("  audit:   mc audit verify --org %s --dsn %s\n", Org, ShellQuote(dsn))
	n.Printf("  ghfake:  %s\n", ghfakeAPIURL)
	n.Printf("  stack:   %s (stack.json and logs/)\n", stackDir)
	n.Printf("Stop and keep state: Ctrl-C or mc dev stop --name %s\n", name)
	n.Printf("Stop and delete state: mc dev stop --name %s --remove\n", name)
	n.Printf("Stack kept running as %q.\n", name)
}

// ShellQuote quotes s for a POSIX shell single-quoted string.
func ShellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// ShortSHA shortens a commit, decision or hash to 12 characters.
func ShortSHA(s string) string {
	if len(s) > 12 {
		return s[:12]
	}
	return s
}
