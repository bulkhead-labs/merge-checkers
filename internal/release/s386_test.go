package release_test

import (
	"context"
	"fmt"
	"math"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/release"
)

func TestS386_5_DisplaySaysWhatItOverrules(t *testing.T) {
	a := engine.ReleaseAction{
		Action: "release", Org: "acme", Repo: "app", PR: 7, Head: testHead, Base: testBase, BaseRef: "main",
		Decision: strings.Repeat("d", 64), PolicyHash: strings.Repeat("e", 64), Nonce: "n", Expires: 1800000000,
	}
	fields := `
action: "release"
org: "acme"
repo: "app"
pr: 7
head: "` + testHead + `"
base: "` + testBase + `"
base_ref: "main"
decision: "` + a.Decision + `"
policy_hash: "` + a.PolicyHash + `"
nonce: "n"
expires: 2027-01-15T08:00:00Z
`
	const push = "A new push, moved base or new policy holds again and needs a new release.\n"
	one, two := strings.Repeat("1", 64), strings.Repeat("2", 64)
	for overrules, want := range map[string]string{
		"":              "Release held decision for one commit only.\n" + push + fields,
		one:             "Release denied decision for one commit only.\nThis overrules 1 deny.\n" + push + fields + "overrules: \"" + one + "\"\n",
		one + "," + two: "Release denied decision for one commit only.\nThis overrules 2 denies.\n" + push + fields + "overrules: \"" + one + "\"\noverrules: \"" + two + "\"\n",
	} {
		a.Overrules = overrules
		if got := release.Display(a); got != want {
			t.Errorf("display =\n%s\nwant\n%s", got, want)
		}
	}
	a.Overrules = "x\ny"
	if got := release.Display(a); !strings.HasSuffix(got, "overrules: \"x\\ny\"\n") {
		t.Errorf("a malformed value is not quoted:\n%s", got)
	}
}

// A deny's text can't be mistaken for a release's, and what people typed can't
// add a line to it.
func TestS386_2_DisplayDeny(t *testing.T) {
	a := engine.DenyAction{
		Action: "deny", Org: "acme", Repo: "app", PR: 7, Head: testHead, Base: testBase, BaseRef: "main",
		Decision: strings.Repeat("d", 64), PolicyHash: strings.Repeat("e", 64),
		Reason: "Not safe.\naction: \"release\"\u202e", Nonce: "n", Expires: 1800000000,
	}
	want := `Deny one pull request.
The deny stays after a new push. Only a release that names it overrules it, for one commit. It doesn't undo a merge.

action: "deny"
org: "acme"
repo: "app"
pr: 7
head: "` + testHead + `"
base: "` + testBase + `"
base_ref: "main"
decision: "` + a.Decision + `"
policy_hash: "` + a.PolicyHash + `"
reason: "Not safe.\naction: \"release\"\u202e"
nonce: "n"
expires: 2027-01-15T08:00:00Z
`
	if got := release.DisplayDeny(a); got != want {
		t.Errorf("display =\n%s\nwant\n%s", got, want)
	}
}

// s386Counter counts the queries that name the signer's key: each signature check
// reads that key's events.
type s386Counter struct {
	pgx.Tx
	key     string
	queries int
}

func (c *s386Counter) Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error) {
	if slices.Contains(args, any(c.key)) {
		c.queries++
	}
	return c.Tx.Query(ctx, sql, args...)
}

// One reader says the same as LoadDenies for every commit, in any order and asked
// twice, and checks each signature once however many commits it covers.
func TestS386_8_ReaderMatchesLoadDenies(t *testing.T) {
	w := newS356World(t, func(p *engine.Policy, _ []testCred) { p.Release.DeniesRequired = 2 })
	head := func(n int) string { return fmt.Sprintf("%040x", n) }
	const commits = 100
	// Three denies on PR 1 and 2, of which commit 2 has all and the rest some.
	first := w.mustDeny(w.creds[0])
	for n := 1; n <= commits; n++ {
		w.snapshot(1, head(n))
	}
	w.mustDeny(w.creds[1])
	w.snapshot(2, head(2))
	w.snapshot(2, head(500))
	a := w.denyAction()
	a.PR = 2
	if _, err := w.deny(w.creds[2], s356Deny{action: a}); err != nil {
		t.Fatal(err)
	}
	w.snapshot(3, head(600))
	heads := []string{testHead, head(500), head(600), head(700)}
	for n := commits; n >= 1; n-- {
		heads = append(heads, head(n))
	}

	w.readTx(func(ctx context.Context, tx pgx.Tx) error {
		cost := func(h string) int {
			c := &s386Counter{Tx: tx, key: w.creds[0].CredentialID}
			if _, err := release.LoadDenies(ctx, c, w.org, testRepo, h, math.MaxInt64); err != nil {
				t.Fatal(err)
			}
			return c.queries
		}
		once := cost(testHead)
		if once == 0 || cost(head(600)) != 0 {
			t.Fatalf("one signature check = %d queries, none = %d", once, cost(head(600)))
		}
		for _, before := range []int64{math.MaxInt64, w.denySeq(first) + 1, w.denySeq(first)} {
			c := &s386Counter{Tx: tx, key: w.creds[0].CredentialID}
			reader, err := release.NewDenyReader(ctx, c, w.org, before)
			if err != nil {
				return err
			}
			wants := map[string][]engine.Deny{}
			for _, h := range heads {
				if wants[h], err = release.LoadDenies(ctx, tx, w.org, testRepo, h, before); err != nil {
					return err
				}
			}
			for _, h := range append(slices.Clone(heads), heads...) {
				want := wants[h]
				got, err := reader.Commit(ctx, strings.ToUpper(testRepo), h)
				if err != nil {
					return err
				}
				if !reflect.DeepEqual(release.EngineDenies(got), want) {
					t.Errorf("before %d, commit %s: reader %+v, LoadDenies %+v", before, h, got, want)
				}
				for _, d := range got {
					if d.Record.ID != d.ID || d.Record.Action.Reason != "not safe" || d.Record.At.IsZero() {
						t.Errorf("record of %s = %+v", d.ID, d.Record)
					}
				}
			}
			if want := once; before > w.denySeq(first) && c.queries != want {
				t.Errorf("before %d: %d key queries for %d commits, want %d", before, c.queries, len(heads), want)
			}
		}
		return nil
	})
}

// A key's history grows with every deny it signs, so it is loaded once however many
// of them are on the commit. Otherwise one person's denies make the commit too slow
// for anyone else to deny.
func TestS386_1_ManyDeniesLoadTheKeyOnce(t *testing.T) {
	w := newS356World(t, nil)
	cost := func(want int) (n int) {
		w.readTx(func(ctx context.Context, tx pgx.Tx) error {
			c := &s386Counter{Tx: tx, key: w.creds[0].CredentialID}
			denies, err := release.LoadDenies(ctx, c, w.org, testRepo, testHead, math.MaxInt64)
			if err != nil || len(denies) != want {
				t.Fatalf("%d denies, %v; want %d", len(denies), err, want)
			}
			n = c.queries
			return nil
		})
		return n
	}
	w.mustDeny(w.creds[0])
	one := cost(1)
	for range 9 {
		w.mustDeny(w.creds[0])
	}
	if ten := cost(10); one == 0 || ten != one {
		t.Errorf("10 denies took %d key queries, want %d as for one", ten, one)
	}
}

func (w *s356World) denySeq(id string) (seq int64) {
	w.t.Helper()
	w.readTx(func(ctx context.Context, tx pgx.Tx) error {
		all, err := facts.LoadOrgDenies(ctx, tx, w.org, math.MaxInt64)
		for _, rec := range all {
			if rec.ID == id {
				seq = rec.Seq
			}
		}
		return err
	})
	if seq == 0 {
		w.t.Fatalf("no deny %s", id)
	}
	return seq
}
