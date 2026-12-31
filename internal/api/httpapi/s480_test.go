package httpapi_test

import (
	"encoding/base64"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/webauthn/webauthntest"
)

// Each refused deny says which it was, with the status and code it always had. The
// limit of 64 is in TestS480_2_LimitSentence.
func TestS480_2_EachRefusalSaysWhich(t *testing.T) {
	e := newS56Env(t, s56Options{extraPeople: []httpWorldOpts{{
		Roles: []string{"member"}, GitHubLogin: "carol", GitHubID: 43, UsableAfter: s56BaseTime.Add(time.Hour).Unix(),
	}}})
	alice, second, carol := e.signIn(e.world), e.signIn(e.world), e.signIn(e.extraWorlds[0])
	refused := func(label, step string, body []byte, cookie []*http.Cookie, status int, code apigen.ProblemCode, detail string) {
		t.Helper()
		before := e.countEvents()
		resp, data := e.deny(t, s386HPath+step, body, cookie, nil)
		p := decodeProblemBody(t, resp, data)
		if resp.StatusCode != status || p.Code != code || p.Detail == nil || *p.Detail != detail {
			t.Errorf("%s = %d %s, want %d %s %q", label, resp.StatusCode, data, status, code, detail)
		}
		if got := e.countEvents(); got != before {
			t.Errorf("%s wrote %d events", label, got-before)
		}
	}
	setPolicy := func(mod func(r *engine.ReleaseRule)) {
		t.Helper()
		p := e.policy
		mod(&p.Release)
		appendHTTPApp(t, e.ctx, e.appPool, "acme", events.Draft{
			Type: facts.TypePolicyVersion, Actor: "init", Subject: engine.HashPolicy(p), Payload: facts.PolicyVersion{Policy: p},
		})
	}
	snapshot := func(baseRef string) {
		t.Helper()
		appendHTTPApp(t, e.ctx, e.appPool, "acme", events.Draft{
			Type: facts.TypePRSnapshot, Actor: "ingest", Subject: "app#1", Payload: facts.PRSnapshot{
				Repo: "app", PR: 1, Head: strings.Repeat("a", 40), Base: strings.Repeat("b", 40), BaseRef: baseRef,
				Entries: []facts.SnapshotEntry{}, Links: []facts.SnapshotLink{}, Complete: true, Initiators: []int64{101}, InitiatorsComplete: true,
			},
		})
	}
	sign := func(cookie []*http.Cookie) []byte {
		t.Helper()
		return s56DigestBody(t, e.world, e.beginDeny(t, cookie, "x").Options.Challenge, webauthntest.Mutate{})
	}
	begin := []byte(`{"reason":"x"}`)
	const invalidState, forbidden = apigen.ProblemCodeInvalidState, apigen.ProblemCodeForbidden

	refused("key waiting", "begin", begin, carol, http.StatusConflict, invalidState,
		"Every key you could deny with was still waiting before it could be used. My keys shows until when.")
	refused("never begun", "finish", s56DigestBody(t, e.world, base64.RawURLEncoding.EncodeToString(make([]byte, 32)), webauthntest.Mutate{}), alice,
		http.StatusConflict, invalidState,
		"The gate had no open deny of this pull request from this sign-in. It may have run out, been used or replaced, or the gate may have restarted. Start again.")
	snapshot("")
	refused("no base branch", "begin", begin, alice, http.StatusConflict, invalidState,
		"The gate didn't know this pull request's base branch. If it is open, try again after the next push.")
	snapshot("main")

	setPolicy(func(r *engine.ReleaseRule) { r.AAGUIDs = []string{strings.Repeat("61", 16)} })
	refused("key refused", "begin", begin, alice, http.StatusForbidden, forbidden, "You had no key that the rules accepted.")
	setPolicy(func(r *engine.ReleaseRule) { r.Approvers = []string{e.extraWorlds[0].personID} })
	refused("an admin off the list", "begin", begin, alice, http.StatusForbidden, forbidden, "You weren't on the release list, so you couldn't deny it.")
	setPolicy(func(*engine.ReleaseRule) {})

	body := sign(alice)
	setPolicy(func(r *engine.ReleaseRule) { r.DeniesRequired = 2 })
	refused("rules changed", "finish", body, alice, http.StatusConflict, apigen.ProblemCodeConflict, "The rules changed after you started. Read them, then start again.")

	first, late := sign(alice), sign(second)
	if resp, data := e.deny(t, s386HPath+"finish", first, alice, nil); resp.StatusCode != http.StatusOK {
		t.Fatalf("finish = %d %s", resp.StatusCode, data)
	}
	const repeated = "You had already denied this pull request, and that deny still stood for its latest commit."
	refused("denied since begin", "finish", late, second, http.StatusConflict, invalidState, repeated)
	refused("already denied", "begin", begin, alice, http.StatusConflict, invalidState, repeated)
}
