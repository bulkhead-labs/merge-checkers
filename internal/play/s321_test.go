package play

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
)

const (
	unitCarol     = "per_11111111111111111111111111111111"
	testCredAlice = "cred-alice-0123456789"
	testCredCarol = "cred-carol-0123456789"
)

// ---- fake read API endpoints built from the event list ----

type fakePerson struct {
	id       string
	roles    []string
	addedAt  string
	login    string
	githubID float64
	linkedAt string
	linked   bool
	addedBy  string
	removed  bool
}

func fakePeople(evs []apigen.EventRecord, openInvites map[string]time.Time) apigen.PersonList {
	people := map[string]*fakePerson{}
	var order []string
	proposals := map[string]map[string]any{}
	applied := map[string]string{} // proposal id -> person id
	for _, ev := range evs {
		payload := ev.Payload
		switch ev.Type {
		case "proposal.created":
			id := payloadString(ev, "proposal_id")
			if id == "" {
				id = ev.Subject
			}
			action, _ := payload["action"].(map[string]any)
			if id != "" && action != nil {
				proposals[id] = action
			}
		case "proposal.applied":
			pid := payloadString(ev, "person_id")
			id := payloadString(ev, "proposal_id")
			if id == "" {
				id = ev.Subject
			}
			if pid != "" && id != "" {
				applied[id] = pid
			}
		case "person.added":
			pid := payloadString(ev, "person_id")
			if pid == "" {
				pid = ev.Subject
			}
			if pid == "" {
				continue
			}
			p := people[pid]
			if p == nil {
				p = &fakePerson{id: pid}
				people[pid] = p
				order = append(order, pid)
			}
			p.addedAt = ev.At
			p.roles = nil
			if raw, ok := payload["roles"].([]any); ok {
				for _, item := range raw {
					if s, _ := item.(string); s != "" {
						p.roles = append(p.roles, s)
					}
				}
			}
		case "person.github_linked":
			pid := payloadString(ev, "person_id")
			if pid == "" {
				pid = ev.Subject
			}
			if pid == "" {
				continue
			}
			p := people[pid]
			if p == nil {
				p = &fakePerson{id: pid}
				people[pid] = p
				order = append(order, pid)
			}
			p.linked = true
			p.login = payloadString(ev, "github_login")
			if id, ok := payload["github_id"].(float64); ok {
				p.githubID = id
			}
			p.linkedAt = ev.At
			p.addedBy = ""
		case "person.roles_set":
			pid := payloadString(ev, "person_id")
			if pid == "" {
				pid = ev.Subject
			}
			if p := people[pid]; p != nil {
				p.roles = nil
				if raw, ok := payload["roles"].([]any); ok {
					for _, item := range raw {
						if s, _ := item.(string); s != "" {
							p.roles = append(p.roles, s)
						}
					}
				}
			}
		case "person.removed":
			pid := payloadString(ev, "person_id")
			if pid == "" {
				pid = ev.Subject
			}
			if p := people[pid]; p != nil {
				p.removed = true
			}
		}
	}
	for proposalID, pid := range applied {
		p := people[pid]
		if p == nil || p.linked || p.login != "" {
			continue
		}
		if action := proposals[proposalID]; action != nil && action["action"] == "person.add" {
			p.login, _ = action["github_login"].(string)
			p.addedBy = proposalID
		}
	}
	list := apigen.PersonList{Items: []apigen.PersonEntry{}}
	for _, pid := range order {
		p := people[pid]
		if p.removed {
			continue
		}
		entry := apigen.PersonEntry{
			PersonId:   pid,
			Roles:      append([]string(nil), p.roles...),
			LinkStatus: apigen.AwaitingLink,
		}
		if entry.Roles == nil {
			entry.Roles = []string{}
		}
		if at, err := time.Parse(time.RFC3339Nano, p.addedAt); err == nil {
			entry.AddedAt = at.UTC()
		}
		if p.linked {
			entry.GithubLogin = p.login
			entry.LinkStatus = apigen.Linked
			id := int64(p.githubID)
			entry.GithubId = &id
			if at, err := time.Parse(time.RFC3339Nano, p.linkedAt); err == nil {
				t := at.UTC()
				entry.LinkedAt = &t
			}
		} else {
			entry.GithubLogin = p.login
			if p.addedBy != "" {
				id := p.addedBy
				entry.AddedByProposalId = &id
			}
		}
		if expires, ok := openInvites[pid]; ok {
			t := expires.UTC()
			entry.OpenInviteExpiresAt = &t
		}
		list.Items = append(list.Items, entry)
	}
	return list
}

func fakeKeys(evs []apigen.EventRecord) apigen.KeyList {
	logins := map[string]string{}
	type keyState struct {
		summary apigen.CredentialSummary
		order   int
	}
	keys := map[string]*keyState{}
	var order []string
	for _, ev := range evs {
		payload := ev.Payload
		switch ev.Type {
		case "person.github_linked":
			pid := payloadString(ev, "person_id")
			if pid == "" {
				pid = ev.Subject
			}
			if pid != "" {
				logins[pid] = payloadString(ev, "github_login")
			}
		case "credential.enrolled":
			credID := payloadString(ev, "credential_id")
			if credID == "" {
				credID = ev.Subject
			}
			pid := payloadString(ev, "person_id")
			if credID == "" || pid == "" {
				continue
			}
			var usable int64
			if v, ok := payload["usable_after"].(float64); ok {
				usable = int64(v)
			}
			backup, _ := payload["backup_eligible"].(bool)
			aaguid := payloadString(ev, "aaguid")
			ks := &keyState{summary: apigen.CredentialSummary{
				CredentialId:   credID,
				Person:         apigen.PersonSummary{PersonId: pid, GithubLogin: logins[pid]},
				Algorithm:      apigen.ES256,
				Aaguid:         aaguid,
				BackupEligible: backup,
				UsableAfter:    time.Unix(usable, 0).UTC(),
				Status:         apigen.Active,
			}}
			if at, err := time.Parse(time.RFC3339Nano, ev.At); err == nil {
				ks.summary.EnrolledAt = at.UTC()
			}
			if keys[credID] == nil {
				order = append(order, credID)
			}
			keys[credID] = ks
		case "credential.revoked":
			credID := payloadString(ev, "credential_id")
			if credID == "" {
				credID = ev.Subject
			}
			if ks := keys[credID]; ks != nil {
				ks.summary.Status = apigen.Revoked
				at := ev.At
				ks.summary.RevokedAt = &at
			}
		}
	}
	list := apigen.KeyList{Items: make([]apigen.CredentialSummary, 0, len(order))}
	for _, credID := range order {
		ks := keys[credID]
		ks.summary.Person.GithubLogin = logins[ks.summary.Person.PersonId]
		list.Items = append(list.Items, ks.summary)
	}
	return list
}

func fakePolicyView(evs []apigen.EventRecord) (apigen.PolicyView, bool) {
	ev, policy, ok := latestVerifiedPolicy(evs)
	if !ok {
		return apigen.PolicyView{}, false
	}
	raw, err := json.Marshal(policy)
	if err != nil {
		return apigen.PolicyView{}, false
	}
	var doc apigen.PolicyDocument
	if err := json.Unmarshal(raw, &doc); err != nil {
		return apigen.PolicyView{}, false
	}
	return apigen.PolicyView{Policy: doc, PolicyHash: ev.Subject, PolicySeq: ev.Seq}, true
}

// ---- event log helpers ----

type eventLog struct {
	feed *testFeed
	next int64
}

func newEventLog(feed *testFeed) *eventLog { return &eventLog{feed: feed, next: 1} }

func (l *eventLog) emit(typ, subject string, payload map[string]any) int64 {
	ev := apigen.EventRecord{Seq: l.next, Type: typ, Subject: subject, Payload: payload}
	l.next++
	l.feed.add(ev)
	return ev.Seq
}

func (l *eventLog) policy(p engine.Policy) int64 {
	return l.emit("policy.version", engine.HashPolicy(p), map[string]any{"policy": p})
}

func (l *eventLog) personAdded(personID string, roles []string) int64 {
	return l.emit("person.added", personID, map[string]any{"person_id": personID, "roles": roles})
}

func (l *eventLog) personLinked(personID, login string) int64 {
	return l.emit("person.github_linked", personID, map[string]any{"person_id": personID, "github_login": login, "github_id": float64(1)})
}

func (l *eventLog) credentialEnrolled(credID, personID, aaguid string, backupEligible bool, usableAfter time.Time) int64 {
	ev := apigen.EventRecord{
		Seq: l.next, Type: "credential.enrolled", Subject: credID,
		At: usableAfter.Add(-time.Hour).UTC().Format(time.RFC3339Nano),
		Payload: map[string]any{
			"credential_id": credID, "person_id": personID, "alg": float64(-7),
			"public_key": "AQID", "aaguid": aaguid, "backup_eligible": backupEligible,
			"usable_after": float64(usableAfter.Unix()),
		},
	}
	l.next++
	l.feed.add(ev)
	return ev.Seq
}

func (l *eventLog) credentialRevoked(credID string) int64 {
	return l.emit("credential.revoked", credID, map[string]any{"credential_id": credID})
}

// addCarolsApprovedPersonAdd writes the applied person.add events for carol
// waiting to accept an invite.
func (l *eventLog) addCarolsApprovedPersonAdd(proposalID string) {
	l.emit("proposal.created", proposalID, map[string]any{
		"proposal_id": proposalID,
		"action": map[string]any{
			"action": "person.add", "org": Org, "github_login": SecondReviewerLogin,
			"roles": []any{"member"}, "first_key": true,
		},
	})
	l.emit("proposal.applied", proposalID, map[string]any{"proposal_id": proposalID, "person_id": unitCarol})
	l.personAdded(unitCarol, []string{"member"})
}

func testAIPolicy(base engine.Policy) engine.Policy {
	ai, err := BuildAICheckPolicy(base, unitModelBase)
	if err != nil {
		panic(err)
	}
	return ai
}

func pr4Policy(approvers ...string) engine.Policy {
	base := starterPolicyWithRepos([]string{Org + "/" + Repo})
	base.Release.Approvers = approvers
	return testAIPolicy(base)
}

// ---- carolStatus tests ----

type carolTest struct {
	t     *testing.T
	ctx   context.Context
	feed  *testFeed
	app   *fakeStageApp
	r     *runner
	out   *syncBuffer
	state *State
	log   *eventLog
}

func newCarolTest(t *testing.T, ctx context.Context) *carolTest {
	t.Helper()
	feed := newTestFeed(t)
	app := newFakeStageApp(t, feed)
	state := &State{
		V: StateVersion, Stage: StagePR3Settled, Org: Org, Repo: Repo, WorldReady: true,
		BaseSHA: strings.Repeat("b", 40), RulesetID: 1,
	}
	r, out := newStageRunner(t, ctx, t.TempDir(), feed, app, nil, state)
	return &carolTest{t: t, ctx: ctx, feed: feed, app: app, r: r, out: out, state: state, log: newEventLog(feed)}
}

func (c *carolTest) sync() {
	c.t.Helper()
	waitFeedEvents(c.t, c.feed, c.r.stream, int(c.log.next-1))
}

func (c *carolTest) status() carolState {
	c.t.Helper()
	st, err := c.r.carolStatus(c.ctx)
	if err != nil {
		c.t.Fatalf("carolStatus: %v", err)
	}
	return st
}

// S-260-12: one row per Carol status, alice's key is not Carol's, a revoked
// key does not count, and a waiting key becomes usable with no new event.
func TestS_321_1_CarolStatusRows(t *testing.T) {
	t.Run("not on the gate", func(t *testing.T) {
		c := newCarolTest(t, testCtx(t))
		p := pr4Policy(unitAlice, unitCarol)
		c.log.policy(p)
		c.log.personAdded(unitAlice, []string{"admin"})
		c.log.personLinked(unitAlice, OwnerLogin)
		c.log.credentialEnrolled(testCredAlice, unitAlice, "aaguid-alice", false, time.Now().Add(-time.Hour))
		c.sync()
		st := c.status()
		if st.ready || st.key != carolStatusNotOnGate || !strings.Contains(st.line, "not on the gate") {
			t.Fatalf("status = %+v, want not on the gate", st)
		}
	})

	t.Run("added, link open", func(t *testing.T) {
		c := newCarolTest(t, testCtx(t))
		c.log.policy(pr4Policy(unitAlice, unitCarol))
		c.log.addCarolsApprovedPersonAdd("prp_carol_add")
		c.app.setOpenInvite(unitCarol, time.Now().Add(15*time.Minute))
		c.sync()
		st := c.status()
		if st.ready || st.key != carolStatusLinkOpen || !strings.Contains(st.line, "second browser profile") {
			t.Fatalf("status = %+v, want link open", st)
		}
	})

	t.Run("no open link", func(t *testing.T) {
		c := newCarolTest(t, testCtx(t))
		c.log.policy(pr4Policy(unitAlice, unitCarol))
		c.log.addCarolsApprovedPersonAdd("prp_carol_add")
		c.sync()
		st := c.status()
		if st.ready || st.key != carolStatusNoOpenLink || !strings.Contains(st.line, "Next: alice makes a new invite link in People") {
			t.Fatalf("status = %+v, want no open link", st)
		}
	})

	t.Run("linked with no active key", func(t *testing.T) {
		c := newCarolTest(t, testCtx(t))
		c.log.policy(pr4Policy(unitAlice, unitCarol))
		c.log.personAdded(unitCarol, []string{"member"})
		c.log.personLinked(unitCarol, SecondReviewerLogin)
		c.sync()
		st := c.status()
		if st.ready || st.key != carolStatusNoActiveKey || !strings.Contains(st.line, "no active key") {
			t.Fatalf("status = %+v, want no active key", st)
		}
	})

	t.Run("revoked key does not count", func(t *testing.T) {
		c := newCarolTest(t, testCtx(t))
		c.log.policy(pr4Policy(unitAlice, unitCarol))
		c.log.personAdded(unitCarol, []string{"member"})
		c.log.personLinked(unitCarol, SecondReviewerLogin)
		c.log.credentialEnrolled(testCredCarol, unitCarol, "aaguid-carol", false, time.Now().Add(-time.Hour))
		c.log.credentialRevoked(testCredCarol)
		c.sync()
		st := c.status()
		if st.ready || st.key != carolStatusNoActiveKey {
			t.Fatalf("status = %+v, want no active key for a revoked key", st)
		}
	})

	t.Run("revoked key with an open new link offers the link", func(t *testing.T) {
		c := newCarolTest(t, testCtx(t))
		c.log.policy(pr4Policy(unitAlice, unitCarol))
		c.log.personAdded(unitCarol, []string{"member"})
		c.log.personLinked(unitCarol, SecondReviewerLogin)
		c.log.credentialEnrolled(testCredCarol, unitCarol, "aaguid-carol", false, time.Now().Add(-time.Hour))
		c.log.credentialRevoked(testCredCarol)
		c.app.setOpenInvite(unitCarol, time.Now().Add(15*time.Minute))
		c.sync()
		st := c.status()
		if st.ready || st.key != carolStatusNoActiveKeyLinkOpen {
			t.Fatalf("status = %+v, want no active key with an open link", st)
		}
		if !strings.Contains(st.line, "second browser profile") || strings.Contains(st.line, "alice makes a new invite link") {
			t.Fatalf("line = %q, want carol to open the existing link", st.line)
		}
	})

	t.Run("key waiting", func(t *testing.T) {
		c := newCarolTest(t, testCtx(t))
		c.log.policy(pr4Policy(unitAlice, unitCarol))
		c.log.personAdded(unitCarol, []string{"member"})
		c.log.personLinked(unitCarol, SecondReviewerLogin)
		c.log.credentialEnrolled(testCredCarol, unitCarol, "aaguid-carol", false, time.Now().Add(time.Hour))
		c.sync()
		st := c.status()
		if st.ready || !strings.HasPrefix(st.key, carolStatusKeyWaiting) || !strings.Contains(st.line, "starts working at") {
			t.Fatalf("status = %+v, want waiting key", st)
		}
	})

	t.Run("key type refused by the rules", func(t *testing.T) {
		c := newCarolTest(t, testCtx(t))
		base := starterPolicyWithRepos([]string{Org + "/" + Repo})
		base.Release.Approvers = []string{unitAlice, unitCarol}
		base.Release.AllowSyncedPasskeys = false
		c.log.policy(testAIPolicy(base))
		c.log.personAdded(unitCarol, []string{"member"})
		c.log.personLinked(unitCarol, SecondReviewerLogin)
		c.log.credentialEnrolled(testCredCarol, unitCarol, "aaguid-carol", true, time.Now().Add(-time.Hour))
		c.sync()
		st := c.status()
		if st.ready || st.key != carolStatusKeyRefused || !strings.Contains(st.line, "refuse carol's key type") {
			t.Fatalf("status = %+v, want refused key type", st)
		}
	})

	t.Run("usable key, not on the list", func(t *testing.T) {
		c := newCarolTest(t, testCtx(t))
		c.log.policy(pr4Policy(unitAlice))
		c.log.personAdded(unitCarol, []string{"member"})
		c.log.personLinked(unitCarol, SecondReviewerLogin)
		c.log.credentialEnrolled(testCredCarol, unitCarol, "aaguid-carol", false, time.Now().Add(-time.Hour))
		c.sync()
		st := c.status()
		if st.ready || st.key != carolStatusNotOnList || !strings.Contains(st.line, "carol has a key") || !strings.Contains(st.line, "not on the release list") {
			t.Fatalf("status = %+v, want usable key not on the list", st)
		}
	})

	t.Run("alice's key is not carol's", func(t *testing.T) {
		c := newCarolTest(t, testCtx(t))
		c.log.policy(pr4Policy(unitAlice, unitCarol))
		c.log.personAdded(unitAlice, []string{"admin"})
		c.log.personLinked(unitAlice, OwnerLogin)
		c.log.credentialEnrolled(testCredAlice, unitAlice, "aaguid-alice", false, time.Now().Add(-time.Hour))
		c.log.personAdded(unitCarol, []string{"member"})
		c.log.personLinked(unitCarol, SecondReviewerLogin)
		c.sync()
		st := c.status()
		if st.ready || st.key != carolStatusNoActiveKey {
			t.Fatalf("status = %+v, alice's key must not count for carol", st)
		}
	})

	t.Run("ready", func(t *testing.T) {
		c := newCarolTest(t, testCtx(t))
		p := pr4Policy(unitAlice, unitCarol)
		seq := c.log.policy(p)
		c.log.personAdded(unitCarol, []string{"member"})
		c.log.personLinked(unitCarol, SecondReviewerLogin)
		c.log.credentialEnrolled(testCredCarol, unitCarol, "aaguid-carol", false, time.Now().Add(-time.Hour))
		c.sync()
		st := c.status()
		if !st.ready || st.key != carolStatusReady || !strings.Contains(st.line, "carol can release") {
			t.Fatalf("status = %+v, want ready", st)
		}
		if st.policyHash != engine.HashPolicy(p) || st.policySeq != seq {
			t.Errorf("policy hash/seq = %q/%d, want %q/%d", st.policyHash, st.policySeq, engine.HashPolicy(p), seq)
		}
	})

	t.Run("waiting key becomes usable with no new event", func(t *testing.T) {
		ctx := testCtx(t)
		c := newCarolTest(t, ctx)
		p := pr4Policy(unitAlice, unitCarol)
		seq := c.log.policy(p)
		c.log.personAdded(unitCarol, []string{"member"})
		c.log.personLinked(unitCarol, SecondReviewerLogin)
		c.log.credentialEnrolled(testCredCarol, unitCarol, "aaguid-carol", false, time.Now().Add(2*time.Second))
		c.sync()
		c.state.Stage = StagePR3Settled
		eventsBefore := len(c.r.stream.Snapshot())
		done := make(chan error, 1)
		go func() { done <- c.r.runStage(ctx, StagePR3Settled) }()
		waitOutput(t, c.out, done, "starts working at")
		waitOutput(t, c.out, done, "carol can release")
		if err := <-done; err != nil {
			t.Fatalf("stageAwaitCarol: %v\n%s", err, c.out.String())
		}
		if c.state.Stage != StageCarolReady || c.state.PolicyHash != engine.HashPolicy(p) {
			t.Errorf("state = %+v, want carol_ready with policy %s", c.state, engine.HashPolicy(p))
		}
		if c.state.Stage != StageCarolReady || c.state.PolicyHash != engine.HashPolicy(p) {
			t.Errorf("saved state mismatch")
		}
		if got := len(c.r.stream.Snapshot()); got != eventsBefore {
			t.Errorf("stream events = %d, want unchanged %d (no new event)", got, eventsBefore)
		}
		if n := strings.Count(c.out.String(), "starts working at"); n != 1 {
			t.Errorf("waiting line printed %d times, want 1\n%s", n, c.out.String())
		}
		saved, err := LoadState(c.r.opts.Stack.Dir)
		if err != nil {
			t.Fatalf("LoadState: %v", err)
		}
		if saved.Stage != StageCarolReady || saved.PolicyHash != engine.HashPolicy(p) {
			t.Errorf("saved state = %+v", saved)
		}
		if seq <= 0 {
			t.Errorf("policy seq = %d", seq)
		}
	})
}

// ---- stage fixtures ----

type s321Env struct {
	t     *testing.T
	ctx   context.Context
	w     *stageWorld
	feed  *testFeed
	app   *fakeStageApp
	r     *runner
	out   *syncBuffer
	state *State
	dir   string
	heads map[int]string
	log   *eventLog
}

func newS321Env(t *testing.T, ctx context.Context, stage string, prs int, policy engine.Policy) *s321Env {
	t.Helper()
	w := newStageWorld(t, ctx)
	heads := map[int]string{}
	for i := 1; i <= prs; i++ {
		heads[i] = w.pushPR(ctx, i)
	}
	feed := newTestFeed(t)
	app := newFakeStageApp(t, feed)
	state := &State{
		V: StateVersion, Stage: stage, Org: Org, Repo: Repo, WorldReady: true,
		BaseSHA: w.baseSHA, RulesetID: w.rulesetID,
		PolicyHash: engine.HashPolicy(policy), StarterHash: engine.HashPolicy(starterUnitPolicy()),
	}
	if prs >= 1 {
		state.PR1, state.PR1Head = 1, heads[1]
	}
	if prs >= 2 {
		state.PR2, state.PR2Head = 2, heads[2]
	}
	if prs >= 3 {
		state.PR3, state.PR3Head = 3, heads[3]
	}
	if prs >= 4 {
		state.PR4, state.PR4Head = 4, heads[4]
	}
	dir := t.TempDir()
	r, out := newStageRunner(t, ctx, dir, feed, app, w, state)
	e := &s321Env{t: t, ctx: ctx, w: w, feed: feed, app: app, r: r, out: out, state: state, dir: dir, heads: heads, log: newEventLog(feed)}
	e.log.policy(policy)
	e.log.personAdded(unitAlice, []string{"admin"})
	e.log.personLinked(unitAlice, OwnerLogin)
	e.log.credentialEnrolled(testCredAlice, unitAlice, "aaguid-alice", false, time.Now().Add(-time.Hour))
	e.log.personAdded(unitCarol, []string{"member"})
	e.log.personLinked(unitCarol, SecondReviewerLogin)
	e.log.credentialEnrolled(testCredCarol, unitCarol, "aaguid-carol", false, time.Now().Add(-time.Hour))
	waitFeedEvents(t, feed, r.stream, int(e.log.next-1))
	return e
}

func (e *s321Env) sync() {
	e.t.Helper()
	waitFeedEvents(e.t, e.feed, e.r.stream, int(e.log.next-1))
}

func (e *s321Env) start(ctx context.Context) <-chan error {
	stage := e.state.Stage
	done := make(chan error, 1)
	go func() { done <- e.r.runStage(ctx, stage) }()
	return done
}

func (e *s321Env) judge(ctx context.Context, policy engine.Policy, id, outcome string, passes bool, checks map[string]string) {
	conclusion := "failure"
	if passes {
		conclusion = "success"
	}
	evs, next := testDecisionEvents(e.log.next, 4, e.state.PR4Head, e.w.baseSHA, engine.HashPolicy(policy), id, outcome, passes, conclusion, checks)
	e.log.next = next
	e.w.postCheckRun(ctx, e.state.PR4Head, conclusion, id)
	e.feed.add(evs...)
}

func (e *s321Env) setupHeldPR4(ctx context.Context, policy engine.Policy, id string) {
	e.t.Helper()
	e.judge(ctx, policy, id, "held", false, map[string]string{"ci-workflow-edits": "deny", "first-check": "pass"})
	e.state.PR4DecisionID = id
	e.state.PR4HeldPolicyHash = engine.HashPolicy(policy)
	e.sync()
}

func (e *s321Env) release(credID, id string) {
	e.log.emit("release.recorded", id, map[string]any{
		"action": map[string]any{
			"action": "release", "org": Org, "repo": Repo, "pr": float64(4),
			"head": e.state.PR4Head, "base": e.w.baseSHA, "decision": id,
		},
		"assertions": []any{map[string]any{"credential_id": credID}},
	})
}

func (e *s321Env) recordPass(ctx context.Context, id string) {
	e.log.emit("decision.recorded", id, map[string]any{"decision_id": id, "outcome": "held", "passes": true})
	e.log.emit("signer.settled", id, map[string]any{"decision_id": id, "conclusion": "success"})
	e.w.postCheckRun(ctx, e.state.PR4Head, "success", id)
}

func (e *s321Env) pass(ctx context.Context, id, credID string, released bool) {
	if released {
		e.release(credID, id)
	}
	e.recordPass(ctx, id)
}

func (e *s321Env) setPolicy(p engine.Policy) {
	e.log.policy(p)
}

func (e *s321Env) lagStream() {
	e.feed.mu.Lock()
	defer e.feed.mu.Unlock()
	e.feed.lag = streamLag
}

func (e *s321Env) mergePR4(ctx context.Context) string {
	e.t.Helper()
	return e.w.merge(ctx, 4)
}

func (e *s321Env) wantPR4Merged(err error, lines ...string) {
	e.t.Helper()
	if err != nil {
		e.t.Fatalf("runStage: %v\n%s", err, e.out.String())
	}
	if e.state.Stage != StagePR4Merged || e.state.PR4MergeSHA == "" {
		e.t.Fatalf("state = %+v, want pr4_merged with merge sha", e.state)
	}
	for _, want := range lines {
		if !strings.Contains(e.out.String(), want) {
			e.t.Errorf("output missing %q:\n%s", want, e.out.String())
		}
	}
}

func step11Line(out string) string {
	for _, line := range strings.Split(out, "\n") {
		if strings.Contains(line, "Step 11 complete:") {
			return line
		}
	}
	return ""
}

// S-260-3: resume at each new stage repeats no push, PR or merge, including a
// stop after the push, after opening PR #4, and after the merge but before the
// save; a saved #323 pr3_settled file continues at step 10.
func TestS_321_2_ResumeAtNewStagesRepeatsNothing(t *testing.T) {
	policy := pr4Policy(unitAlice, unitCarol)
	hash := engine.HashPolicy(policy)
	id := strings.Repeat("a", 64)

	t.Run("carol_ready after the push reuses the branch", func(t *testing.T) {
		ctx := testCtx(t)
		e := newS321Env(t, ctx, StageCarolReady, 3, policy)
		pr := storefrontPR(4)
		head, err := e.w.bobGit.Push(ctx, Org, Repo, pr.Branch, pr.Files, pr.Commit)
		if err != nil {
			t.Fatalf("push PR #4 branch: %v", err)
		}
		if err := e.r.runStage(ctx, StageCarolReady); err != nil {
			t.Fatalf("runStage: %v\n%s", err, e.out.String())
		}
		if e.state.Stage != StagePR4Opened || e.state.PR4 != 4 || e.state.PR4Head != head {
			t.Errorf("state = %+v, want pr4_opened at %s", e.state, head)
		}
		e.w.assertPRCount(ctx, 4)
		if got, err := e.w.bob.GetBranchSHA(ctx, Org, Repo, pr.Branch); err != nil || got != head {
			t.Errorf("branch = %s (%v), want unchanged %s", got, err, head)
		}
	})

	t.Run("carol_ready after opening PR #4 does not open it again", func(t *testing.T) {
		ctx := testCtx(t)
		e := newS321Env(t, ctx, StageCarolReady, 3, policy)
		head := e.w.pushPR(ctx, 4)
		if err := e.r.runStage(ctx, StageCarolReady); err != nil {
			t.Fatalf("runStage: %v\n%s", err, e.out.String())
		}
		if e.state.Stage != StagePR4Opened || e.state.PR4 != 4 || e.state.PR4Head != head {
			t.Errorf("state = %+v, want pr4_opened at %s", e.state, head)
		}
		if strings.Contains(e.out.String(), "opened PR #4") {
			t.Errorf("resumed run claimed to open PR #4 again:\n%s", e.out.String())
		}
	})

	t.Run("pr4_opened waits for the decision only", func(t *testing.T) {
		ctx := testCtx(t)
		e := newS321Env(t, ctx, StagePR4Opened, 4, policy)
		e.setupHeldPR4(ctx, policy, id)
		attempts := len(e.w.github.mergeAttempts())
		if err := e.r.runStage(ctx, StagePR4Opened); err != nil {
			t.Fatalf("runStage: %v\n%s", err, e.out.String())
		}
		if e.state.Stage != StagePR4Settled || e.state.PR4DecisionID != id || e.state.PR4HeldPolicyHash != hash {
			t.Errorf("state = %+v, want pr4_settled with decision %s", e.state, id)
		}
		if got := len(e.w.github.mergeAttempts()); got != attempts {
			t.Errorf("merge attempts = %d, want unchanged %d", got, attempts)
		}
		e.w.assertPRCount(ctx, 4)
		if strings.Contains(e.out.String(), "opened PR #4") || strings.Contains(e.out.String(), "Pushed ") {
			t.Errorf("resumed run repeated PR work:\n%s", e.out.String())
		}
	})

	t.Run("pr4_settled after the merge before the save does not merge again", func(t *testing.T) {
		ctx := testCtx(t)
		e := newS321Env(t, ctx, StagePR4Settled, 4, policy)
		e.setupHeldPR4(ctx, policy, id)
		e.pass(ctx, id, testCredCarol, true)
		e.sync()
		wantSHA := e.mergePR4(ctx)
		attempts := len(e.w.github.mergeAttempts())
		if err := e.r.runStage(ctx, StagePR4Settled); err != nil {
			t.Fatalf("runStage: %v\n%s", err, e.out.String())
		}
		e.wantPR4Merged(nil, "PR #4 was already merged", "Step 11 complete: PR #4 was released by carol and merged")
		if e.state.PR4MergeSHA != wantSHA {
			t.Errorf("PR4MergeSHA = %s, want %s", e.state.PR4MergeSHA, wantSHA)
		}
		if got := len(e.w.github.mergeAttempts()); got != attempts {
			t.Errorf("merge attempts = %d, want unchanged %d", got, attempts)
		}
	})

	t.Run("pr4_merged does nothing", func(t *testing.T) {
		ctx := testCtx(t)
		e := newS321Env(t, ctx, StagePR4Merged, 4, policy)
		if err := e.r.runStage(ctx, StagePR4Merged); err != nil {
			t.Fatalf("runStage: %v", err)
		}
		if e.state.Stage != StagePR4Merged {
			t.Errorf("stage = %q, want unchanged", e.state.Stage)
		}
	})

	t.Run("saved #323 pr3_settled file continues at step 10", func(t *testing.T) {
		ctx := testCtx(t)
		e := newS321Env(t, ctx, StagePR3Settled, 3, policy)
		e.state.PR1MergeSHA = strings.Repeat("c", 40)
		e.state.PersonID = unitAlice
		if err := SaveState(e.dir, e.state); err != nil {
			t.Fatalf("SaveState: %v", err)
		}
		raw, err := os.ReadFile(StatePath(e.dir))
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(raw), "pr4") {
			t.Errorf("saved pr3_settled state already has pr4 fields: %s", raw)
		}
		loaded, err := LoadState(e.dir)
		if err != nil {
			t.Fatalf("LoadState: %v", err)
		}
		e.state = loaded
		e.r.state = loaded
		if err := e.r.runStage(ctx, StagePR3Settled); err != nil {
			t.Fatalf("stageAwaitCarol: %v\n%s", err, e.out.String())
		}
		if e.state.Stage != StageCarolReady || e.state.PolicyHash != hash {
			t.Errorf("state = %+v, want carol_ready with %s", e.state, hash)
		}
		if err := e.r.runStage(ctx, StageCarolReady); err != nil {
			t.Fatalf("stageOpenPR #4: %v\n%s", err, e.out.String())
		}
		if e.state.Stage != StagePR4Opened || e.state.PR4 != 4 || e.state.PR4Head == "" {
			t.Errorf("state = %+v, want pr4_opened", e.state)
		}
	})
}

// S-260-4: the next step was done before the start at each stage.
func TestS_321_3_NextStepDoneBeforeStart(t *testing.T) {
	policy := pr4Policy(unitAlice, unitCarol)
	policyNotAllowed := pr4Policy(unitAlice)
	hash := engine.HashPolicy(policy)
	id := strings.Repeat("b", 64)

	t.Run("carol enrolled but not allowed at pr3_settled waits", func(t *testing.T) {
		ctx := testCtx(t)
		e := newS321Env(t, ctx, StagePR3Settled, 3, policyNotAllowed)
		runCtx, cancel := context.WithCancel(ctx)
		defer cancel()
		done := e.start(runCtx)
		waitOutput(t, e.out, done, "carol has a key")
		if !strings.Contains(e.out.String(), "not on the release list") {
			t.Errorf("output missing not-on-list line:\n%s", e.out.String())
		}
		wantRunning(t, e.out, done)
		cancel()
		if err := <-done; !errors.Is(err, context.Canceled) {
			t.Fatalf("runStage = %v, want canceled while waiting", err)
		}
		if e.state.Stage != StagePR3Settled {
			t.Errorf("stage = %q, want unchanged pr3_settled", e.state.Stage)
		}
	})

	t.Run("carol enrolled and allowed passes pr3_settled at once", func(t *testing.T) {
		ctx := testCtx(t)
		e := newS321Env(t, ctx, StagePR3Settled, 3, policy)
		if err := e.r.runStage(ctx, StagePR3Settled); err != nil {
			t.Fatalf("stageAwaitCarol: %v\n%s", err, e.out.String())
		}
		if e.state.Stage != StageCarolReady || e.state.PolicyHash != hash {
			t.Errorf("state = %+v, want carol_ready with %s", e.state, hash)
		}
		if !strings.Contains(e.out.String(), "carol can release") {
			t.Errorf("output missing ready line:\n%s", e.out.String())
		}
		if err := e.r.runStage(ctx, StageCarolReady); err != nil {
			t.Fatalf("stageOpenPR #4: %v\n%s", err, e.out.String())
		}
		e.w.assertPRCount(ctx, 4)
		if e.state.Stage != StagePR4Opened || e.state.PR4 != 4 {
			t.Errorf("state = %+v, want pr4_opened", e.state)
		}
	})

	t.Run("PR #4 released at pr4_opened merges as released", func(t *testing.T) {
		ctx := testCtx(t)
		e := newS321Env(t, ctx, StagePR4Opened, 4, policy)
		e.setupHeldPR4(ctx, policy, id)
		e.pass(ctx, id, testCredCarol, true)
		e.sync()
		if err := e.r.runStage(ctx, StagePR4Opened); err != nil {
			t.Fatalf("stageAwaitPR4: %v\n%s", err, e.out.String())
		}
		if e.state.Stage != StagePR4Settled {
			t.Errorf("stage = %q, want pr4_settled", e.state.Stage)
		}
		if err := e.r.runStage(ctx, StagePR4Settled); err != nil {
			t.Fatalf("stageReleaseAndMergePR4: %v\n%s", err, e.out.String())
		}
		e.wantPR4Merged(nil, "Step 11 complete: PR #4 was released by carol and merged")
		e.w.assertPRCount(ctx, 4)
	})

	t.Run("PR #4 released at pr4_settled merges as released", func(t *testing.T) {
		ctx := testCtx(t)
		e := newS321Env(t, ctx, StagePR4Settled, 4, policy)
		e.setupHeldPR4(ctx, policy, id)
		e.pass(ctx, id, testCredCarol, true)
		e.sync()
		if err := e.r.runStage(ctx, StagePR4Settled); err != nil {
			t.Fatalf("runStage: %v\n%s", err, e.out.String())
		}
		e.wantPR4Merged(nil, "Step 11 complete: PR #4 was released by carol and merged")
		e.w.assertPRCount(ctx, 4)
		if strings.Contains(e.out.String(), "opened PR #4") || strings.Contains(e.out.String(), "Pushed ") {
			t.Errorf("resumed run repeated PR work:\n%s", e.out.String())
		}
	})

	t.Run("PR #4 merged at pr4_settled is found on GitHub", func(t *testing.T) {
		ctx := testCtx(t)
		e := newS321Env(t, ctx, StagePR4Settled, 4, policy)
		e.setupHeldPR4(ctx, policy, id)
		e.pass(ctx, id, testCredCarol, true)
		e.sync()
		mergeSHA := e.mergePR4(ctx)
		attempts := len(e.w.github.mergeAttempts())
		if err := e.r.runStage(ctx, StagePR4Settled); err != nil {
			t.Fatalf("runStage: %v\n%s", err, e.out.String())
		}
		e.wantPR4Merged(nil, "PR #4 was already merged", "Step 11 complete: PR #4 was released by carol and merged")
		if e.state.PR4MergeSHA != mergeSHA {
			t.Errorf("PR4MergeSHA = %s, want %s", e.state.PR4MergeSHA, mergeSHA)
		}
		if got := len(e.w.github.mergeAttempts()); got != attempts {
			t.Errorf("merge attempts = %d, want unchanged %d", got, attempts)
		}
	})
}

// S-260-8 / rules changes while PR #4 waits: A -> B -> A then released merges
// as released; rules that approve it merge without a release; two people
// required waits for both; carol removed from the list prints her status and
// the run continues.
func TestS_321_4_PR4RulesChanges(t *testing.T) {
	t.Run("A to B to A then released merges as released", func(t *testing.T) {
		ctx := testCtx(t)
		policyA := pr4Policy(unitAlice, unitCarol)
		hashA := engine.HashPolicy(policyA)
		policyB := pr4Policy(unitAlice, unitCarol)
		policyB.Release.RequestTTLSeconds = 7200
		if engine.HashPolicy(policyB) == hashA {
			t.Fatal("policy A and B hashes are equal")
		}
		idA := strings.Repeat("a", 64)
		idB := strings.Repeat("b", 64)
		e := newS321Env(t, ctx, StagePR4Settled, 4, policyA)
		e.setupHeldPR4(ctx, policyA, idA)
		done := e.start(ctx)
		e.app.waitPRReads(t, 1)
		e.setPolicy(policyB)
		e.judge(ctx, policyB, idB, "held", false, map[string]string{"ci-workflow-edits": "deny", "first-check": "pass"})
		e.setPolicy(policyA)
		e.pass(ctx, idA, testCredCarol, true)
		if err := <-done; err != nil {
			t.Fatalf("runStage: %v\n%s", err, e.out.String())
		}
		e.wantPR4Merged(nil, "Step 11 complete: PR #4 was released by carol and merged")
	})

	t.Run("rules that approve PR #4 merge it without a release", func(t *testing.T) {
		ctx := testCtx(t)
		policyA := pr4Policy(unitAlice, unitCarol)
		policyB := pr4Policy(unitAlice, unitCarol)
		policyB.Release.RequestTTLSeconds = 7200
		idA := strings.Repeat("a", 64)
		idB := strings.Repeat("b", 64)
		e := newS321Env(t, ctx, StagePR4Settled, 4, policyA)
		e.setupHeldPR4(ctx, policyA, idA)
		done := e.start(ctx)
		e.app.waitPRReads(t, 1)
		e.setPolicy(policyB)
		e.judge(ctx, policyB, idB, "approved", true, map[string]string{"ci-workflow-edits": "pass", "first-check": "pass"})
		if err := <-done; err != nil {
			t.Fatalf("runStage: %v\n%s", err, e.out.String())
		}
		e.wantPR4Merged(nil,
			"PR #4 passed under the current policy; GitHub accepted the merge (HTTP 200) without a release.",
			"Step 11 complete: PR #4 was merged without a release")
	})

	t.Run("a passing held decision without a release under changed rules stops", func(t *testing.T) {
		ctx := testCtx(t)
		policyA := pr4Policy(unitAlice, unitCarol)
		policyB := pr4Policy(unitAlice, unitCarol)
		policyB.Release.RequestTTLSeconds = 7200
		idA := strings.Repeat("a", 64)
		idB := strings.Repeat("b", 64)
		e := newS321Env(t, ctx, StagePR4Settled, 4, policyA)
		e.setupHeldPR4(ctx, policyA, idA)
		done := e.start(ctx)
		e.app.waitPRReads(t, 1)
		e.setPolicy(policyB)
		// One person's release made a held decision pass without the gate
		// approving it; a merge must still be refused as a bypass.
		e.judge(ctx, policyB, idB, "held", true, map[string]string{"ci-workflow-edits": "deny", "first-check": "pass"})
		err := <-done
		if err == nil || !strings.Contains(err.Error(), "merge of PR #4 was accepted but no release.recorded event appeared") ||
			!strings.Contains(err.Error(), "the gate did not approve it") {
			t.Fatalf("runStage = %v, want a loud not-approved failure\n%s", err, e.out.String())
		}
		if e.state.Stage != StagePR4Settled || e.state.PR4MergeSHA != "" {
			t.Errorf("state advanced on a held decision without a release: %+v", e.state)
		}
	})

	t.Run("two people required waits for both", func(t *testing.T) {
		ctx := testCtx(t)
		policyA := pr4Policy(unitAlice, unitCarol)
		policyB := pr4Policy(unitAlice, unitCarol)
		policyB.Release.Required = 2
		idA := strings.Repeat("a", 64)
		idB := strings.Repeat("b", 64)
		e := newS321Env(t, ctx, StagePR4Settled, 4, policyA)
		e.setupHeldPR4(ctx, policyA, idA)
		done := e.start(ctx)
		e.app.waitPRReads(t, 1)
		e.setPolicy(policyB)
		e.judge(ctx, policyB, idB, "held", false, map[string]string{"ci-workflow-edits": "deny", "first-check": "pass"})
		readsBefore := len(e.app.prReadTimes())
		e.release(testCredAlice, idB)
		waitForCondition(t, "the runner to ask the gate after the first release", func() bool {
			return len(e.app.prReadTimes()) > readsBefore
		})
		wantRunning(t, e.out, done)
		if n := len(e.w.github.mergeAttempts()); n != 0 {
			t.Errorf("merge attempts with one of two people = %d, want 0", n)
		}
		e.release(testCredCarol, idB)
		e.recordPass(ctx, idB)
		if err := <-done; err != nil {
			t.Fatalf("runStage: %v\n%s", err, e.out.String())
		}
		e.wantPR4Merged(nil)
		line := step11Line(e.out.String())
		if !strings.Contains(line, "alice") || !strings.Contains(line, "carol") {
			t.Errorf("Step 11 line %q does not name both signers", line)
		}
	})

	t.Run("carol removed from the release list prints her status and continues", func(t *testing.T) {
		ctx := testCtx(t)
		policyA := pr4Policy(unitAlice, unitCarol)
		policyC := pr4Policy(unitAlice)
		idA := strings.Repeat("a", 64)
		e := newS321Env(t, ctx, StagePR4Settled, 4, policyA)
		e.setupHeldPR4(ctx, policyA, idA)
		runCtx, cancel := context.WithCancel(ctx)
		defer cancel()
		done := e.start(runCtx)
		e.app.waitPRReads(t, 1)
		e.setPolicy(policyC)
		waitOutput(t, e.out, done, "not on the release list")
		if !strings.Contains(e.out.String(), "carol has a key") {
			t.Errorf("output missing carol's status line:\n%s", e.out.String())
		}
		wantRunning(t, e.out, done)
		cancel()
		if err := <-done; !errors.Is(err, context.Canceled) {
			t.Fatalf("runStage = %v, want canceled while waiting", err)
		}
		if e.state.Stage != StagePR4Settled || e.state.PR4MergeSHA != "" {
			t.Errorf("state advanced while carol could not release: %+v", e.state)
		}
	})

	t.Run("carol allowed again after removal prints the wait line", func(t *testing.T) {
		ctx := testCtx(t)
		policyA := pr4Policy(unitAlice, unitCarol)
		policyC := pr4Policy(unitAlice)
		idA := strings.Repeat("a", 64)
		e := newS321Env(t, ctx, StagePR4Settled, 4, policyA)
		e.setupHeldPR4(ctx, policyA, idA)
		runCtx, cancel := context.WithCancel(ctx)
		defer cancel()
		done := e.start(runCtx)
		e.app.waitPRReads(t, 1)
		e.setPolicy(policyC)
		waitOutput(t, e.out, done, "not on the release list")
		before := strings.Count(e.out.String(), "Waiting for carol to release PR #4 in the browser")
		e.setPolicy(policyA)
		waitForCondition(t, "the wait line after carol is allowed again", func() bool {
			wantRunning(t, e.out, done)
			return strings.Count(e.out.String(), "Waiting for carol to release PR #4 in the browser") > before
		})
		wantRunning(t, e.out, done)
		cancel()
		if err := <-done; !errors.Is(err, context.Canceled) {
			t.Fatalf("runStage = %v, want canceled while waiting", err)
		}
	})
}

// PR #4 released before mc play expects it, and while it looks up the check
// run.
func TestS_321_5_PR4ReleasedEarly(t *testing.T) {
	policy := pr4Policy(unitAlice, unitCarol)
	id := strings.Repeat("c", 64)

	t.Run("released at pr4_opened is followed to the merge", func(t *testing.T) {
		ctx := testCtx(t)
		e := newS321Env(t, ctx, StagePR4Opened, 4, policy)
		e.setupHeldPR4(ctx, policy, id)
		e.pass(ctx, id, testCredCarol, true)
		e.sync()
		if err := e.r.runStage(ctx, StagePR4Opened); err != nil {
			t.Fatalf("stageAwaitPR4: %v\n%s", err, e.out.String())
		}
		if e.state.Stage != StagePR4Settled {
			t.Fatalf("stage = %q, want pr4_settled", e.state.Stage)
		}
		if !strings.Contains(e.out.String(), "settled differently from the demo script") {
			t.Errorf("output did not report the off-script decision:\n%s", e.out.String())
		}
		if err := e.r.runStage(ctx, StagePR4Settled); err != nil {
			t.Fatalf("stageReleaseAndMergePR4: %v\n%s", err, e.out.String())
		}
		e.wantPR4Merged(nil, "Step 11 complete: PR #4 was released by carol and merged")
		if strings.Contains(e.out.String(), "Waiting for carol to release PR #4") {
			t.Errorf("printed the waiting line although PR #4 already passed:\n%s", e.out.String())
		}
		if !strings.Contains(e.out.String(), "PR #4 already passed; merging it now.") {
			t.Errorf("output missing the already-passed line:\n%s", e.out.String())
		}
	})

	t.Run("released while mc play looks up the check run is followed", func(t *testing.T) {
		ctx := testCtx(t)
		e := newS321Env(t, ctx, StagePR4Opened, 4, policy)
		e.setupHeldPR4(ctx, policy, id)
		// GitHub already shows the success run while the gate still says held.
		e.w.postCheckRun(ctx, e.state.PR4Head, "success", id)
		done := e.start(ctx)
		e.app.waitPRReads(t, 1)
		e.pass(ctx, id, testCredCarol, true)
		if err := <-done; err != nil {
			t.Fatalf("stageAwaitPR4: %v\n%s", err, e.out.String())
		}
		if e.state.Stage != StagePR4Settled {
			t.Fatalf("stage = %q, want pr4_settled", e.state.Stage)
		}
		if err := e.r.runStage(ctx, StagePR4Settled); err != nil {
			t.Fatalf("stageReleaseAndMergePR4: %v\n%s", err, e.out.String())
		}
		e.wantPR4Merged(nil, "Step 11 complete: PR #4 was released by carol and merged")
	})
}

// GitHub refuses the merge after the release (405): one line, state unchanged,
// and it merges when the gate records something new.
func TestS_321_6_MergeRefusedAfterPR4Release(t *testing.T) {
	ctx := testCtx(t)
	policy := pr4Policy(unitAlice, unitCarol)
	id := strings.Repeat("d", 64)
	e := newS321Env(t, ctx, StagePR4Settled, 4, policy)
	e.setupHeldPR4(ctx, policy, id)
	e.pass(ctx, id, testCredCarol, true)
	e.sync()
	// Move PR #4's head after the success check run so GitHub refuses 405.
	pr4 := storefrontPR(4)
	files := map[string]string{}
	for k, v := range pr4.Files {
		files[k] = v + "\n# moved\n"
	}
	newHead, err := e.w.bobGit.Push(ctx, Org, Repo, pr4.Branch, files, "move head after check run")
	if err != nil {
		t.Fatalf("move PR #4 head: %v", err)
	}
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	done := e.start(runCtx)
	waitOutput(t, e.out, done, "GitHub refused to merge PR #4 (HTTP 405)")
	// A second refusal for the same decision prints nothing new.
	e.setPolicy(policy)
	waitForCondition(t, "a second merge attempt", func() bool {
		wantRunning(t, e.out, done)
		return len(e.w.github.mergeAttempts()) >= 2
	})
	if e.state.Stage != StagePR4Settled || e.state.PR4MergeSHA != "" {
		t.Errorf("state advanced on refused merges: %+v", e.state)
	}
	// Post the passing run on the new head and record a new event so the
	// runner tries the merge again and it succeeds.
	e.w.postCheckRun(ctx, newHead, "success", id)
	e.setPolicy(policy)
	if err := <-done; err != nil {
		t.Fatalf("runStage: %v\n%s", err, e.out.String())
	}
	e.wantPR4Merged(nil, "Step 11 complete: PR #4 was released by carol and merged")
	if got := strings.Count(e.out.String(), "GitHub refused to merge PR #4 (HTTP 405)"); got != 1 {
		t.Errorf("405 refusal lines = %d, want 1\n%s", got, e.out.String())
	}
	if strings.Contains(e.out.String(), "refused to merge PR #4 again") {
		t.Errorf("first refusal was called again:\n%s", e.out.String())
	}
}

// Stream lag: a real release is never called missing, and a merge without a
// release under the held policy still stops.
func TestS_321_7_StreamLagNeverHidesPR4Release(t *testing.T) {
	policy := pr4Policy(unitAlice, unitCarol)
	id := strings.Repeat("e", 64)

	t.Run("released at pr4_opened with a slow stream merges as released", func(t *testing.T) {
		ctx := testCtx(t)
		e := newS321Env(t, ctx, StagePR4Opened, 4, policy)
		e.setupHeldPR4(ctx, policy, id)
		e.lagStream()
		e.pass(ctx, id, testCredCarol, true)
		if err := e.r.runStage(ctx, StagePR4Opened); err != nil {
			t.Fatalf("stageAwaitPR4: %v\n%s", err, e.out.String())
		}
		if err := e.r.runStage(ctx, StagePR4Settled); err != nil {
			t.Fatalf("stageReleaseAndMergePR4: %v\n%s", err, e.out.String())
		}
		e.wantPR4Merged(nil, "Step 11 complete: PR #4 was released by carol and merged")
	})

	t.Run("released at pr4_settled with a slow stream merges as released", func(t *testing.T) {
		ctx := testCtx(t)
		e := newS321Env(t, ctx, StagePR4Settled, 4, policy)
		e.setupHeldPR4(ctx, policy, id)
		e.lagStream()
		e.pass(ctx, id, testCredCarol, true)
		if err := e.r.runStage(ctx, StagePR4Settled); err != nil {
			t.Fatalf("runStage: %v\n%s", err, e.out.String())
		}
		e.wantPR4Merged(nil, "Step 11 complete: PR #4 was released by carol and merged")
	})

	t.Run("released while waiting with a slow stream merges as released", func(t *testing.T) {
		ctx := testCtx(t)
		e := newS321Env(t, ctx, StagePR4Settled, 4, policy)
		e.setupHeldPR4(ctx, policy, id)
		e.lagStream()
		done := e.start(ctx)
		e.app.waitPRReads(t, 1)
		e.pass(ctx, id, testCredCarol, true)
		if err := <-done; err != nil {
			t.Fatalf("runStage: %v\n%s", err, e.out.String())
		}
		e.wantPR4Merged(nil, "Step 11 complete: PR #4 was released by carol and merged")
	})

	t.Run("released during check-run lookup with a slow stream is followed", func(t *testing.T) {
		ctx := testCtx(t)
		e := newS321Env(t, ctx, StagePR4Opened, 4, policy)
		e.setupHeldPR4(ctx, policy, id)
		e.lagStream()
		e.w.postCheckRun(ctx, e.state.PR4Head, "success", id)
		done := e.start(ctx)
		e.app.waitPRReads(t, 1)
		e.pass(ctx, id, testCredCarol, true)
		if err := <-done; err != nil {
			t.Fatalf("stageAwaitPR4: %v\n%s", err, e.out.String())
		}
		if err := e.r.runStage(ctx, StagePR4Settled); err != nil {
			t.Fatalf("stageReleaseAndMergePR4: %v\n%s", err, e.out.String())
		}
		e.wantPR4Merged(nil, "Step 11 complete: PR #4 was released by carol and merged")
	})

	t.Run("closing line names a release the stream has not delivered yet", func(t *testing.T) {
		ctx := testCtx(t)
		e := newS321Env(t, ctx, StagePR4Merged, 4, policy)
		e.setupHeldPR4(ctx, policy, id)
		e.lagStream()
		e.pass(ctx, id, testCredCarol, true)
		e.state.PR4MergeSHA = e.mergePR4(ctx)
		if err := e.r.fillMergeAnswers(ctx); err != nil {
			t.Fatalf("fillMergeAnswers: %v", err)
		}
		got, err := e.r.closingLine(ctx, true)
		if err != nil {
			t.Fatalf("closingLine: %v", err)
		}
		if !strings.Contains(got, "PR #4 was released and merged") {
			t.Errorf("closingLine = %q, want the release once the stream catches up", got)
		}
	})

	t.Run("a merge with no release under the held policy still stops", func(t *testing.T) {
		ctx := testCtx(t)
		e := newS321Env(t, ctx, StagePR4Settled, 4, policy)
		e.setupHeldPR4(ctx, policy, id)
		e.lagStream()
		e.recordPass(ctx, id)
		err := e.r.runStage(ctx, StagePR4Settled)
		if err == nil || !strings.Contains(err.Error(), "merge of PR #4 was accepted but no release.recorded event appeared") ||
			!strings.Contains(err.Error(), "rules never changed from the policy that held PR #4") {
			t.Fatalf("runStage = %v, want a loud held-policy no-release failure\n%s", err, e.out.String())
		}
		if e.state.Stage != StagePR4Settled || e.state.PR4MergeSHA != "" {
			t.Errorf("state advanced on a merge without release: %+v", e.state)
		}
	})
}

func pr4ApproveDespiteDenyPolicy(approvers ...string) engine.Policy {
	p := pr4Policy(approvers...)
	th := p.Thresholds[engine.ClassPrivileged]
	th.Hold, th.Pass = 2, 1
	p.Thresholds[engine.ClassPrivileged] = th
	return p
}

// closingLineText returns the closing line text from out, or "" if absent.
func closingLineText(out string) string {
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, "Demo steps 1 to 11 are complete:") {
			return line
		}
	}
	return ""
}

func pr4Segment(line string) string {
	i := strings.Index(line, "PR #4 ")
	if i < 0 {
		return ""
	}
	return line[i:]
}

// S-260-4/S-260-3: after PR #4 is merged and the rules change again, the
// closing line still describes PR #4 from the merge fact, live and on resume,
// with or without a release.
func TestS_321_9_ClosingLineNamesMergedPR4AfterRuleChange(t *testing.T) {
	t.Run("live: released then rules change", func(t *testing.T) {
		ctx := testCtx(t)
		policy := pr4Policy(unitAlice, unitCarol)
		id := strings.Repeat("g", 64)
		e := newS321Env(t, ctx, StagePR4Settled, 4, policy)
		e.setupHeldPR4(ctx, policy, id)
		e.pass(ctx, id, testCredCarol, true)
		e.sync()
		if err := e.r.runStage(ctx, StagePR4Settled); err != nil {
			t.Fatalf("runStage: %v\n%s", err, e.out.String())
		}
		changed := pr4Policy(unitAlice, unitCarol)
		changed.Release.RequestTTLSeconds = 7200
		e.setPolicy(changed)
		e.sync()
		got, err := e.r.closingLine(ctx, true)
		if err != nil {
			t.Fatalf("closingLine: %v", err)
		}
		seg := pr4Segment(got)
		if !strings.HasPrefix(seg, "PR #4 was released and merged") {
			t.Errorf("closing line PR #4 = %q, want released and merged", seg)
		}
		if strings.Contains(seg, "waiting for a new decision") || strings.Contains(seg, "released by a person") {
			t.Errorf("closing line PR #4 = %q, describes a merged PR by its superseded decision", seg)
		}
	})

	t.Run("resume: released then rules change", func(t *testing.T) {
		policy := pr4Policy(unitAlice, unitCarol)
		changed := pr4Policy(unitAlice, unitCarol)
		changed.Release.RequestTTLSeconds = 7200
		hash := engine.HashPolicy(policy)
		id := strings.Repeat("9", 64)
		head4, base := strings.Repeat("4", 40), strings.Repeat("d", 40)
		evs := []apigen.EventRecord{testPolicyVersion(1, policy)}
		d, next := testDecisionEvents(2, 4, head4, base, hash, id, "held", false, "failure",
			map[string]string{"ci-workflow-edits": "deny", "first-check": "pass"})
		evs = append(evs, d...)
		seq := next
		evs = append(evs,
			apigen.EventRecord{Seq: seq, Type: "release.recorded", Subject: id, Payload: map[string]any{"action": map[string]any{
				"action": "release", "org": Org, "repo": Repo, "pr": float64(4),
				"head": head4, "base": base, "decision": id,
			}}},
			apigen.EventRecord{Seq: seq + 1, Type: "decision.recorded", Subject: id, Payload: map[string]any{"decision_id": id, "outcome": "held", "passes": true}},
			apigen.EventRecord{Seq: seq + 2, Type: "signer.settled", Subject: id, Payload: map[string]any{"decision_id": id, "conclusion": "success"}},
		)
		seq += 3
		evs = append(evs, testPolicyVersion(seq, changed))
		app := newRunTestApp(t, evs)
		dir := t.TempDir()
		if err := SaveState(dir, &State{
			V: StateVersion, Stage: StagePR4Merged, Org: Org, Repo: Repo, WorldReady: true,
			BaseSHA: base, RulesetID: 1,
			PR1: 1, PR2: 2, PR3: 3,
			PR4: 4, PR4Head: head4, PR4DecisionID: id, PR4MergeSHA: strings.Repeat("e", 40),
		}); err != nil {
			t.Fatal(err)
		}
		out := runPlayThroughTail(t, app, dir)
		line := closingLineText(out)
		seg := pr4Segment(line)
		if !strings.HasPrefix(seg, "PR #4 was released and merged") {
			t.Errorf("closing line = %q, want PR #4 released and merged", line)
		}
		if strings.Contains(seg, "waiting for a new decision") || strings.Contains(seg, "released by a person") {
			t.Errorf("closing line = %q, describes merged PR #4 by its superseded decision", line)
		}
	})

	t.Run("resume: merged without a release then rules change", func(t *testing.T) {
		policy := pr4Policy(unitAlice, unitCarol)
		approving := pr4ApproveDespiteDenyPolicy(unitAlice, unitCarol)
		changed := pr4Policy(unitAlice, unitCarol)
		changed.Release.RequestTTLSeconds = 9000
		hashP, hashQ := engine.HashPolicy(policy), engine.HashPolicy(approving)
		if hashP == hashQ {
			t.Fatal("policy hashes are equal")
		}
		idHeld, idApproved := strings.Repeat("7", 64), strings.Repeat("8", 64)
		head4, base := strings.Repeat("4", 40), strings.Repeat("d", 40)
		evs := []apigen.EventRecord{testPolicyVersion(1, policy)}
		d1, next := testDecisionEvents(2, 4, head4, base, hashP, idHeld, "held", false, "failure",
			map[string]string{"ci-workflow-edits": "deny", "first-check": "pass"})
		evs = append(evs, d1...)
		seq := next
		evs = append(evs, testPolicyVersion(seq, approving))
		seq++
		d2, next := testDecisionEvents(seq, 4, head4, base, hashQ, idApproved, "approved", true, "success",
			map[string]string{"ci-workflow-edits": "deny", "first-check": "pass"})
		evs = append(evs, d2...)
		seq = next
		evs = append(evs, testPolicyVersion(seq, changed))
		app := newRunTestApp(t, evs)
		dir := t.TempDir()
		if err := SaveState(dir, &State{
			V: StateVersion, Stage: StagePR4Merged, Org: Org, Repo: Repo, WorldReady: true,
			BaseSHA: base, RulesetID: 1,
			PR1: 1, PR2: 2, PR3: 3,
			PR4: 4, PR4Head: head4, PR4DecisionID: idApproved, PR4MergeSHA: strings.Repeat("e", 40),
		}); err != nil {
			t.Fatal(err)
		}
		out := runPlayThroughTail(t, app, dir)
		line := closingLineText(out)
		seg := pr4Segment(line)
		if !strings.HasPrefix(seg, "PR #4 was merged without a release") {
			t.Errorf("closing line = %q, want PR #4 merged without a release", line)
		}
		if strings.Contains(seg, "waiting for a new decision") {
			t.Errorf("closing line = %q, describes merged PR #4 as waiting", line)
		}
	})
}

// S-260-4/S-260-3: rules that approve PR #4 despite a ci-workflow-edits deny
// did not hold it, so no held-policy baseline is saved and the merge without
// a release succeeds, live and from a state file an older run saved.
func TestS_321_10_PR4ApprovedDespiteDeny(t *testing.T) {
	t.Run("live: approved despite deny saves no baseline and merges without a release", func(t *testing.T) {
		ctx := testCtx(t)
		policy := pr4ApproveDespiteDenyPolicy(unitAlice, unitCarol)
		id := strings.Repeat("h", 64)
		e := newS321Env(t, ctx, StagePR4Opened, 4, policy)
		e.judge(ctx, policy, id, "approved", true, map[string]string{"ci-workflow-edits": "deny", "first-check": "pass"})
		e.sync()
		if err := e.r.runStage(ctx, StagePR4Opened); err != nil {
			t.Fatalf("stageAwaitPR4: %v\n%s", err, e.out.String())
		}
		if e.state.Stage != StagePR4Settled || e.state.PR4DecisionID != id {
			t.Fatalf("state = %+v, want pr4_settled with decision %s", e.state, id)
		}
		if e.state.PR4HeldPolicyHash != "" {
			t.Fatalf("saved held baseline %q for an approved decision", e.state.PR4HeldPolicyHash)
		}
		if err := e.r.runStage(ctx, StagePR4Settled); err != nil {
			t.Fatalf("stageReleaseAndMergePR4: %v\n%s", err, e.out.String())
		}
		e.wantPR4Merged(nil,
			"PR #4 passed under the current policy; GitHub accepted the merge (HTTP 200) without a release.",
			"Step 11 complete: PR #4 was merged without a release")
	})

	t.Run("resume: old saved baseline for an approved decision is dropped", func(t *testing.T) {
		ctx := testCtx(t)
		policy := pr4ApproveDespiteDenyPolicy(unitAlice, unitCarol)
		hash := engine.HashPolicy(policy)
		id := strings.Repeat("i", 64)
		e := newS321Env(t, ctx, StagePR4Settled, 4, policy)
		e.judge(ctx, policy, id, "approved", true, map[string]string{"ci-workflow-edits": "deny", "first-check": "pass"})
		e.state.PR4DecisionID = id
		e.state.PR4HeldPolicyHash = hash // as the old build saved it
		e.sync()
		if err := e.r.runStage(ctx, StagePR4Settled); err != nil {
			t.Fatalf("stageReleaseAndMergePR4: %v\n%s", err, e.out.String())
		}
		e.wantPR4Merged(nil, "Step 11 complete: PR #4 was merged without a release")
		if e.state.PR4HeldPolicyHash != "" {
			t.Errorf("state kept the bogus baseline %q", e.state.PR4HeldPolicyHash)
		}
	})

	t.Run("a held decision still saves the baseline", func(t *testing.T) {
		ctx := testCtx(t)
		policy := pr4Policy(unitAlice, unitCarol)
		hash := engine.HashPolicy(policy)
		id := strings.Repeat("j", 64)
		e := newS321Env(t, ctx, StagePR4Opened, 4, policy)
		e.judge(ctx, policy, id, "held", false, map[string]string{"ci-workflow-edits": "deny", "first-check": "pass"})
		e.sync()
		if err := e.r.runStage(ctx, StagePR4Opened); err != nil {
			t.Fatalf("stageAwaitPR4: %v\n%s", err, e.out.String())
		}
		if e.state.Stage != StagePR4Settled || e.state.PR4HeldPolicyHash != hash {
			t.Errorf("state = %+v, want pr4_settled with held baseline %s", e.state, hash)
		}
	})

	t.Run("a held decision released early still keeps the baseline", func(t *testing.T) {
		ctx := testCtx(t)
		policy := pr4Policy(unitAlice, unitCarol)
		hash := engine.HashPolicy(policy)
		id := strings.Repeat("m", 64)
		e := newS321Env(t, ctx, StagePR4Opened, 4, policy)
		e.judge(ctx, policy, id, "held", false, map[string]string{"ci-workflow-edits": "deny", "first-check": "pass"})
		e.pass(ctx, id, testCredCarol, true)
		e.sync()
		if err := e.r.runStage(ctx, StagePR4Opened); err != nil {
			t.Fatalf("stageAwaitPR4: %v\n%s", err, e.out.String())
		}
		if e.state.Stage != StagePR4Settled || e.state.PR4HeldPolicyHash != hash {
			t.Errorf("state = %+v, want pr4_settled with held baseline %s for an early release", e.state, hash)
		}
	})
}

// S-260-4: one release.recorded signature with a success check run but no
// passing decision.recorded is not a release.
func TestS_321_11_OneSignatureIsNotARelease(t *testing.T) {
	ctx := testCtx(t)
	policy := pr4Policy(unitAlice, unitCarol)
	hash := engine.HashPolicy(policy)
	id := strings.Repeat("k", 64)
	e := newS321Env(t, ctx, StagePR4Settled, 4, policy)
	e.setupHeldPR4(ctx, policy, id)
	e.release(testCredCarol, id)
	e.w.postCheckRun(ctx, e.state.PR4Head, "success", id)
	e.sync()
	e.mergePR4(ctx)
	released, _, err := e.r.mergeReleased(ctx, 4, e.state.PR4Head, hash)
	if err == nil || released {
		t.Fatalf("mergeReleased under the held policy = %v, %v; want an error, the decision never passed", released, err)
	}
	if !strings.Contains(err.Error(), "no release.recorded event appeared") || !strings.Contains(err.Error(), "rules never changed from the policy that held PR #4") {
		t.Errorf("error = %v, want the held-policy no-release failure", err)
	}
	released, _, err = e.r.mergeReleased(ctx, 4, e.state.PR4Head, "")
	if err == nil || released {
		t.Fatalf("mergeReleased without a baseline = %v, %v; want an error, the gate did not approve it", released, err)
	}
	if !strings.Contains(err.Error(), "the gate did not approve it") {
		t.Errorf("error = %v, want the not-approved failure", err)
	}
}

// S-260-3: a resume at pr3_settled still prints the steps 1 to 9 line from
// the gate's current decisions.
func TestS_321_12_Steps9ResumeLine(t *testing.T) {
	starter := starterUnitPolicy()
	aiPolicy := testAIPolicy(starter)
	starterHash, aiHash := engine.HashPolicy(starter), engine.HashPolicy(aiPolicy)
	head1, head2, head3 := strings.Repeat("a", 40), strings.Repeat("b", 40), strings.Repeat("c", 40)
	base := strings.Repeat("d", 40)
	id1, id2, id3, id4 := strings.Repeat("1", 64), strings.Repeat("2", 64), strings.Repeat("3", 64), strings.Repeat("4", 64)
	evs := []apigen.EventRecord{testPolicyVersion(1, starter)}
	seq := int64(2)
	evs = append(evs, apigen.EventRecord{Seq: seq, Type: "release.recorded", Subject: id1, Payload: map[string]any{"action": map[string]any{
		"action": "release", "org": Org, "repo": Repo, "pr": float64(1),
		"head": head1, "base": base, "decision": id1,
	}}})
	seq++
	evs = append(evs, apigen.EventRecord{Seq: seq, Type: "decision.recorded", Subject: id1, Payload: map[string]any{
		"decision_id": id1, "outcome": "held", "passes": true,
	}})
	seq++
	d2, next := testDecisionEvents(seq, 2, head2, base, starterHash, id2, "approved", true, "success",
		map[string]string{"ci-workflow-edits": "pass"})
	evs = append(evs, d2...)
	seq = next
	evs = append(evs, testPolicyVersion(seq, aiPolicy))
	seq++
	d3, next := testDecisionEvents(seq, 3, head3, base, aiHash, id3, "held", false, "failure",
		map[string]string{"ci-workflow-edits": "pass", "first-check": "deny"})
	evs = append(evs, d3...)
	seq = next
	evs = append(evs, testPolicyVersion(seq, starter))
	seq++
	d4, _ := testDecisionEvents(seq, 3, head3, base, starterHash, id4, "approved", true, "success",
		map[string]string{"ci-workflow-edits": "pass"})
	evs = append(evs, d4...)
	app := newRunTestApp(t, evs)
	dir := t.TempDir()
	if err := SaveState(dir, &State{
		V: StateVersion, Stage: StagePR3Settled, Org: Org, Repo: Repo, WorldReady: true,
		BaseSHA: base, RulesetID: 1,
		PolicyHash: aiHash, StarterHash: starterHash,
		PR1: 1, PR1Head: head1, PR1DecisionID: id1, PR1MergeSHA: strings.Repeat("e", 40),
		PR2: 2, PR2Head: head2, PR2DecisionID: id2,
		PR3: 3, PR3Head: head3, PR3DecisionID: id3,
	}); err != nil {
		t.Fatal(err)
	}
	out := runPlayUntil(t, app, dir, "Demo steps 1 to 9 are complete: PR #1 was released and merged; PR #2 was approved; PR #3 was approved.")
	if strings.Contains(out, "held by first-check") {
		t.Errorf("steps 1 to 9 line described PR #3 with its superseded decision:\n%s", out)
	}
}

// Alice releases PR #4: the Step 11 line names alice.
func TestS_321_8_AliceReleasesPR4NamesAlice(t *testing.T) {
	ctx := testCtx(t)
	policy := pr4Policy(unitAlice, unitCarol)
	id := strings.Repeat("f", 64)
	e := newS321Env(t, ctx, StagePR4Settled, 4, policy)
	e.setupHeldPR4(ctx, policy, id)
	e.pass(ctx, id, testCredAlice, true)
	e.sync()
	if err := e.r.runStage(ctx, StagePR4Settled); err != nil {
		t.Fatalf("runStage: %v\n%s", err, e.out.String())
	}
	e.wantPR4Merged(nil)
	line := step11Line(e.out.String())
	if !strings.Contains(line, "alice") || !strings.Contains(line, "released by alice and merged") {
		t.Errorf("Step 11 line = %q, want alice named as the releaser", line)
	}
	if strings.Contains(line, "carol") {
		t.Errorf("Step 11 line = %q, must not name carol when alice released", line)
	}
}

// Two people required, one signature on PR #4, then rules that approve PR #4:
// the merge has no release, and Step 11 and the closing line agree, live and
// on resume.
func TestS_321_13_PR4OneSignatureThenRulesApprove(t *testing.T) {
	policyA := pr4Policy(unitAlice, unitCarol)
	policyA.Release.Required = 2
	policyB := pr4ApproveDespiteDenyPolicy(unitAlice, unitCarol)
	if engine.HashPolicy(policyA) == engine.HashPolicy(policyB) {
		t.Fatal("policy hashes are equal")
	}
	idA, idB := strings.Repeat("a", 64), strings.Repeat("b", 64)

	live := func(t *testing.T) *s321Env {
		t.Helper()
		ctx := testCtx(t)
		e := newS321Env(t, ctx, StagePR4Settled, 4, policyA)
		e.setupHeldPR4(ctx, policyA, idA)
		done := e.start(ctx)
		e.app.waitPRReads(t, 1)
		e.release(testCredCarol, idA) // one of two people; no passing decision.recorded
		e.setPolicy(policyB)
		e.judge(ctx, policyB, idB, "approved", true, map[string]string{"ci-workflow-edits": "pass", "first-check": "pass"})
		if err := <-done; err != nil {
			t.Fatalf("runStage: %v\n%s", err, e.out.String())
		}
		return e
	}

	t.Run("live", func(t *testing.T) {
		e := live(t)
		ctx := testCtx(t)
		e.wantPR4Merged(nil, "Step 11 complete: PR #4 was merged without a release")
		got, err := e.r.closingLine(ctx, true)
		if err != nil {
			t.Fatalf("closingLine: %v", err)
		}
		seg := pr4Segment(got)
		if !strings.HasPrefix(seg, "PR #4 was merged without a release") {
			t.Errorf("closing line PR #4 = %q, want merged without a release", seg)
		}
		if strings.Contains(seg, "released and merged") {
			t.Errorf("closing line PR #4 = %q, claims a release", seg)
		}
		raw, err := os.ReadFile(StatePath(e.dir))
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(raw), `"pr4_merge_released": false`) {
			t.Errorf("state did not save the merge answer false:\n%s", raw)
		}
	})

	t.Run("resume from the saved answer", func(t *testing.T) {
		e := live(t)
		ctx := testCtx(t)
		loaded, err := LoadState(e.dir)
		if err != nil {
			t.Fatal(err)
		}
		if loaded.Stage != StagePR4Merged || loaded.PR4MergeSHA == "" {
			t.Fatalf("state = %+v, want pr4_merged with merge sha", loaded)
		}
		r, _ := newStageRunner(t, ctx, e.dir, e.feed, e.app, e.w, loaded)
		waitFeedEvents(t, e.feed, r.stream, int(e.log.next-1))
		summary, err := r.resumedSummary(ctx)
		if err != nil {
			t.Fatalf("resumedSummary: %v", err)
		}
		seg := pr4Segment(summary)
		if !strings.HasPrefix(seg, "PR #4 was merged without a release") {
			t.Errorf("resumed status PR #4 = %q, want merged without a release", seg)
		}
		if strings.Contains(seg, "released and merged") {
			t.Errorf("resumed status PR #4 = %q, claims a release", seg)
		}
	})

	t.Run("resume from an older state file without the field", func(t *testing.T) {
		head4, base := strings.Repeat("4", 40), strings.Repeat("d", 40)
		evs := []apigen.EventRecord{testPolicyVersion(1, policyA)}
		d1, next := testDecisionEvents(2, 4, head4, base, engine.HashPolicy(policyA), idA, "held", false, "failure",
			map[string]string{"ci-workflow-edits": "deny", "first-check": "pass"})
		evs = append(evs, d1...)
		seq := next
		evs = append(evs, apigen.EventRecord{Seq: seq, Type: "release.recorded", Subject: idA, Payload: map[string]any{"action": map[string]any{
			"action": "release", "org": Org, "repo": Repo, "pr": float64(4), "head": head4, "base": base, "decision": idA,
		}}})
		seq++
		evs = append(evs, testPolicyVersion(seq, policyB))
		seq++
		d2, _ := testDecisionEvents(seq, 4, head4, base, engine.HashPolicy(policyB), idB, "approved", true, "success",
			map[string]string{"ci-workflow-edits": "pass", "first-check": "pass"})
		evs = append(evs, d2...)
		app := newRunTestApp(t, evs)
		dir := t.TempDir()
		if err := SaveState(dir, &State{
			V: StateVersion, Stage: StagePR4Merged, Org: Org, Repo: Repo, WorldReady: true,
			BaseSHA: base, RulesetID: 1,
			PR1: 1, PR2: 2, PR3: 3,
			PR4: 4, PR4Head: head4, PR4DecisionID: idA, PR4MergeSHA: strings.Repeat("e", 40),
		}); err != nil {
			t.Fatal(err)
		}
		out := runPlayThroughTail(t, app, dir)
		line := closingLineText(out)
		seg := pr4Segment(line)
		if !strings.HasPrefix(seg, "PR #4 was merged without a release") {
			t.Errorf("closing line = %q, want PR #4 merged without a release", line)
		}
		if strings.Contains(seg, "released and merged") {
			t.Errorf("closing line = %q, claims a release", line)
		}
	})
}

// One of two signatures on PR #3 is never called released at any call site:
// prPhrase, stageAwaitPR3 and the event tail.
func TestS_321_14_OneSignaturePR3(t *testing.T) {
	starter := starterUnitPolicy()
	aiPolicy := testAIPolicy(starter)
	aiHash := engine.HashPolicy(aiPolicy)
	base := strings.Repeat("d", 40)
	head3 := strings.Repeat("c", 40)
	id3 := strings.Repeat("3", 64)

	t.Run("prPhrase", func(t *testing.T) {
		ctx := testCtx(t)
		feed := newTestFeed(t)
		app := newFakeStageApp(t, feed)
		evs := []apigen.EventRecord{testPolicyVersion(1, aiPolicy)}
		d3, next := testDecisionEvents(2, 3, head3, base, aiHash, id3, "held", false, "failure",
			map[string]string{"ci-workflow-edits": "pass", "first-check": "deny"})
		evs = append(evs, d3...)
		seq := next
		evs = append(evs, apigen.EventRecord{Seq: seq, Type: "release.recorded", Subject: id3, Payload: map[string]any{"action": map[string]any{
			"action": "release", "org": Org, "repo": Repo, "pr": float64(3), "head": head3, "base": base, "decision": id3,
		}}})
		seq++
		feed.add(evs...)
		state := &State{
			V: StateVersion, Stage: StagePR3Settled, Org: Org, Repo: Repo, WorldReady: true,
			BaseSHA: base, RulesetID: 1, PolicyHash: aiHash, StarterHash: engine.HashPolicy(starter),
			PR3: 3, PR3Head: head3, PR3DecisionID: id3,
		}
		r, _ := newStageRunner(t, ctx, t.TempDir(), feed, app, nil, state)
		waitFeedEvents(t, feed, r.stream, len(evs))
		got, err := r.prPhrase(ctx, 3, true)
		if err != nil {
			t.Fatal(err)
		}
		if got != "PR #3 is held by first-check" {
			t.Errorf("prPhrase with one signature = %q, want held by first-check", got)
		}
		// A genuine release still reads released by a person.
		feed.add(
			apigen.EventRecord{Seq: seq, Type: "release.recorded", Subject: id3, Payload: map[string]any{"action": map[string]any{
				"action": "release", "org": Org, "repo": Repo, "pr": float64(3), "head": head3, "base": base, "decision": id3,
			}}},
			apigen.EventRecord{Seq: seq + 1, Type: "decision.recorded", Subject: id3, Payload: map[string]any{"decision_id": id3, "outcome": "held", "passes": true}},
		)
		waitFeedEvents(t, feed, r.stream, len(evs)+2)
		got, err = r.prPhrase(ctx, 3, true)
		if err != nil {
			t.Fatal(err)
		}
		if got != "PR #3 is released by a person" {
			t.Errorf("prPhrase with a released decision = %q, want released by a person", got)
		}
	})

	t.Run("stageAwaitPR3", func(t *testing.T) {
		ctx := testCtx(t)
		w := newStageWorld(t, ctx)
		feed := newTestFeed(t)
		app := newFakeStageApp(t, feed)
		w.pushPR(ctx, 1)
		w.pushPR(ctx, 2)
		h3 := w.pushPR(ctx, 3)
		evs := []apigen.EventRecord{testPolicyVersion(1, aiPolicy)}
		d3, next := testDecisionEvents(2, 3, h3, w.baseSHA, aiHash, id3, "held", false, "failure",
			map[string]string{"ci-workflow-edits": "pass", "first-check": "deny"})
		evs = append(evs, d3...)
		evs = append(evs, apigen.EventRecord{Seq: next, Type: "release.recorded", Subject: id3, Payload: map[string]any{"action": map[string]any{
			"action": "release", "org": Org, "repo": Repo, "pr": float64(3), "head": h3, "base": w.baseSHA, "decision": id3,
		}}})
		feed.add(evs...)
		w.postCheckRun(ctx, h3, "failure", id3)
		state := &State{
			V: StateVersion, Stage: StagePR3Opened, Org: Org, Repo: Repo, WorldReady: true,
			BaseSHA: w.baseSHA, RulesetID: w.rulesetID, PolicyHash: aiHash,
			PR1: 1, PR2: 2, PR3: 3, PR3Head: h3,
		}
		r, out := newStageRunner(t, ctx, t.TempDir(), feed, app, w, state)
		waitFeedEvents(t, feed, r.stream, len(evs))
		if err := r.runStage(ctx, StagePR3Opened); err != nil {
			t.Fatalf("runStage: %v\n%s", err, out.String())
		}
		if state.Stage != StagePR3Settled || state.PR3DecisionID != id3 {
			t.Errorf("state = %+v, want pr3_settled", state)
		}
		if !strings.Contains(out.String(), "Step 9 complete: PR #3 \"Speed up login\" is held by the AI check; nobody releases this one.") {
			t.Errorf("output missing the held step 9 line:\n%s", out.String())
		}
		if strings.Contains(out.String(), "PR #3 was released by a person") {
			t.Errorf("one signature was called a release:\n%s", out.String())
		}
	})

	t.Run("tailEvents", func(t *testing.T) {
		head4 := strings.Repeat("4", 40)
		id4 := strings.Repeat("4", 64)
		evs := []apigen.EventRecord{testPolicyVersion(1, aiPolicy)}
		d3, next := testDecisionEvents(2, 3, head3, base, aiHash, id3, "held", false, "failure",
			map[string]string{"ci-workflow-edits": "pass", "first-check": "deny"})
		evs = append(evs, d3...)
		d4, next := testDecisionEvents(next, 4, head4, base, aiHash, id4, "approved", true, "success",
			map[string]string{"ci-workflow-edits": "pass", "first-check": "pass"})
		evs = append(evs, d4...)
		seq := next
		app := newRunTestApp(t, evs)
		dir := t.TempDir()
		if err := SaveState(dir, &State{
			V: StateVersion, Stage: StagePR4Merged, Org: Org, Repo: Repo, WorldReady: true,
			BaseSHA: base, RulesetID: 1,
			PR1: 1, PR2: 2, PR3: 3, PR3Head: head3, PR3DecisionID: id3,
			PR4: 4, PR4Head: head4, PR4DecisionID: id4, PR4MergeSHA: strings.Repeat("e", 40),
		}); err != nil {
			t.Fatal(err)
		}
		var out syncBuffer
		ctx, cancel := context.WithCancel(testCtx(t))
		done := make(chan error, 1)
		go func() { done <- Run(ctx, testRunOptions(dir, app.srv.URL, &out)) }()
		waitOutput(t, &out, done, "Leave this running to click around")
		app.add(apigen.EventRecord{Seq: seq, Type: "release.recorded", Subject: id3, Payload: map[string]any{"action": map[string]any{
			"action": "release", "org": Org, "repo": Repo, "pr": float64(3), "head": head3, "base": base, "decision": id3,
		}}})
		seq++
		waitOutput(t, &out, done, "event: release recorded for decision")
		app.add(apigen.EventRecord{Seq: seq, Type: "proposal.created", Subject: "prp_new"})
		waitOutput(t, &out, done, "event: proposal created")
		cancel()
		if err := <-done; err != nil {
			t.Fatalf("Run: %v\n%s", err, out.String())
		}
		if strings.Contains(out.String(), "PR #3 was released by a person") {
			t.Errorf("one signature was called a release in the tail:\n%s", out.String())
		}
	})
}

// One of two signatures on PR #1 is never called released: the refused merge
// attempt is not skipped and the phrases stay unreleased, live and on resume.
func TestS_321_15_OneSignaturePR1(t *testing.T) {
	releaseEvent := func(f *pr1Fixture, seq int64) apigen.EventRecord {
		return apigen.EventRecord{Seq: seq, Type: "release.recorded", Subject: f.id, Payload: map[string]any{"action": map[string]any{
			"action": "release", "org": Org, "repo": Repo, "pr": float64(1), "head": f.state.PR1Head, "base": f.w.baseSHA, "decision": f.id,
		}}}
	}

	t.Run("refused merge attempt is not skipped", func(t *testing.T) {
		ctx := testCtx(t)
		f := newPR1Fixture(t, ctx, StagePRSSettled)
		f.feed.add(releaseEvent(f, f.next))
		f.next++
		waitFeedEvents(t, f.feed, f.r.stream, int(f.next-1))
		if err := <-f.start(ctx); err != nil {
			t.Fatalf("runStage: %v\n%s", err, f.out.String())
		}
		if f.state.Stage != StageMergeRefused {
			t.Errorf("stage = %q, want merge_refused", f.state.Stage)
		}
		if got := len(f.w.github.mergeAttempts()); got != 1 {
			t.Errorf("merge attempts = %d, want 1 (the refused attempt must not be skipped)", got)
		}
		if !strings.Contains(f.out.String(), "GitHub refuses (HTTP 405)") {
			t.Errorf("output missing the refused attempt:\n%s", f.out.String())
		}
		if strings.Contains(f.out.String(), "already released before") {
			t.Errorf("one signature skipped the refused attempt:\n%s", f.out.String())
		}
	})

	t.Run("live merge under changed rules is unreleased in Step 7 and the phrases", func(t *testing.T) {
		ctx := testCtx(t)
		idB := strings.Repeat("b", 64)
		f := newPR1Fixture(t, ctx, StagePRSSettled)
		f.state.PR2, f.state.PR3 = 2, 3
		f.feed.add(releaseEvent(f, f.next)) // one signature, no passing decision.recorded
		f.next++
		f.setPolicy(f.changed)
		f.judge(ctx, f.changed, idB, "approved", true)
		waitFeedEvents(t, f.feed, f.r.stream, int(f.next-1))
		if err := <-f.start(ctx); err != nil {
			t.Fatalf("runStage: %v\n%s", err, f.out.String())
		}
		f.wantMerged(t, nil, "Step 7 complete: PR #1 is merged without a release")
		raw, err := os.ReadFile(StatePath(f.r.opts.Stack.Dir))
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(raw), `"pr1_merge_released": false`) {
			t.Errorf("state did not save the merge answer false:\n%s", raw)
		}
		if f.state.PR1MergeReleased == nil || *f.state.PR1MergeReleased {
			t.Error("saved merge answer says PR #1 was released")
		}
		line, err := f.r.steps9CompleteLine(ctx, false)
		if err != nil {
			t.Fatalf("steps9CompleteLine: %v", err)
		}
		if !strings.HasPrefix(line, "Demo steps 1 to 9 are complete: PR #1 was merged without a release;") {
			t.Errorf("steps 1 to 9 line = %q, want PR #1 merged without a release", line)
		}
	})

	// The merged decision has one signature of two on the first decision; the
	// rules that then approved PR #1 merged it, or the second signature did.
	t.Run("older state without the field counts only a released decision", func(t *testing.T) {
		for _, second := range []bool{false, true} {
			ctx := testCtx(t)
			f := newPR1Fixture(t, ctx, StagePR1Merged)
			f.state.PR1DecisionID = f.id
			f.state.PR2, f.state.PR3 = 2, 3
			f.feed.add(releaseEvent(f, f.next))
			f.next++
			want := "merged without a release"
			if second {
				f.pass(ctx, true)
				want = "released and merged"
			} else {
				f.setPolicy(f.changed)
				f.judge(ctx, f.changed, strings.Repeat("b", 64), "approved", true)
			}
			f.state.PR1MergeSHA = f.w.merge(ctx, 1)
			if err := f.r.fillMergeAnswers(ctx); err != nil {
				t.Fatalf("fillMergeAnswers: %v", err)
			}
			if got := f.state.PR1MergeReleased; got == nil || *got != second {
				t.Errorf("merge answer = %v, want %v", got, second)
			}
			line, err := f.r.steps9CompleteLine(ctx, false)
			if err != nil {
				t.Fatalf("steps9CompleteLine: %v", err)
			}
			if !strings.HasPrefix(line, "Demo steps 1 to 9 are complete: PR #1 was "+want+";") {
				t.Errorf("steps 1 to 9 line = %q, want PR #1 %s", line, want)
			}
		}
	})
}

// A genuine two-signature release on PR #4 is still called released, names
// both signers and saves true.
func TestS_321_16_GenuineTwoSignatureReleaseCounts(t *testing.T) {
	ctx := testCtx(t)
	policy := pr4Policy(unitAlice, unitCarol)
	policy.Release.Required = 2
	id := strings.Repeat("n", 64)
	e := newS321Env(t, ctx, StagePR4Settled, 4, policy)
	e.setupHeldPR4(ctx, policy, id)
	e.release(testCredAlice, id)
	e.sync()
	if decisionReleased(e.r.stream.Snapshot(), id) {
		t.Fatal("one of two signatures counted as a release")
	}
	e.release(testCredCarol, id)
	e.recordPass(ctx, id)
	e.sync()
	if !decisionReleased(e.r.stream.Snapshot(), id) {
		t.Fatal("two signatures with the passing decision.recorded were not a release")
	}
	if err := e.r.runStage(ctx, StagePR4Settled); err != nil {
		t.Fatalf("runStage: %v\n%s", err, e.out.String())
	}
	e.wantPR4Merged(nil, "Step 11 complete: PR #4 was released by alice, carol and merged")
	line, err := e.r.closingLine(ctx, true)
	if err != nil {
		t.Fatalf("closingLine: %v", err)
	}
	seg := pr4Segment(line)
	if !strings.HasPrefix(seg, "PR #4 was released and merged") {
		t.Errorf("closing line PR #4 = %q, want released and merged", seg)
	}
	raw, err := os.ReadFile(StatePath(e.dir))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"pr4_merge_released": true`) {
		t.Errorf("state did not save the merge answer true:\n%s", raw)
	}
}

// A passing decision.recorded recorded at or after the release counts even if
// a later decision.recorded does not pass, so a real release is not reported
// missing.
func TestS_321_17_LaterFailingRecordDoesNotHideRelease(t *testing.T) {
	ctx := testCtx(t)
	policy := pr4Policy(unitAlice, unitCarol)
	id := strings.Repeat("p", 64)
	e := newS321Env(t, ctx, StagePR4Settled, 4, policy)
	e.setupHeldPR4(ctx, policy, id)
	e.pass(ctx, id, testCredCarol, true)
	e.log.emit("decision.recorded", id, map[string]any{"decision_id": id, "outcome": "held", "passes": false})
	e.sync()
	e.mergePR4(ctx)
	released, releases, err := e.r.mergeReleased(ctx, 4, e.state.PR4Head, engine.HashPolicy(policy))
	if err != nil || !released || len(releases) == 0 {
		t.Fatalf("mergeReleased = %v, %d releases, %v; want released", released, len(releases), err)
	}
}

// oldState is PR #1's part of a state file saved at stage by the build before
// steps 10 to 12: held by the first decision, merged, and no saved answer.
func (f *pr1Fixture) oldState(t *testing.T, ctx context.Context, stage string) {
	t.Helper()
	f.state.Stage = stage
	f.state.PR1DecisionID = f.id
	f.state.PR1MergeSHA = f.w.merge(ctx, 1)
	f.state.PR2, f.state.PR2Head = 2, f.w.pushPR(ctx, 2)
	if stage == StagePR3Opened || stage == StagePR3Settled {
		f.state.PR3, f.state.PR3Head = 3, f.w.pushPR(ctx, 3)
	}
	if err := SaveState(f.r.opts.Stack.Dir, f.state); err != nil {
		t.Fatal(err)
	}
	if raw := f.savedState(t); strings.Contains(raw, "merge_released") {
		t.Fatalf("older state already has a merge answer:\n%s", raw)
	}
}

func (f *pr1Fixture) savedState(t *testing.T) string {
	t.Helper()
	raw, err := os.ReadFile(StatePath(f.r.opts.Stack.Dir))
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// resume runs mc play from the saved state until it has printed the resumed
// status, and returns its output.
func (f *pr1Fixture) resume(t *testing.T, ctx context.Context) string {
	t.Helper()
	r, out := newStageRunner(t, ctx, f.r.opts.Stack.Dir, f.feed, f.app, f.w, nil)
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- r.runSeeded(runCtx) }()
	waitOutput(t, out, done, "Resuming playground stack")
	cancel()
	<-done // the stage it was in ends with whatever the cancel interrupted
	return out.String()
}

// passOther releases decision id, which is not the first one, and posts its
// success check run.
func (f *pr1Fixture) passOther(ctx context.Context, id string) {
	first := f.id
	f.id = id
	f.pass(ctx, true)
	f.id = first
}

// S-260-3: resuming a playground of the build before steps 10 to 12, which
// saved no merge answer, describes PR #1 by the decision GitHub merged, not by
// the first decision saved, a later one or one the gate posted again.
func TestS_321_18_OlderStateAnswersFromTheMergedDecision(t *testing.T) {
	const released, unreleased = "PR #1 is released and merged", "PR #1 is merged without a release"
	idB := strings.Repeat("b", 64)
	rows := []struct {
		name, want string
		// before runs up to the merge, after between the merge and the resume.
		before, after func(ctx context.Context, f *pr1Fixture)
	}{
		{"a second decision is the one released", released,
			func(ctx context.Context, f *pr1Fixture) {
				f.setPolicy(f.changed)
				f.judge(ctx, f.changed, idB, "held", false)
				f.passOther(ctx, idB)
			}, nil},
		{"A to B to A: A is released, then B's approval is posted again", released,
			func(ctx context.Context, f *pr1Fixture) {
				f.setPolicy(f.changed)
				f.judge(ctx, f.changed, idB, "approved", true)
				f.setPolicy(f.starter)
				f.w.postCheckRun(ctx, f.state.PR1Head, "failure", f.id)
				f.pass(ctx, true)
			},
			func(ctx context.Context, f *pr1Fixture) {
				f.setPolicy(f.changed)
				f.w.postCheckRun(ctx, f.state.PR1Head, "success", idB)
			}},
		{"A to B, B approves, then A is released after the merge", unreleased,
			func(ctx context.Context, f *pr1Fixture) {
				f.setPolicy(f.changed)
				f.judge(ctx, f.changed, idB, "approved", true)
			},
			func(ctx context.Context, f *pr1Fixture) {
				f.setPolicy(f.starter)
				f.w.postCheckRun(ctx, f.state.PR1Head, "failure", f.id)
				f.pass(ctx, true)
			}},
	}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			ctx := testCtx(t)
			f := newPR1Fixture(t, ctx, StagePR1Merged)
			row.before(ctx, f)
			f.oldState(t, ctx, StagePR1Merged)
			f.w.later()
			if row.after != nil {
				row.after(ctx, f)
			}
			f.lagStream()
			if out := f.resume(t, ctx); !strings.Contains(out, row.want+"; mc play will propose") {
				t.Errorf("resumed status does not say %q:\n%s", row.want, out)
			}
			if want := fmt.Sprintf(`"pr1_merge_released": %v`, row.want == released); !strings.Contains(f.savedState(t), want) {
				t.Errorf("state lacks %s:\n%s", want, f.savedState(t))
			}
		})
	}
}

// Every stage such a state file can have gets the answer on its first resume,
// and the next resume does not look again.
func TestS_321_19_OlderStateIsAnsweredOnceAtEveryStage(t *testing.T) {
	idB := strings.Repeat("b", 64)
	for _, stage := range []string{StagePR1Merged, StageAIProposed, StageAIApplied, StagePR3Opened, StagePR3Settled} {
		t.Run(stage, func(t *testing.T) {
			ctx := testCtx(t)
			f := newPR1Fixture(t, ctx, stage)
			f.setPolicy(f.changed)
			f.judge(ctx, f.changed, idB, "held", false)
			f.passOther(ctx, idB)
			f.oldState(t, ctx, stage)
			out := f.resume(t, ctx)
			if stage == StagePR3Settled && !strings.Contains(out, "Demo steps 1 to 9 are complete: PR #1 was released and merged;") {
				t.Errorf("resumed status lacks the released PR #1:\n%s", out)
			}
			if !strings.Contains(f.savedState(t), `"pr1_merge_released": true`) {
				t.Errorf("state did not save the merge answer:\n%s", f.savedState(t))
			}
			r, _ := newStageRunner(t, ctx, f.r.opts.Stack.Dir, f.feed, f.app, f.w, nil)
			var err error
			if r.state, err = LoadState(f.r.opts.Stack.Dir); err != nil {
				t.Fatal(err)
			}
			reads := f.w.github.checkRunReads()
			if err := r.fillMergeAnswers(ctx); err != nil {
				t.Fatal(err)
			}
			if got := f.w.github.checkRunReads(); got != reads {
				t.Errorf("check run reads = %d, want %d: the saved answer was looked up again", got, reads)
			}
		})
	}
}

// The missing answer never excuses a held PR merged without a release: the
// resume stops as the merge itself would have, and saves nothing.
func TestS_321_20_OlderStateWithUnreleasedHeldMergeStops(t *testing.T) {
	idB := strings.Repeat("b", 64)
	for name, pass := range map[string]func(ctx context.Context, f *pr1Fixture){
		"held under the starter policy": func(ctx context.Context, f *pr1Fixture) { f.pass(ctx, false) },
		"held under changed rules, first decision released after the merge": func(ctx context.Context, f *pr1Fixture) {
			f.setPolicy(f.changed)
			f.judge(ctx, f.changed, idB, "held", true)
		},
	} {
		t.Run(name, func(t *testing.T) {
			ctx := testCtx(t)
			f := newPR1Fixture(t, ctx, StagePR1Merged)
			pass(ctx, f)
			f.oldState(t, ctx, StagePR1Merged)
			f.w.later()
			if strings.Contains(name, "after the merge") {
				f.setPolicy(f.starter)
				f.pass(ctx, true)
			}
			r, out := newStageRunner(t, ctx, f.r.opts.Stack.Dir, f.feed, f.app, f.w, nil)
			err := r.runSeeded(ctx)
			if err == nil || !strings.Contains(err.Error(), "merge of PR #1 was accepted but no release.recorded event appeared") {
				t.Fatalf("runSeeded = %v, want a loud no-release failure\n%s", err, out.String())
			}
			if raw := f.savedState(t); strings.Contains(raw, "merge_released") || !strings.Contains(raw, `"stage": "pr1_merged"`) {
				t.Errorf("state changed on a refused answer:\n%s", raw)
			}
			if posts, _ := f.app.snapshot(); len(posts) != 0 {
				t.Errorf("posts = %v, want none", posts)
			}
		})
	}
}

// mc play stopped between the merge and the save: a rule change since then
// posted another decision's success on the merged head, which is not the
// decision GitHub merged.
func TestS_321_21_CheckRunPostedAfterTheMergeIsNotTheMergedOne(t *testing.T) {
	idB := strings.Repeat("b", 64)
	t.Run("PR #1", func(t *testing.T) {
		ctx := testCtx(t)
		f := newPR1Fixture(t, ctx, StageMergeRefused)
		f.setPolicy(f.changed)
		f.judge(ctx, f.changed, idB, "approved", true)
		f.setPolicy(f.starter)
		f.pass(ctx, true)
		f.w.merge(ctx, 1)
		f.w.later()
		f.setPolicy(f.changed)
		f.w.postCheckRun(ctx, f.state.PR1Head, "success", idB)
		f.wantMerged(t, <-f.start(ctx), "Step 7 complete: PR #1 is released and merged")
	})
	t.Run("PR #4", func(t *testing.T) {
		ctx := testCtx(t)
		policy, other := pr4Policy(unitAlice, unitCarol), pr4ApproveDespiteDenyPolicy(unitAlice, unitCarol)
		id := strings.Repeat("a", 64)
		e := newS321Env(t, ctx, StagePR4Settled, 4, policy)
		e.setupHeldPR4(ctx, policy, id)
		e.setPolicy(other)
		e.judge(ctx, other, idB, "approved", true, map[string]string{"ci-workflow-edits": "deny", "first-check": "pass"})
		e.setPolicy(policy)
		e.pass(ctx, id, testCredCarol, true)
		e.mergePR4(ctx)
		e.w.later()
		e.setPolicy(other)
		e.w.postCheckRun(ctx, e.state.PR4Head, "success", idB)
		e.sync()
		e.wantPR4Merged(e.r.runStage(ctx, StagePR4Settled), "Step 11 complete: PR #4 was released by carol and merged")
	})
}

// PR #3 is judged again after later rule changes; releasing that newer
// decision prints the PR #3 line in the event tail, once.
func TestS_321_22_TailNamesAReleaseOfPR3sNewerDecision(t *testing.T) {
	first, newer := testAIPolicy(starterUnitPolicy()), pr4Policy(unitAlice, unitCarol)
	head, base := strings.Repeat("c", 40), strings.Repeat("d", 40)
	id, idNew := strings.Repeat("3", 64), strings.Repeat("5", 64)
	checks := map[string]string{"ci-workflow-edits": "pass", "first-check": "deny"}
	evs := []apigen.EventRecord{testPolicyVersion(1, first)}
	d, next := testDecisionEvents(2, 3, head, base, engine.HashPolicy(first), id, "held", false, "failure", checks)
	evs = append(append(evs, d...), testPolicyVersion(next, newer))
	d, next = testDecisionEvents(next+1, 3, head, base, engine.HashPolicy(newer), idNew, "held", false, "failure", checks)
	app := newRunTestApp(t, append(evs, d...))
	dir := t.TempDir()
	if err := SaveState(dir, &State{
		V: StateVersion, Stage: StagePR4Merged, Org: Org, Repo: Repo, WorldReady: true, BaseSHA: base, RulesetID: 1,
		PR1: 1, PR2: 2, PR3: 3, PR3Head: head, PR3DecisionID: id, PR4: 4,
	}); err != nil {
		t.Fatal(err)
	}
	var out syncBuffer
	ctx, cancel := context.WithCancel(testCtx(t))
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- Run(ctx, testRunOptions(dir, app.srv.URL, &out)) }()
	waitOutput(t, &out, done, "Leave this running to click around")
	rel, _ := releasedEvents(next, 3, head, base, engine.HashPolicy(newer), idNew, nil)
	for i, ev := range rel[len(rel)-3:] {
		ev.Seq = next + int64(i)
		app.add(ev)
	}
	waitOutput(t, &out, done, "event: signer settled "+short(idNew)+" conclusion=success")
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("Run: %v\n%s", err, out.String())
	}
	if n := strings.Count(out.String(), "PR #3 was released by a person; the demo leaves it as it is."); n != 1 {
		t.Errorf("PR #3 release lines = %d, want 1\n%s", n, out.String())
	}
}

// The observer's installation token lasts an hour. When it expires while mc
// play waits for a person, the next check-run read renews it and the run goes
// on, however often that happens.
func TestS_321_23_ExpiredCheckTokenIsRenewed(t *testing.T) {
	t.Run("waiting for carol to release PR #4", func(t *testing.T) {
		ctx := testCtx(t)
		policy := pr4Policy(unitAlice, unitCarol)
		id := strings.Repeat("a", 64)
		e := newS321Env(t, ctx, StagePR4Settled, 4, policy)
		e.r.opts.DecisionTimeout = 5 * time.Second
		e.setupHeldPR4(ctx, policy, id)
		done := e.start(ctx)
		e.app.waitPRReads(t, 1)
		e.w.expireTokens(ctx)
		e.pass(ctx, id, testCredCarol, true)
		e.wantPR4Merged(<-done, "Step 11 complete: PR #4 was released by carol and merged")
		if n := e.w.observerTokens(); n != 2 {
			t.Errorf("observer tokens = %d, want the first and one renewal", n)
		}
		// The renewed token still only reads checks.
		if _, err := e.w.world.Checks.CreatePR(ctx, Org, Repo, "x", storefrontPR(1).Branch, "main"); err == nil || !strings.Contains(err.Error(), "HTTP 403") {
			t.Errorf("open a PR with the renewed token = %v, want HTTP 403", err)
		}
	})

	t.Run("waiting for alice to release PR #1, and once more after it", func(t *testing.T) {
		ctx := testCtx(t)
		f := newPR1Fixture(t, ctx, StageMergeRefused)
		f.r.opts.DecisionTimeout = 5 * time.Second
		done := f.start(ctx)
		f.app.waitPRReads(t, 1)
		f.w.expireTokens(ctx)
		f.pass(ctx, true)
		f.wantMerged(t, <-done, "Step 7 complete: PR #1 is released and merged")

		f.w.expireTokens(ctx)
		if _, err := f.r.newestCheckRun(ctx, f.state.PR1Head, "", time.Time{}); err != nil {
			t.Errorf("check runs after a second expiry: %v", err)
		}
		if n := f.w.observerTokens(); n != 3 {
			t.Errorf("observer tokens = %d, want the first and two renewals", n)
		}
	})
}

// A PR head can have more check runs than GitHub's default page of 30.
func TestS_321_24_NewestCheckRunBeyondTheDefaultPage(t *testing.T) {
	ctx := testCtx(t)
	f := newPR1Fixture(t, ctx, StageMergeRefused)
	for range 30 {
		f.w.postCheckRun(ctx, f.state.PR1Head, "failure", f.id)
	}
	last := strings.Repeat("b", 64)
	f.w.postCheckRun(ctx, f.state.PR1Head, "success", last)
	run, err := f.r.newestCheckRun(ctx, f.state.PR1Head, "", time.Time{})
	if err != nil || run.ExternalIDValue() != last {
		t.Errorf("newest check run = %s, %v; want %s", run.ExternalIDValue(), err, last)
	}
}
