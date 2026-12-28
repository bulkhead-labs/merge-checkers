package play

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
)

// Carol status keys, one per row of the status table in the #321 plan.
const (
	carolStatusNotOnGate           = "not_on_gate"
	carolStatusLinkOpen            = "link_open"
	carolStatusNoOpenLink          = "no_open_link"
	carolStatusNoActiveKey         = "no_active_key"
	carolStatusNoActiveKeyLinkOpen = "no_active_key_link_open"
	carolStatusKeyWaiting          = "key_waiting"
	carolStatusKeyRefused          = "key_refused"
	carolStatusNotOnList           = "not_on_list"
	carolStatusReady               = "ready"
)

// carolState is Carol's standing on the gate as the read API reports it. A
// key's start time and an invite's expiry make no event, so callers ask again
// after every event or every wakeFallback.
type carolState struct {
	key        string
	line       string
	ready      bool
	policyHash string
	policySeq  int64
}

// stageAwaitCarol waits for alice to add carol, carol to enroll a key that the
// release rules accept and that is usable, and alice to allow carol to
// release. It prints one line each time Carol's status changes and never on a
// timer. When Carol is ready it waits for the stream to reach the policy's
// sequence and saves the policy hash as carol_ready.
func (r *runner) stageAwaitCarol(ctx context.Context) error {
	r.setStep("wait for carol")
	ticker := time.NewTicker(pollInterval)
	defer ticker.Stop()
	lastShown := ""
	seenSeq, asked := int64(-1), time.Time{}
	for {
		if err := r.stream.Err(); err != nil {
			return markReadTokenError(fmt.Errorf("event stream error: %w", err))
		}
		if last := r.lastSeq(); last != seenSeq || time.Since(asked) >= wakeFallback {
			seenSeq, asked = last, time.Now()
			st, err := r.carolStatus(ctx)
			if err != nil {
				return err
			}
			if st.ready {
				if err := r.waitStreamThrough(ctx, st.policySeq); err != nil {
					return err
				}
				r.state.PolicyHash = st.policyHash
				r.state.Stage = StageCarolReady
				if err := r.saveState(); err != nil {
					return err
				}
				r.n.Line("%s", st.line)
				return nil
			}
			if st.key != lastShown {
				lastShown = st.key
				r.n.Line("%s", st.line)
			}
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}

// carolStatus asks the gate's read API about Carol: people, then keys, then
// policy. Carol is ready when she is linked as carol, has an active key that
// the release rules accept and whose usable_after has passed, and her person
// id is in release.approvers. Keys are matched by person id, so alice's key
// never counts for carol.
func (r *runner) carolStatus(ctx context.Context) (carolState, error) {
	var people apigen.PersonList
	if err := r.getJSONInto(ctx, "/v1/people", &people); err != nil {
		return carolState{}, err
	}
	var keys apigen.KeyList
	if err := r.getJSONInto(ctx, "/v1/keys", &keys); err != nil {
		return carolState{}, err
	}
	var policy apigen.PolicyView
	if err := r.getJSONInto(ctx, "/v1/policy", &policy); err != nil {
		return carolState{}, err
	}
	st := carolState{policyHash: policy.PolicyHash, policySeq: policy.PolicySeq}

	var carol *apigen.PersonEntry
	for i := range people.Items {
		p := &people.Items[i]
		if !strings.EqualFold(p.GithubLogin, SecondReviewerLogin) {
			continue
		}
		if carol == nil || p.LinkStatus == apigen.Linked {
			carol = p
		}
	}
	if carol == nil {
		st.key = carolStatusNotOnGate
		st.line = "Step 10: carol is not on the gate yet. Next: alice adds carol in People, signs, and gives her the invite link."
		return st, nil
	}
	if carol.LinkStatus != apigen.Linked {
		if carol.OpenInviteExpiresAt != nil {
			st.key = carolStatusLinkOpen
			st.line = "Step 10: carol is on the gate with an open invite link. Next: carol opens the link in a second browser profile, picks carol and creates her key."
		} else {
			st.key = carolStatusNoOpenLink
			st.line = "Step 10: carol has no open invite link. Next: alice makes a new invite link in People."
		}
		return st, nil
	}

	var active []apigen.CredentialSummary
	for _, k := range keys.Items {
		if k.Person.PersonId == carol.PersonId && k.Status == apigen.Active {
			active = append(active, k)
		}
	}
	if len(active) == 0 {
		st.key = carolStatusNoActiveKey
		if carol.OpenInviteExpiresAt != nil {
			st.key = carolStatusNoActiveKeyLinkOpen
			st.line = "Step 10: carol has no active key and an open invite link. Next: carol opens the link in a second browser profile, picks carol and creates her key."
			return st, nil
		}
		st.line = "Step 10: carol has no active key. Next: alice makes a new invite link in People."
		return st, nil
	}

	rule := policy.Policy.Release
	var allowedAAGUIDs map[string]bool
	if rule.Aaguids != nil && len(*rule.Aaguids) > 0 {
		allowedAAGUIDs = make(map[string]bool, len(*rule.Aaguids))
		for _, a := range *rule.Aaguids {
			allowedAAGUIDs[a] = true
		}
	}
	now := time.Now()
	var accepted []apigen.CredentialSummary
	var earliest time.Time
	for _, k := range active {
		if k.BackupEligible && !rule.AllowSyncedPasskeys {
			continue
		}
		if allowedAAGUIDs != nil && !allowedAAGUIDs[k.Aaguid] {
			continue
		}
		accepted = append(accepted, k)
	}
	if len(accepted) == 0 {
		st.key = carolStatusKeyRefused
		st.line = "Step 10: the release rules refuse carol's key type, so she needs another key or the rules must change."
		return st, nil
	}
	usable := false
	for _, k := range accepted {
		if !k.UsableAfter.After(now) {
			usable = true
			break
		}
		if earliest.IsZero() || k.UsableAfter.Before(earliest) {
			earliest = k.UsableAfter
		}
	}
	if !usable {
		at := earliest.UTC()
		st.key = carolStatusKeyWaiting + "@" + at.Format(time.RFC3339)
		st.line = fmt.Sprintf("Step 10: carol's key starts working at %s; Allow to release appears then.", at.Format(time.RFC3339))
		return st, nil
	}

	onList := false
	for _, id := range rule.Approvers {
		if id == carol.PersonId {
			onList = true
			break
		}
	}
	if !onList {
		st.key = carolStatusNotOnList
		st.line = "Step 10 complete: carol has a key, but she is not on the release list. Next: alice clicks Allow to release in People and signs."
		return st, nil
	}
	st.key = carolStatusReady
	st.ready = true
	st.line = "Step 10 complete: carol can release. Next: bob opens PR #4."
	return st, nil
}
