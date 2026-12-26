package proposals_test

import (
	"testing"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/proposals"
)

func TestS_202_9_CheckApproverTable(t *testing.T) {
	const (
		admin    = "per_" + "a0000000000000000000000000000000"
		member   = "per_" + "b0000000000000000000000000000000"
		listed   = "01020304050607080102030405060708"
		unlisted = "11121314151617181112131415161718"
	)
	at := time.Unix(1000, 0).UTC()
	baseVerified := func(mutate func(*proposals.Verified)) proposals.Verified {
		v := proposals.Verified{
			Admins: []string{admin},
			BasePolicy: engine.Policy{
				Release: engine.ReleaseRule{AllowSyncedPasskeys: false},
			},
			Created: facts.ProposalCreated{
				ProposerPersonID: admin, // starter counts like any admin by default
			},
		}
		if mutate != nil {
			mutate(&v)
		}
		return v
	}
	baseCred := func(mutate func(*facts.CredentialEnrolled)) facts.CredentialEnrolled {
		c := facts.CredentialEnrolled{
			CredentialID:   "AQID",
			PersonID:       admin,
			Alg:            facts.AlgES256,
			AAGUID:         listed,
			BackupEligible: false,
			UsableAfter:    0,
		}
		if mutate != nil {
			mutate(&c)
		}
		return c
	}
	cases := []struct {
		name string
		v    proposals.Verified
		cred facts.CredentialEnrolled
		at   time.Time
		want bool
	}{
		{
			name: "admin hardware key allowed",
			v:    baseVerified(nil),
			cred: baseCred(nil),
			at:   at,
			want: true,
		},
		{
			name: "starter counts with allow_initiators off",
			v:    baseVerified(func(v *proposals.Verified) { v.BasePolicy.Release.AllowInitiators = false }),
			cred: baseCred(nil),
			at:   at,
			want: true,
		},
		{
			name: "non-admin refused",
			v:    baseVerified(nil),
			cred: baseCred(func(c *facts.CredentialEnrolled) { c.PersonID = member }),
			at:   at,
			want: false,
		},
		{
			name: "synced passkey refused by policy",
			v:    baseVerified(nil),
			cred: baseCred(func(c *facts.CredentialEnrolled) { c.BackupEligible = true }),
			at:   at,
			want: false,
		},
		{
			name: "synced passkey allowed by policy",
			v:    baseVerified(func(v *proposals.Verified) { v.BasePolicy.Release.AllowSyncedPasskeys = true }),
			cred: baseCred(func(c *facts.CredentialEnrolled) { c.BackupEligible = true }),
			at:   at,
			want: true,
		},
		{
			name: "empty AAGUID allowlist allows any model",
			v:    baseVerified(func(v *proposals.Verified) { v.BasePolicy.Release.AAGUIDs = nil }),
			cred: baseCred(func(c *facts.CredentialEnrolled) { c.AAGUID = unlisted }),
			at:   at,
			want: true,
		},
		{
			name: "listed AAGUID allowed",
			v:    baseVerified(func(v *proposals.Verified) { v.BasePolicy.Release.AAGUIDs = []string{listed} }),
			cred: baseCred(nil),
			at:   at,
			want: true,
		},
		{
			name: "unlisted AAGUID refused",
			v:    baseVerified(func(v *proposals.Verified) { v.BasePolicy.Release.AAGUIDs = []string{listed} }),
			cred: baseCred(func(c *facts.CredentialEnrolled) { c.AAGUID = unlisted }),
			at:   at,
			want: false,
		},
		{
			name: "usable_after one second after approval refused",
			v:    baseVerified(nil),
			cred: baseCred(func(c *facts.CredentialEnrolled) { c.UsableAfter = at.Unix() + 1 }),
			at:   at,
			want: false,
		},
		{
			name: "usable_after equal to approval time allowed",
			v:    baseVerified(nil),
			cred: baseCred(func(c *facts.CredentialEnrolled) { c.UsableAfter = at.Unix() }),
			at:   at,
			want: true,
		},
		{
			name: "usable_after before approval time allowed",
			v:    baseVerified(nil),
			cred: baseCred(func(c *facts.CredentialEnrolled) { c.UsableAfter = at.Unix() - 1 }),
			at:   at,
			want: true,
		},
		{
			name: "subsecond approval time uses unix seconds boundary",
			v:    baseVerified(nil),
			cred: baseCred(func(c *facts.CredentialEnrolled) { c.UsableAfter = 1000 }),
			at:   time.Unix(999, 999_999_999).UTC(),
			want: false,
		},
		{
			name: "subsecond approval time at boundary allowed",
			v:    baseVerified(nil),
			cred: baseCred(func(c *facts.CredentialEnrolled) { c.UsableAfter = 1000 }),
			at:   time.Unix(1000, 500_000_000).UTC(),
			want: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := proposals.CheckApprover(tc.v, tc.cred, tc.at)
			if tc.want && err != nil {
				t.Errorf("CheckApprover = %v, want nil", err)
			}
			if !tc.want && err == nil {
				t.Errorf("CheckApprover = nil, want error")
			}
		})
	}
}
