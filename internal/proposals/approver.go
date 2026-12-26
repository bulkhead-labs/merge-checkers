package proposals

import (
	"errors"
	"slices"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/facts"
)

// CheckApprover reports whether enrolled may approve v at time at. It covers
// the four rules shared by live proposal approval and stored-approval
// verification: effective admin membership, synced-passkey policy, AAGUID
// allowlist and the key's usable time. The person who started the proposal
// counts like any other effective admin; governance.admin_quorum decides how
// many distinct people are needed. Revocation, user verification and the
// signature check stay with the callers. Pure: no database, clock or current
// policy.
func CheckApprover(v Verified, enrolled facts.CredentialEnrolled, at time.Time) error {
	if !slices.Contains(v.Admins, enrolled.PersonID) {
		return errors.New("approval person is not an effective admin")
	}
	if enrolled.BackupEligible && !v.BasePolicy.Release.AllowSyncedPasskeys {
		return errors.New("approval uses a synced passkey not allowed by policy")
	}
	if len(v.BasePolicy.Release.AAGUIDs) > 0 && !slices.Contains(v.BasePolicy.Release.AAGUIDs, enrolled.AAGUID) {
		return errors.New("approval AAGUID is not allowed by policy")
	}
	if enrolled.UsableAfter > at.Unix() {
		return errors.New("approval credential is not usable yet")
	}
	return nil
}
