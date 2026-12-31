package engine

import (
	"crypto/sha256"

	"github.com/bulkhead-labs/merge-checkers/internal/jcs"
)

// ActionProposalReject is the action constant of a signed proposal rejection.
const ActionProposalReject = "proposal.reject"

// RejectAction is exactly what rejecting a proposal signs. Its action constant
// and field set differ from every other signed action, so a signature over one
// can never be read as another: a reject is never an approval, or the reverse.
// ProposalDigest is the digest of the rejected ProposalAction, so the
// signature covers the exact change.
type RejectAction struct {
	Action         string `json:"action"`
	Org            string `json:"org"`
	ProposalID     string `json:"proposal_id"`
	ProposalDigest string `json:"proposal_digest"`
	Nonce          string `json:"nonce"`
	Expires        int64  `json:"expires"`
}

// Digest returns sha256(JCS(a)): the WebAuthn challenge. It fails closed like
// ProposalAction.Digest.
func (a RejectAction) Digest() ([32]byte, error) {
	b, err := jcs.Marshal(a)
	if err != nil {
		return [32]byte{}, err
	}
	return sha256.Sum256(b), nil
}
