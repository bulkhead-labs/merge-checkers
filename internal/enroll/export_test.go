package enroll

import (
	"context"

	"github.com/jackc/pgx/v5"

	"github.com/bulkhead-labs/merge-checkers/internal/facts"
)

// RegisterInTx runs the shared registration steps in a transaction the test
// owns: it verifies the registration as FinishEnroll does, then calls
// enrollKeyTx.
func (s *Service) RegisterInTx(ctx context.Context, tx pgx.Tx, org, personID, login string, challenge []byte, in RegisterInput) (usableAfter int64, first bool, err error) {
	rp, err := loadRP(ctx, tx, org)
	if err != nil {
		return 0, false, err
	}
	credID, err := facts.DecodeCanonicalBase64URL(in.CredentialID, 1, 1023)
	if err != nil {
		return 0, false, err
	}
	verified, err := verifyRegistration(rp, personID, login, challenge, credID, in)
	if err != nil {
		return 0, false, err
	}
	at := s.clock()
	return s.enrollKeyTx(ctx, tx, newFullLog(at), at, org, personID, in.CredentialID, verified)
}
