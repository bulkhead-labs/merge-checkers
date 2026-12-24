package api_test

import (
	"context"
	"testing"

	"github.com/bulkhead-labs/merge-checkers/internal/doctor"
	gh "github.com/bulkhead-labs/merge-checkers/internal/github"
)

type unreachableDoctorTokens struct{}

func (unreachableDoctorTokens) MintDoctorToken(context.Context, string) (doctor.Token, error) {
	return doctor.Token{}, &doctor.TokenError{Kind: doctor.TokenUnavailable, Detail: "signer is unavailable"}
}

// newTestDoctorDeps returns a non-nil GitHub read client pointed at an
// unreachable loopback address and a doctor token source that reports the
// signer unavailable, so org-only runDoctor calls complete without network.
func newTestDoctorDeps(t *testing.T) (*gh.Client, doctor.TokenSource) {
	t.Helper()
	client, err := gh.New("http://127.0.0.1:1", nil)
	if err != nil {
		t.Fatalf("gh.New: %v", err)
	}
	return client, unreachableDoctorTokens{}
}
