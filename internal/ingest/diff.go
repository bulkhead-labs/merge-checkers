package ingest

import (
	"context"
	"errors"
	"regexp"

	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	gh "github.com/bulkhead-labs/merge-checkers/internal/github"
)

var (
	binaryDiffMarker = regexp.MustCompile(`(?m)^Binary files .* differ$`)
	gitBinaryMarker  = regexp.MustCompile(`(?m)^GIT binary patch$`)
)

func hasBinaryDiffMarker(data []byte) bool {
	if len(data) == 0 {
		return false
	}
	return gitBinaryMarker.Match(data) || binaryDiffMarker.Match(data)
}

func isUnavailableCompare(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, gh.ErrResponseTooLarge) || errors.Is(err, gh.ErrDiffTooLarge) {
		return true
	}
	var se *gh.StatusError
	if errors.As(err, &se) && (se.Status == 404 || se.Status == 422) {
		return true
	}
	return false
}

func isRetryableAPIError(err error) bool {
	if err == nil {
		return false
	}
	var rl *gh.RateLimitError
	if errors.As(err, &rl) {
		return true
	}
	var se *gh.StatusError
	if errors.As(err, &se) && se.Status >= 500 {
		return true
	}
	if errors.Is(err, gh.ErrResponseTooLarge) {
		return false
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	return false
}

func (b *Builder) fetchDiff(ctx context.Context, ic *gh.InstallationClient, owner, name, base, head string) (state string, data []byte, reason string, err error) {
	res, descErr := ic.CompareDiff(ctx, owner, name, base, head)
	b.observe(owner, res.Rate)
	if descErr != nil {
		if isRetryableAPIError(descErr) {
			return "", nil, "", descErr
		}
		if errors.Is(descErr, gh.ErrDiffTooLarge) || errors.Is(descErr, gh.ErrResponseTooLarge) {
			return DiffStateTooLarge, nil, facts.ReasonDiffTooLarge, nil
		}
		return DiffStateUnavailable, nil, facts.ReasonDiffUnavailable, nil
	}
	if int64(len(res.Data)) > b.Limits.MaxDiffBytes {
		return DiffStateTooLarge, nil, facts.ReasonDiffTooLarge, nil
	}
	if hasBinaryDiffMarker(res.Data) {
		return DiffStateBinary, res.Data, facts.ReasonBinary, nil
	}
	return DiffStateOK, res.Data, "", nil
}
