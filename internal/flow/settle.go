package flow

import (
	"context"
	"errors"

	"github.com/riverqueue/river"
)

// SettleWorker is the River worker for settle. It sends only the eight
// identifiers from SettleArgs (never the passes discriminator) to the signer.
type SettleWorker struct {
	river.WorkerDefaults[SettleArgs]
	Svc *Service
}

// Work calls the signer. A terminal answer (200, 400 invalid_request, 404,
// 409) returns nil; a network or 5xx failure returns the error so River
// retries up to the job's MaxAttempts, after which the check stays missing and
// the merge blocked.
func (w *SettleWorker) Work(ctx context.Context, job *river.Job[SettleArgs]) error {
	if w == nil || w.Svc == nil {
		return errors.New("flow: settle worker service is required")
	}
	if w.Svc.settler == nil {
		return errors.New("flow: settle: signer settler is not configured")
	}
	return w.Svc.settler.Settle(ctx, job.Args.Target())
}
