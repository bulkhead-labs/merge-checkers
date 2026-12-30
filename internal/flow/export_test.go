package flow

import (
	"context"

	"github.com/jackc/pgx/v5"
)

// DeniedPRsWithWork returns the denied PRs of the first page that the recovery
// sweep would look at.
func (s *Service) DeniedPRsWithWork(ctx context.Context) ([]string, error) {
	rows, err := s.pool.Query(ctx, listDeniedPRsSQL, "", "", sweepBatchSize)
	if err != nil {
		return nil, err
	}
	all, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (r denySweepRow, err error) {
		return r, row.Scan(&r.Org, &r.Subject, &r.Work)
	})
	var out []string
	for _, r := range all {
		if r.Work {
			out = append(out, r.Subject)
		}
	}
	return out, err
}
