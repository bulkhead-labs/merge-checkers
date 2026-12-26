package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"github.com/jackc/pgx/v5"

	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
	"github.com/bulkhead-labs/merge-checkers/internal/authz"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
)

// policyDocument converts the verified engine.Policy to the generated API
// schema through its canonical JSON shape, so field names, omitted optional
// fields and nullable values stay identical to the stored policy. Unknown
// fields fail closed instead of being silently dropped.
func policyDocument(policy engine.Policy) (apigen.PolicyDocument, error) {
	raw, err := json.Marshal(policy)
	if err != nil {
		return apigen.PolicyDocument{}, fmt.Errorf("api: marshal policy: %w", err)
	}
	var doc apigen.PolicyDocument
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&doc); err != nil {
		return apigen.PolicyDocument{}, fmt.Errorf("api: decode policy document: %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		if err == nil {
			return apigen.PolicyDocument{}, errors.New("api: trailing policy document value")
		}
		return apigen.PolicyDocument{}, fmt.Errorf("api: decode policy document trailer: %w", err)
	}
	return doc, nil
}

// GetPolicy returns the org's latest verified policy, its content hash and
// the policy.version event seq. The principal is revalidated and the fact is
// loaded and verified inside one REPEATABLE READ, READ ONLY transaction; any
// missing policy is ErrNotFound and any tampered or mismatched fact fails
// closed with ErrChainInvalid.
func (s *Service) GetPolicy(ctx context.Context, p Principal) (apigen.PolicyView, error) {
	if err := authorize(p, authz.PermissionGateRead); err != nil {
		return apigen.PolicyView{}, err
	}
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return apigen.PolicyView{}, fmt.Errorf("api: begin policy read: %w", err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	if err := s.requirePermission(ctx, tx, p, authz.PermissionGateRead); err != nil {
		return apigen.PolicyView{}, err
	}
	policy, hash, seq, err := facts.LatestPolicyWithSeq(ctx, tx, p.Org)
	if err != nil {
		if errors.Is(err, facts.ErrNotFound) {
			return apigen.PolicyView{}, ErrNotFound
		}
		if errors.Is(err, facts.ErrInvalid) {
			return apigen.PolicyView{}, ErrChainInvalid
		}
		return apigen.PolicyView{}, fmt.Errorf("api: load policy: %w", err)
	}
	doc, err := policyDocument(policy)
	if err != nil {
		return apigen.PolicyView{}, ErrChainInvalid
	}
	return apigen.PolicyView{
		Policy:     doc,
		PolicyHash: hash,
		PolicySeq:  seq,
	}, nil
}
