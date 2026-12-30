package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"

	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
	"github.com/bulkhead-labs/merge-checkers/internal/authz"
	"github.com/bulkhead-labs/merge-checkers/internal/blob"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/llmcheck"
	"github.com/bulkhead-labs/merge-checkers/internal/prinput"
	"github.com/bulkhead-labs/merge-checkers/internal/store/queries"
)

// Display caps for getPRContent and the listPRs title (MaxPRListTitle). They
// bound attacker-controlled text while keeping the full verified diff
// (ingest's 1 MiB cap) usable for review.
const (
	MaxPRTitleBytes    = 64 << 10
	MaxPRListTitle     = 1 << 10
	MaxPRBodyBytes     = 64 << 10
	MaxPRDiffBytes     = 1 << 20
	MaxPRRunOutput     = 64 << 10
	MaxPRRunFindings   = 200
	replacementRuneStr = "\uFFFD"
)

func sanitizeUTF8(s string) string {
	return strings.ToValidUTF8(s, replacementRuneStr)
}

// sanitizeAndCapUTF8 replaces invalid UTF-8 with U+FFFD and truncates to at
// most max bytes on a UTF-8 boundary.
func sanitizeAndCapUTF8(s string, max int) (string, bool) {
	clean := sanitizeUTF8(s)
	if len(clean) <= max {
		return clean, false
	}
	cut := max
	for cut > 0 && !utf8.RuneStart(clean[cut]) {
		cut--
	}
	return clean[:cut], true
}

// llmOutcomeMatches reports whether an llm-run-output-v1 outcome equals the
// recorded run outcome's JSON name ("pass", "deny", "grey" or "error").
func llmOutcomeMatches(recordOutcome string, runOutcome engine.VerdictKind) bool {
	raw, err := json.Marshal(runOutcome)
	if err != nil {
		return false
	}
	return recordOutcome == strings.Trim(string(raw), `"`)
}

func (s *Service) verifiedBlob(ctx context.Context, org, hexDigest string) ([]byte, error) {
	if !facts.ValidLowerHex(hexDigest, 64) {
		return nil, ErrChainInvalid
	}
	d, err := blob.ParseDigest(hexDigest)
	if err != nil {
		return nil, ErrChainInvalid
	}
	if s.blobs == nil {
		return nil, ErrInternal
	}
	data, err := s.blobs.Get(ctx, org, d)
	if err != nil {
		if errors.Is(err, blob.ErrNotFound) || errors.Is(err, blob.ErrDigestMismatch) || errors.Is(err, blob.ErrTooLarge) {
			return nil, ErrChainInvalid
		}
		return nil, fmt.Errorf("api: load blob %s: %w", hexDigest, err)
	}
	return data, nil
}

// loadPRManifest loads and strictly decodes the manifest blob a verified
// pr.input names and checks it against that fact. A missing, altered,
// undecodable or mismatched manifest is ErrChainInvalid.
func (s *Service) loadPRManifest(ctx context.Context, org string, input facts.PRInput) (prinput.Manifest, error) {
	raw, err := s.verifiedBlob(ctx, org, input.InputHash)
	if err != nil {
		return prinput.Manifest{}, err
	}
	manifest, err := prinput.DecodeManifest(raw)
	if err != nil {
		return prinput.Manifest{}, ErrChainInvalid
	}
	if manifest.V != prinput.ManifestV ||
		manifest.Repo != input.Repo || manifest.PR != input.PR ||
		manifest.Head != input.Head || manifest.Base != input.Base ||
		manifest.Complete != input.Complete || manifest.Readable != input.Readable ||
		!slices.Equal(manifest.Reasons, input.Reasons) {
		return prinput.Manifest{}, ErrChainInvalid
	}
	return manifest, nil
}

// loadPRText loads and strictly decodes a verified manifest's title and body
// blob. The text is untrusted and not yet sanitized or capped.
func (s *Service) loadPRText(ctx context.Context, org string, manifest prinput.Manifest) (prinput.PRText, error) {
	raw, err := s.verifiedBlob(ctx, org, manifest.Text.Blob)
	if err != nil {
		return prinput.PRText{}, err
	}
	text, err := prinput.DecodeText(raw)
	if err != nil {
		return prinput.PRText{}, ErrChainInvalid
	}
	return text, nil
}

// GetPRContent returns the latest verified PR input's untrusted title/body,
// diff and the latest decision's check run output, decoded findings and AI
// check summary. Every fact and blob is verified and digest-checked inside one
// REPEATABLE READ, READ ONLY transaction; any mismatch fails closed with
// ErrChainInvalid. Missing PR input is ErrNotFound.
func (s *Service) GetPRContent(ctx context.Context, p Principal, params GetPRParams) (apigen.PRContent, error) {
	if err := authorize(p, authz.PermissionCodeRead); err != nil {
		return apigen.PRContent{}, err
	}
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return apigen.PRContent{}, fmt.Errorf("api: begin pr content read: %w", err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	q := queries.New(tx)
	if err := s.requirePermission(ctx, tx, p, authz.PermissionCodeRead); err != nil {
		return apigen.PRContent{}, err
	}
	if params.Number < 1 || !ownerPattern.MatchString(params.Owner) || !repoPattern.MatchString(params.Repo) {
		return apigen.PRContent{}, ErrInvalidParameter
	}
	if !strings.EqualFold(params.Owner, p.Org) {
		return apigen.PRContent{}, ErrNotFound
	}

	latestDecision, err := q.GetLatestDecisionForPR(ctx, queries.GetLatestDecisionForPRParams{
		OrgID:   p.Org,
		Column2: params.Repo,
		Column3: params.Number,
	})
	hasDecision := false
	canonicalRepo := ""
	var opened facts.DecisionOpened
	switch {
	case err == nil:
		hasDecision = true
		canonicalRepo = latestDecision.Repo
	case errors.Is(err, pgx.ErrNoRows):
	default:
		return apigen.PRContent{}, fmt.Errorf("api: get latest decision for pr: %w", err)
	}

	if hasDecision {
		if latestDecision.OrgID != p.Org || latestDecision.Pr != params.Number ||
			latestDecision.Repo == "" || !strings.EqualFold(latestDecision.Repo, params.Repo) {
			return apigen.PRContent{}, ErrChainInvalid
		}
		key := engine.Key{
			Org:        p.Org,
			Repo:       latestDecision.Repo,
			Head:       latestDecision.HeadSha,
			Base:       latestDecision.BaseSha,
			BaseRef:    latestDecision.BaseRef,
			PolicyHash: latestDecision.PolicyHash,
		}
		if engine.DecisionID(key) != latestDecision.DecisionID {
			return apigen.PRContent{}, ErrChainInvalid
		}
		opened, err = facts.DecisionOpenedAt(ctx, tx, p.Org, latestDecision.OpenedSeq, latestDecision.DecisionID)
		if err != nil {
			if errors.Is(err, facts.ErrInvalid) || errors.Is(err, pgx.ErrNoRows) {
				return apigen.PRContent{}, ErrChainInvalid
			}
			return apigen.PRContent{}, fmt.Errorf("api: verify decision.opened: %w", err)
		}
		if opened.DecisionID != latestDecision.DecisionID ||
			opened.Key.Org != key.Org || opened.Key.Repo != key.Repo ||
			opened.Key.Head != key.Head || opened.Key.Base != key.Base ||
			opened.Key.BaseRef != key.BaseRef ||
			opened.Key.PolicyHash != key.PolicyHash ||
			opened.PR != latestDecision.Pr || opened.SnapshotSeq != latestDecision.SnapshotSeq ||
			opened.InputHash != latestDecision.InputHash {
			return apigen.PRContent{}, ErrChainInvalid
		}
	} else {
		snap, _, err := facts.LatestSnapshotFoldWithSeq(ctx, tx, p.Org, params.Repo, params.Number)
		switch {
		case err == nil:
			if snap.Repo == "" || snap.PR != params.Number || !strings.EqualFold(snap.Repo, params.Repo) {
				return apigen.PRContent{}, ErrChainInvalid
			}
			canonicalRepo = snap.Repo
		case errors.Is(err, facts.ErrNotFound):
			return apigen.PRContent{}, ErrNotFound
		case errors.Is(err, facts.ErrInvalid):
			return apigen.PRContent{}, ErrChainInvalid
		default:
			return apigen.PRContent{}, fmt.Errorf("api: load latest snapshot: %w", err)
		}
	}

	input, err := facts.LatestInput(ctx, tx, p.Org, canonicalRepo, params.Number)
	switch {
	case err == nil:
	case errors.Is(err, facts.ErrNotFound):
		return apigen.PRContent{}, ErrNotFound
	case errors.Is(err, facts.ErrInvalid):
		return apigen.PRContent{}, ErrChainInvalid
	default:
		return apigen.PRContent{}, fmt.Errorf("api: load latest pr.input: %w", err)
	}

	manifest, err := s.loadPRManifest(ctx, p.Org, input)
	if err != nil {
		return apigen.PRContent{}, err
	}
	text, err := s.loadPRText(ctx, p.Org, manifest)
	if err != nil {
		return apigen.PRContent{}, err
	}
	title, titleTruncated := sanitizeAndCapUTF8(text.Title, MaxPRTitleBytes)
	body, bodyTruncated := sanitizeAndCapUTF8(text.Body, MaxPRBodyBytes)

	diff := apigen.PRContentDiff{}
	switch manifest.Diff.State {
	case prinput.DiffStateOK, prinput.DiffStateBinary:
		if manifest.Diff.Blob == nil {
			return apigen.PRContent{}, ErrChainInvalid
		}
		diffRaw, err := s.verifiedBlob(ctx, p.Org, *manifest.Diff.Blob)
		if err != nil {
			return apigen.PRContent{}, err
		}
		if int64(len(diffRaw)) != manifest.Diff.Bytes {
			return apigen.PRContent{}, ErrChainInvalid
		}
		diffText, truncated := sanitizeAndCapUTF8(string(diffRaw), MaxPRDiffBytes)
		diff.Text = diffText
		diff.Truncated = truncated
		if manifest.Diff.State == prinput.DiffStateBinary {
			diff.State = apigen.Binary
		} else {
			diff.State = apigen.Ok
		}
	case prinput.DiffStateTooLarge:
		diff.State = apigen.TooLarge
	case prinput.DiffStateUnavailable:
		diff.State = apigen.Unavailable
	default:
		return apigen.PRContent{}, ErrChainInvalid
	}
	if manifest.Diff.State != prinput.DiffStateOK && manifest.Diff.State != prinput.DiffStateBinary {
		diff.Text = ""
		diff.Truncated = false
	}

	runs := make([]apigen.PRContentRun, 0)
	if hasDecision {
		runFacts, err := facts.RunsForDecision(ctx, tx, p.Org, latestDecision.DecisionID)
		if err != nil {
			if errors.Is(err, facts.ErrInvalid) {
				return apigen.PRContent{}, ErrChainInvalid
			}
			return apigen.PRContent{}, fmt.Errorf("api: load run.recorded facts: %w", err)
		}
		sort.Slice(runFacts, func(i, j int) bool {
			return runFacts[i].Check < runFacts[j].Check
		})
		seenChecks := make(map[string]bool, len(runFacts))
		seenRuns := make(map[string]bool, len(runFacts))
		for _, rf := range runFacts {
			if rf.Decision != latestDecision.DecisionID || rf.InputHash != latestDecision.InputHash ||
				seenChecks[rf.Check] || seenRuns[rf.Run] || !slices.Contains(opened.Checks, rf.Check) {
				return apigen.PRContent{}, ErrChainInvalid
			}
			seenChecks[rf.Check] = true
			seenRuns[rf.Run] = true
			outputRaw, err := s.verifiedBlob(ctx, p.Org, rf.Output)
			if err != nil {
				return apigen.PRContent{}, err
			}
			output, truncated := sanitizeAndCapUTF8(string(outputRaw), MaxPRRunOutput)
			findings := make([]apigen.PRContentFinding, 0)
			findingsTruncated := false
			var summary *string
			if decoded, ok := prinput.DecodePathruleOutput(outputRaw); ok {
				if len(decoded) > MaxPRRunFindings {
					findingsTruncated = true
					decoded = decoded[:MaxPRRunFindings]
				}
				for _, f := range decoded {
					findings = append(findings, apigen.PRContentFinding{
						Check:      sanitizeUTF8(f.Check),
						Kind:       sanitizeUTF8(f.Kind),
						Side:       sanitizeUTF8(f.Side),
						Status:     sanitizeUTF8(f.Status),
						Path:       sanitizeUTF8(f.Path),
						Normalized: sanitizeUTF8(f.Normalized),
						Protected:  sanitizeUTF8(f.Protected),
						Line:       f.Line,
						Message:    sanitizeUTF8(f.Message),
					})
				}
			} else if rec, err := llmcheck.DecodeOutputRecord(outputRaw); err == nil &&
				rec.Verdict != nil && llmOutcomeMatches(rec.Outcome, rf.Outcome) {
				// Display only: an AI check's findings and summary, matched to
				// its model verdict. Anything that does not decode exactly keeps
				// the empty list, no summary and raw output, never an error.
				if rec.Verdict.Summary != "" {
					summary = &rec.Verdict.Summary
				}
				decoded := rec.Verdict.Findings
				if len(decoded) > MaxPRRunFindings {
					findingsTruncated = true
					decoded = decoded[:MaxPRRunFindings]
				}
				for _, f := range decoded {
					findings = append(findings, apigen.PRContentFinding{
						Check:   sanitizeUTF8(rf.Check),
						Kind:    "model",
						Path:    sanitizeUTF8(f.Path),
						Line:    f.Line,
						Message: sanitizeUTF8(f.Message),
					})
				}
			}
			runs = append(runs, apigen.PRContentRun{
				Check:             sanitizeUTF8(rf.Check),
				RunId:             rf.Run,
				Output:            output,
				Truncated:         truncated,
				Findings:          findings,
				FindingsTruncated: findingsTruncated,
				Summary:           summary,
			})
		}
	}

	return apigen.PRContent{
		Owner:          p.Org,
		Repo:           canonicalRepo,
		Number:         params.Number,
		InputHash:      input.InputHash,
		Head:           input.Head,
		Base:           input.Base,
		Title:          title,
		Body:           body,
		TitleTruncated: titleTruncated,
		BodyTruncated:  bodyTruncated,
		Diff:           diff,
		Runs:           runs,
	}, nil
}
