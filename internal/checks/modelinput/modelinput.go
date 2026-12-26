// Package modelinput loads and verifies one PR input manifest and its blobs
// and builds the sanitized checks.ModelInput for a model check. The worker's
// check.run and the backtest importer share this loader so both see identical
// model input; it holds no database, GitHub, signer or SOPS code.
package modelinput

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"unicode/utf8"

	"github.com/bulkhead-labs/merge-checkers/internal/blob"
	"github.com/bulkhead-labs/merge-checkers/internal/checks"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/jcs"
	"github.com/bulkhead-labs/merge-checkers/internal/llmcheck"
	"github.com/bulkhead-labs/merge-checkers/internal/prinput"
)

// Fail-closed input error codes recorded on error verdicts (no model call).
const (
	CodeInputInvalid    = "input_invalid"
	CodeInputUnreadable = "input_unreadable"
	CodeInputTooLarge   = "input_too_large"
)

// Error is a fail-closed model-input error: the model must not be called and
// the run records Code as an error verdict. Any other error is an
// infrastructure fault the caller may retry.
type Error struct {
	Code string
}

func (e *Error) Error() string { return e.Code }

// Request identifies one stored PR input and the model check to build input
// for. DecisionID may be empty for a report-only caller such as a backtest.
type Request struct {
	Org        string
	Repo       string
	PR         int64
	Head       string
	Base       string
	DecisionID string
	InputHash  string
	Snapshot   facts.PRSnapshot
	Check      engine.Check
	Endpoint   engine.ModelEndpoint
}

func loadBlobCode(ctx context.Context, blobs blob.Store, org, hexDigest, code string) ([]byte, error) {
	d, err := blob.ParseDigest(hexDigest)
	if err != nil {
		return nil, &Error{Code: CodeInputInvalid}
	}
	data, err := blobs.Get(ctx, org, d)
	if err != nil {
		if errors.Is(err, blob.ErrNotFound) || errors.Is(err, blob.ErrDigestMismatch) || errors.Is(err, blob.ErrTooLarge) {
			return nil, &Error{Code: code}
		}
		return nil, err
	}
	return data, nil
}

func rawBytes(in checks.ModelInput) int64 {
	n := int64(len(in.Check.Prompt)) + int64(len(in.Title)) + int64(len(in.Body)) + int64(len(in.Diff))
	for _, f := range in.BaseFiles {
		n += int64(len(f.Path)) + int64(len(f.Content))
	}
	return n
}

func sanitizeUTF8(s string) string {
	if utf8.ValidString(s) {
		return s
	}
	return strings.ToValidUTF8(s, "\uFFFD")
}

func untrustedPayload(in checks.ModelInput) (string, error) {
	out := make([]llmcheck.BaseFile, 0, len(in.BaseFiles))
	for _, f := range in.BaseFiles {
		out = append(out, llmcheck.BaseFile{Path: f.Path, Content: f.Content})
	}
	return llmcheck.BuildUntrustedPayload(out, in.Diff, in.Title, in.Body)
}

// RequestBytes returns len(check.Prompt) plus the canonical untrusted payload
// bytes. It is the input byte count used for the worst-case cost precheck.
func RequestBytes(in checks.ModelInput) (int64, error) {
	payload, err := untrustedPayload(in)
	if err != nil {
		return 0, err
	}
	return int64(len(in.Check.Prompt)) + int64(len(payload)), nil
}

// Load verifies the stored input manifest and blobs against req and the
// snapshot, then builds sanitized ModelInput. It returns an *Error for
// fail-closed input errors (error verdict, no model call) and a plain error
// for DB/blob infrastructure faults (caller retry).
func Load(ctx context.Context, blobs blob.Store, req Request) (checks.ModelInput, error) {
	if blobs == nil {
		return checks.ModelInput{}, errors.New("modelinput: blob store is required")
	}
	if req.Check.LLM == nil {
		return checks.ModelInput{}, &Error{Code: CodeInputInvalid}
	}
	cfg := req.Check
	rawManifest, err := loadBlobCode(ctx, blobs, req.Org, req.InputHash, CodeInputInvalid)
	if err != nil {
		return checks.ModelInput{}, err
	}
	manifest, err := prinput.DecodeManifest(rawManifest)
	if err != nil {
		return checks.ModelInput{}, &Error{Code: CodeInputInvalid}
	}
	snapRaw, err := jcs.Marshal(req.Snapshot)
	if err != nil {
		return checks.ModelInput{}, err
	}
	snapSum := sha256.Sum256(snapRaw)
	snapDigest := hex.EncodeToString(snapSum[:])
	if manifest.V != prinput.ManifestV || manifest.Repo != req.Repo || manifest.PR != req.PR ||
		manifest.Head != req.Head || manifest.Base != req.Base || manifest.Snapshot != snapDigest {
		return checks.ModelInput{}, &Error{Code: CodeInputInvalid}
	}
	if !manifest.Readable || !manifest.Complete || !req.Snapshot.Complete || manifest.Diff.State != prinput.DiffStateOK {
		return checks.ModelInput{}, &Error{Code: CodeInputUnreadable}
	}
	textRaw, err := loadBlobCode(ctx, blobs, req.Org, manifest.Text.Blob, CodeInputUnreadable)
	if err != nil {
		return checks.ModelInput{}, err
	}
	text, err := prinput.DecodeText(textRaw)
	if err != nil {
		return checks.ModelInput{}, &Error{Code: CodeInputUnreadable}
	}
	if manifest.Diff.Blob == nil {
		return checks.ModelInput{}, &Error{Code: CodeInputUnreadable}
	}
	diffRaw, err := loadBlobCode(ctx, blobs, req.Org, *manifest.Diff.Blob, CodeInputUnreadable)
	if err != nil {
		return checks.ModelInput{}, err
	}
	if int64(len(diffRaw)) != manifest.Diff.Bytes {
		return checks.ModelInput{}, &Error{Code: CodeInputUnreadable}
	}
	baseFiles := make([]checks.BaseFile, 0, len(manifest.Files))
	for _, f := range manifest.Files {
		if f.State != prinput.FileStateOK {
			continue
		}
		if f.Blob == nil {
			return checks.ModelInput{}, &Error{Code: CodeInputUnreadable}
		}
		content, err := loadBlobCode(ctx, blobs, req.Org, *f.Blob, CodeInputUnreadable)
		if err != nil {
			return checks.ModelInput{}, err
		}
		if int64(len(content)) != f.Bytes {
			return checks.ModelInput{}, &Error{Code: CodeInputUnreadable}
		}
		baseFiles = append(baseFiles, checks.BaseFile{Path: f.Path, Content: sanitizeUTF8(string(content))})
	}
	in := checks.ModelInput{
		CheckID:    cfg.ID,
		Check:      *cfg.LLM,
		ModelRef:   cfg.LLM.Model,
		Model:      req.Endpoint,
		DecisionID: req.DecisionID,
		Repo:       req.Repo,
		PR:         req.PR,
		Head:       req.Head,
		Base:       req.Base,
		InputHash:  req.InputHash,
		Title:      sanitizeUTF8(text.Title),
		Body:       sanitizeUTF8(text.Body),
		Diff:       sanitizeUTF8(string(diffRaw)),
		BaseFiles:  baseFiles,
	}
	if rawBytes(in) > cfg.LLM.MaxInputBytes {
		return checks.ModelInput{}, &Error{Code: CodeInputTooLarge}
	}
	payload, err := untrustedPayload(in)
	if err != nil {
		return checks.ModelInput{}, &Error{Code: CodeInputInvalid}
	}
	if int64(len(cfg.LLM.Prompt))+int64(len(payload)) > cfg.LLM.MaxInputBytes {
		return checks.ModelInput{}, &Error{Code: CodeInputTooLarge}
	}
	return in, nil
}
