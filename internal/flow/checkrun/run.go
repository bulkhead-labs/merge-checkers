// Package checkrun is the worker side of the flow: it runs one check for one
// decision and records run.recorded, verdict.recorded and decision.combine in
// one transaction. It links no GitHub, signer, ingest or SOPS code.
package checkrun

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/riverqueue/river"
	"github.com/riverqueue/river/riverdriver/riverpgxv5"

	"github.com/bulkhead-labs/merge-checkers/internal/blob"
	"github.com/bulkhead-labs/merge-checkers/internal/checks"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/flow"
	"github.com/bulkhead-labs/merge-checkers/internal/jcs"
	"github.com/bulkhead-labs/merge-checkers/internal/llmcheck"
	"github.com/bulkhead-labs/merge-checkers/internal/prinput"
	"github.com/bulkhead-labs/merge-checkers/internal/queue"
	"github.com/bulkhead-labs/merge-checkers/internal/store/queries"
)

// Reason codes recorded for error verdicts that are not a rule's own error.
const (
	ReasonInfraFault       = "infra_fault"
	ReasonCheckPanic       = "check_panic"
	ReasonNoImplementation = "no_implementation"
)

// Per-worker timeout and rescue horizon for model checks. The hard model
// request cap is TimeoutSeconds (max 120) x 3 attempts plus margin, capped at
// 6 minutes; RescueAfter stays above it and below flow.DefaultRunDeadline.
const (
	MaxModelJobTimeout = 6 * time.Minute
	WorkerRescueAfter  = 7 * time.Minute
)

// Options configures the check.run service.
type Options struct {
	Pool        *pgxpool.Pool
	Producer    *queue.Client
	Log         *events.Log
	Blobs       blob.Store
	Registry    *checks.Registry
	ModelRunner checks.ModelRunner
	Clock       func() time.Time
	JobTimeout  time.Duration
}

// Service runs checks for the worker role.
type Service struct {
	pool        *pgxpool.Pool
	producer    *queue.Client
	log         *events.Log
	blobs       blob.Store
	registry    *checks.Registry
	modelRunner checks.ModelRunner
	clock       func() time.Time
	jobTimeout  time.Duration
}

// NewService validates options and builds a Service.
func NewService(opts Options) (*Service, error) {
	if opts.Pool == nil {
		return nil, errors.New("checkrun: database pool is required")
	}
	if opts.Producer == nil {
		return nil, errors.New("checkrun: job producer is required")
	}
	if opts.Log == nil {
		return nil, errors.New("checkrun: event log is required")
	}
	if opts.Blobs == nil {
		return nil, errors.New("checkrun: blob store is required")
	}
	if opts.Registry == nil {
		return nil, errors.New("checkrun: registry is required")
	}
	clock := opts.Clock
	if clock == nil {
		clock = time.Now
	}
	jobTimeout := opts.JobTimeout
	if jobTimeout <= 0 {
		jobTimeout = MaxModelJobTimeout
	}
	if jobTimeout > MaxModelJobTimeout {
		jobTimeout = MaxModelJobTimeout
	}
	return &Service{
		pool:        opts.Pool,
		producer:    opts.Producer,
		log:         opts.Log,
		blobs:       opts.Blobs,
		registry:    opts.Registry,
		modelRunner: opts.ModelRunner,
		clock:       clock,
		jobTimeout:  jobTimeout,
	}, nil
}

// Worker is the River worker for check.run.
type Worker struct {
	river.WorkerDefaults[flow.CheckRunArgs]
	Svc *Service
}

// RescueOnlyWorker registers the check.run kind on a River client that does
// not work the checks queue (serve). River's leader rescuer looks up the
// registered worker for a stuck job's kind to get its timeout; without this
// registration the serve leader treats a running check.run job as an unknown
// kind and discards it after the client rescue horizon. Its timeout is
// WorkerRescueAfter rather than the service worker's 6-minute model timeout,
// so serve ignores a model check until past 7 minutes and then rescues it.
// Serve never polls the checks queue, so Work only runs if that wiring
// regresses and fails closed.
type RescueOnlyWorker struct {
	river.WorkerDefaults[flow.CheckRunArgs]
}

// Timeout returns WorkerRescueAfter, the horizon after which the serve leader
// rescuer may retry a stuck check.run job.
func (RescueOnlyWorker) Timeout(*river.Job[flow.CheckRunArgs]) time.Duration {
	return WorkerRescueAfter
}

// Work refuses to run a check job on a client that should only rescue it.
func (RescueOnlyWorker) Work(context.Context, *river.Job[flow.CheckRunArgs]) error {
	return errors.New("checkrun: rescue-only worker must not run check jobs")
}

// Timeout bounds one check.run job. Model checks can need up to three
// TimeoutSeconds-bounded requests; other workers keep queue defaults.
func (w *Worker) Timeout(*river.Job[flow.CheckRunArgs]) time.Duration {
	if w != nil && w.Svc != nil && w.Svc.jobTimeout > 0 {
		return w.Svc.jobTimeout
	}
	return MaxModelJobTimeout
}

// Work runs one check and completes the job in the same transaction as the
// run, verdict and combine job.
func (w *Worker) Work(ctx context.Context, job *river.Job[flow.CheckRunArgs]) error {
	if w == nil || w.Svc == nil {
		return errors.New("checkrun: worker service is required")
	}
	return w.Svc.run(ctx, job.Args, job.Attempt, func(ctx context.Context, tx pgx.Tx) error {
		_, err := river.JobCompleteTx[*riverpgxv5.Driver](ctx, tx, job)
		return err
	})
}

type completeFunc func(ctx context.Context, tx pgx.Tx) error

func callComplete(ctx context.Context, tx pgx.Tx, complete completeFunc) error {
	if complete == nil {
		return nil
	}
	return complete(ctx, tx)
}

func diagnosticRaw(code string) []byte {
	raw, err := jcs.Marshal(struct {
		Error   string `json:"error"`
		Outcome string `json:"outcome"`
	}{Error: code, Outcome: "error"})
	if err != nil {
		return []byte(fmt.Sprintf(`{"error":%q,"outcome":"error"}`, code))
	}
	return raw
}

func (s *Service) load(ctx context.Context, args flow.CheckRunArgs) (*queries.Decision, facts.PRSnapshot, bool, error) {
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return nil, facts.PRSnapshot{}, false, fmt.Errorf("checkrun: begin load: %w", err)
	}
	defer tx.Rollback(context.Background())
	q := queries.New(tx)
	row, err := q.GetDecisionByID(ctx, queries.GetDecisionByIDParams{OrgID: args.Org, DecisionID: args.DecisionID})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, facts.PRSnapshot{}, false, nil
		}
		return nil, facts.PRSnapshot{}, false, fmt.Errorf("checkrun: load decision: %w", err)
	}
	if _, err := q.GetVerdict(ctx, queries.GetVerdictParams{
		OrgID: args.Org, DecisionID: args.DecisionID, CheckID: args.Check,
	}); err == nil {
		return &row, facts.PRSnapshot{}, true, nil
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return nil, facts.PRSnapshot{}, false, fmt.Errorf("checkrun: load verdict: %w", err)
	}
	opened, err := facts.DecisionOpenedAt(ctx, tx, args.Org, row.OpenedSeq, row.DecisionID)
	if err != nil {
		return nil, facts.PRSnapshot{}, false, err
	}
	if opened.InputHash != row.InputHash || opened.SnapshotSeq != row.SnapshotSeq {
		return nil, facts.PRSnapshot{}, false, errors.New("checkrun: decision.opened does not match decision row")
	}
	known := false
	for _, c := range opened.Checks {
		if c == args.Check {
			known = true
			break
		}
	}
	if !known {
		return nil, facts.PRSnapshot{}, false, fmt.Errorf("checkrun: check %q is not in the decision", args.Check)
	}
	snap, err := facts.SnapshotAtSeq(ctx, tx, row.OrgID, row.Repo, row.Pr, row.SnapshotSeq)
	if err != nil {
		return nil, facts.PRSnapshot{}, false, err
	}
	if snap.Repo != row.Repo || snap.PR != row.Pr || snap.Head != row.HeadSha || snap.Base != row.BaseSha {
		return nil, facts.PRSnapshot{}, false, errors.New("checkrun: snapshot does not match decision key")
	}
	return &row, snap, false, nil
}

func (s *Service) loadPolicy(ctx context.Context, org, policyHash string) (engine.Policy, error) {
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return engine.Policy{}, fmt.Errorf("checkrun: begin policy load: %w", err)
	}
	defer tx.Rollback(context.Background())
	return facts.PolicyByHash(ctx, tx, org, policyHash)
}

func callRunner(ctx context.Context, runner checks.Runner, snap facts.PRSnapshot) (res checks.RunResult, infra error, panicked bool) {
	defer func() {
		if recover() != nil {
			panicked = true
			res = checks.RunResult{}
			infra = nil
		}
	}()
	res, infra = runner.Run(ctx, snap)
	return res, infra, false
}

func callModelRunner(ctx context.Context, runner checks.ModelRunner, in checks.ModelInput) (res checks.ModelResult, infra error, panicked bool) {
	defer func() {
		if recover() != nil {
			panicked = true
			res = checks.ModelResult{}
			infra = nil
		}
	}()
	res, infra = runner.RunModel(ctx, in)
	return res, infra, false
}

type recordMeta struct {
	kind       engine.VerdictKind
	code       string
	raw        []byte
	provider   string
	model      string
	costMicros int64
	tokensIn   int64
	tokensOut  int64
	attempts   int64
}

func llmErrorOutput(provider, model string, tier int, code string) []byte {
	rec := llmcheck.OutputRecord{
		V:              1,
		Schema:         llmcheck.VerdictSchemaV1,
		Outcome:        "error",
		Verdict:        nil,
		Error:          code,
		Provider:       provider,
		Model:          model,
		CapabilityTier: tier,
		Attempts:       1,
		RawText:        "",
		ReasoningText:  "",
	}
	raw, err := llmcheck.EncodeOutputRecord(rec)
	if err != nil {
		return diagnosticRaw(code)
	}
	return raw
}

func overrideOutputError(raw []byte, code string) []byte {
	rec, err := llmcheck.DecodeOutputRecord(raw)
	if err != nil {
		return diagnosticRaw(code)
	}
	rec.Outcome = "error"
	rec.Verdict = nil
	rec.Error = code
	out, err := llmcheck.EncodeOutputRecord(rec)
	if err != nil {
		return diagnosticRaw(code)
	}
	return out
}

func ceilCost(inputTokens, outputTokens int64, price engine.TokenPrice) (int64, bool) {
	if inputTokens < 0 || outputTokens < 0 || price.InputMicrosPerMTok < 0 || price.OutputMicrosPerMTok < 0 {
		return 0, false
	}
	if inputTokens != 0 && price.InputMicrosPerMTok > math.MaxInt64/inputTokens {
		return 0, false
	}
	if outputTokens != 0 && price.OutputMicrosPerMTok > math.MaxInt64/outputTokens {
		return 0, false
	}
	in := inputTokens * price.InputMicrosPerMTok
	out := outputTokens * price.OutputMicrosPerMTok
	if in > math.MaxInt64-out {
		return 0, false
	}
	total := in + out
	cost := total / 1_000_000
	if total%1_000_000 != 0 {
		cost++
	}
	return cost, true
}

func inputRawBytes(in checks.ModelInput) int64 {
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

type blobLoadError struct{ code string }

func (e *blobLoadError) Error() string { return e.code }

func loadBlobCode(ctx context.Context, blobs blob.Store, org, hexDigest, code string) ([]byte, error) {
	d, err := blob.ParseDigest(hexDigest)
	if err != nil {
		return nil, &blobLoadError{code: "input_invalid"}
	}
	data, err := blobs.Get(ctx, org, d)
	if err != nil {
		if errors.Is(err, blob.ErrNotFound) || errors.Is(err, blob.ErrDigestMismatch) || errors.Is(err, blob.ErrTooLarge) {
			return nil, &blobLoadError{code: code}
		}
		return nil, err
	}
	return data, nil
}

// loadModelInput verifies the decision's input manifest and blobs against the
// decision and snapshot, then builds sanitized ModelInput. It returns a
// *blobLoadError for fail-closed input errors (error verdict, no model call)
// and a plain error for DB/blob infrastructure faults (River retry).
func (s *Service) loadModelInput(ctx context.Context, dec *queries.Decision, snap facts.PRSnapshot, cfg engine.Check, endpoint engine.ModelEndpoint) (checks.ModelInput, error) {
	rawManifest, err := loadBlobCode(ctx, s.blobs, dec.OrgID, dec.InputHash, "input_invalid")
	if err != nil {
		return checks.ModelInput{}, err
	}
	manifest, err := prinput.DecodeManifest(rawManifest)
	if err != nil {
		return checks.ModelInput{}, &blobLoadError{code: "input_invalid"}
	}
	snapRaw, err := jcs.Marshal(snap)
	if err != nil {
		return checks.ModelInput{}, err
	}
	snapSum := sha256.Sum256(snapRaw)
	snapDigest := hex.EncodeToString(snapSum[:])
	if manifest.V != prinput.ManifestV || manifest.Repo != dec.Repo || manifest.PR != dec.Pr ||
		manifest.Head != dec.HeadSha || manifest.Base != dec.BaseSha || manifest.Snapshot != snapDigest {
		return checks.ModelInput{}, &blobLoadError{code: "input_invalid"}
	}
	if !manifest.Readable || !manifest.Complete || !snap.Complete || manifest.Diff.State != prinput.DiffStateOK {
		return checks.ModelInput{}, &blobLoadError{code: "input_unreadable"}
	}
	textRaw, err := loadBlobCode(ctx, s.blobs, dec.OrgID, manifest.Text.Blob, "input_unreadable")
	if err != nil {
		return checks.ModelInput{}, err
	}
	text, err := prinput.DecodeText(textRaw)
	if err != nil {
		return checks.ModelInput{}, &blobLoadError{code: "input_unreadable"}
	}
	if manifest.Diff.Blob == nil {
		return checks.ModelInput{}, &blobLoadError{code: "input_unreadable"}
	}
	diffRaw, err := loadBlobCode(ctx, s.blobs, dec.OrgID, *manifest.Diff.Blob, "input_unreadable")
	if err != nil {
		return checks.ModelInput{}, err
	}
	if int64(len(diffRaw)) != manifest.Diff.Bytes {
		return checks.ModelInput{}, &blobLoadError{code: "input_unreadable"}
	}
	baseFiles := make([]checks.BaseFile, 0, len(manifest.Files))
	for _, f := range manifest.Files {
		if f.State != prinput.FileStateOK {
			continue
		}
		if f.Blob == nil {
			return checks.ModelInput{}, &blobLoadError{code: "input_unreadable"}
		}
		content, err := loadBlobCode(ctx, s.blobs, dec.OrgID, *f.Blob, "input_unreadable")
		if err != nil {
			return checks.ModelInput{}, err
		}
		if int64(len(content)) != f.Bytes {
			return checks.ModelInput{}, &blobLoadError{code: "input_unreadable"}
		}
		baseFiles = append(baseFiles, checks.BaseFile{Path: f.Path, Content: sanitizeUTF8(string(content))})
	}
	in := checks.ModelInput{
		CheckID:    cfg.ID,
		Check:      *cfg.LLM,
		ModelRef:   cfg.LLM.Model,
		Model:      endpoint,
		DecisionID: dec.DecisionID,
		Repo:       dec.Repo,
		PR:         dec.Pr,
		Head:       dec.HeadSha,
		Base:       dec.BaseSha,
		InputHash:  dec.InputHash,
		Title:      sanitizeUTF8(text.Title),
		Body:       sanitizeUTF8(text.Body),
		Diff:       sanitizeUTF8(string(diffRaw)),
		BaseFiles:  baseFiles,
	}
	if inputRawBytes(in) > cfg.LLM.MaxInputBytes {
		return checks.ModelInput{}, &blobLoadError{code: "input_too_large"}
	}
	payload, err := llmcheck.BuildUntrustedPayload(func() []llmcheck.BaseFile {
		out := make([]llmcheck.BaseFile, 0, len(baseFiles))
		for _, f := range baseFiles {
			out = append(out, llmcheck.BaseFile{Path: f.Path, Content: f.Content})
		}
		return out
	}(), in.Diff, in.Title, in.Body)
	if err != nil {
		return checks.ModelInput{}, &blobLoadError{code: "input_invalid"}
	}
	if int64(len(cfg.LLM.Prompt))+int64(len(payload)) > cfg.LLM.MaxInputBytes {
		return checks.ModelInput{}, &blobLoadError{code: "input_too_large"}
	}
	// Keep the payload size available to the worst-case cost precheck by
	// storing it in a sentinel base file? No: compute it again in the caller.
	return in, nil
}

func (s *Service) recordLLMError(ctx context.Context, args flow.CheckRunArgs, attempt int, start time.Time, complete completeFunc, code, provider, model string, tier int) error {
	raw := llmErrorOutput(provider, model, tier, code)
	latency := s.latency(start)
	meta := recordMeta{
		kind: engine.VerdictError, code: code, raw: raw,
		provider: provider, model: model, attempts: 1,
	}
	if err := s.record(ctx, args, attempt, meta, latency, complete); err != nil {
		return err
	}
	return nil
}

func (s *Service) run(ctx context.Context, args flow.CheckRunArgs, attempt int, complete completeFunc) error {
	if args.Org == "" || args.DecisionID == "" || args.Check == "" {
		return errors.New("checkrun: args are incomplete")
	}
	if attempt <= 0 {
		attempt = 1
	}
	dec, snap, exists, err := s.load(ctx, args)
	if err != nil {
		return s.fault(ctx, args, attempt, complete, err, 0)
	}
	if dec == nil || exists {
		return nil
	}
	start := s.clock()

	policy, err := s.loadPolicy(ctx, args.Org, dec.PolicyHash)
	if err != nil {
		latency := s.latency(start)
		return s.fault(ctx, args, attempt, complete, err, latency)
	}
	var cfg *engine.Check
	for i := range policy.Checks {
		if policy.Checks[i].ID == args.Check {
			c := policy.Checks[i]
			cfg = &c
			break
		}
	}
	if cfg == nil {
		meta := recordMeta{kind: engine.VerdictError, code: "model_config_invalid", raw: diagnosticRaw("model_config_invalid"), attempts: 1}
		if err := s.record(ctx, args, attempt, meta, s.latency(start), complete); err != nil {
			return s.fault(ctx, args, attempt, complete, err, s.latency(start))
		}
		return nil
	}
	if cfg.Kind == engine.CheckKindLLM {
		return s.runLLM(ctx, args, attempt, dec, snap, policy, *cfg, start, complete)
	}

	var kind engine.VerdictKind
	var code string
	var raw []byte
	runner, ok := s.registry.Lookup(*cfg, policy)
	switch {
	case !ok:
		kind = engine.VerdictError
		code = ReasonNoImplementation
		raw = diagnosticRaw(code)
	default:
		res, infra, panicked := callRunner(ctx, runner, snap)
		switch {
		case panicked:
			kind = engine.VerdictError
			code = ReasonCheckPanic
			raw = diagnosticRaw(code)
		case infra != nil:
			latency := s.latency(start)
			return s.fault(ctx, args, attempt, complete, infra, latency)
		default:
			var mapCode string
			kind, mapCode = checks.MapOutcome(res.Outcome)
			code = mapCode
			if code == "" && res.Error != "" && kind == engine.VerdictError {
				code = res.Error
			}
			raw = res.Output
			if len(raw) == 0 {
				raw = diagnosticRaw(code)
			}
		}
	}
	latency := s.latency(start)
	meta := recordMeta{
		kind: kind, code: code, raw: raw,
		provider: "", model: "",
		attempts: int64(attempt),
	}
	if err := s.record(ctx, args, attempt, meta, latency, complete); err != nil {
		return s.fault(ctx, args, attempt, complete, err, latency)
	}
	return nil
}

func (s *Service) runLLM(ctx context.Context, args flow.CheckRunArgs, attempt int, dec *queries.Decision, snap facts.PRSnapshot, policy engine.Policy, cfg engine.Check, start time.Time, complete completeFunc) error {
	fail := func(code string) error {
		// Best-effort configured endpoint metadata for output records.
		provider, model, tier := "", "", 0
		if cfg.LLM != nil {
			if ep, ok := policy.Models[cfg.LLM.Model]; ok {
				provider, model, tier = ep.Provider, ep.Model, ep.Capability.StructuredOutputTier
			}
		}
		if err := s.recordLLMError(ctx, args, attempt, start, complete, code, provider, model, tier); err != nil {
			return s.fault(ctx, args, attempt, complete, err, s.latency(start))
		}
		return nil
	}
	if err := engine.ValidatePolicy(policy); err != nil || cfg.LLM == nil {
		return fail("model_config_invalid")
	}
	llmCfg := *cfg.LLM
	endpoint, ok := policy.Models[llmCfg.Model]
	if !ok {
		return fail("model_config_invalid")
	}
	provider, model := endpoint.Provider, endpoint.Model

	in, err := s.loadModelInput(ctx, dec, snap, cfg, endpoint)
	if err != nil {
		var ble *blobLoadError
		if errors.As(err, &ble) {
			return fail(ble.code)
		}
		latency := s.latency(start)
		return s.fault(ctx, args, attempt, complete, err, latency)
	}
	payload, err := llmcheck.BuildUntrustedPayload(func() []llmcheck.BaseFile {
		out := make([]llmcheck.BaseFile, 0, len(in.BaseFiles))
		for _, f := range in.BaseFiles {
			out = append(out, llmcheck.BaseFile{Path: f.Path, Content: f.Content})
		}
		return out
	}(), in.Diff, in.Title, in.Body)
	if err != nil {
		return fail("input_invalid")
	}
	inputBytes := int64(len(llmCfg.Prompt)) + int64(len(payload))
	if inputBytes > llmCfg.MaxInputBytes {
		return fail("input_too_large")
	}

	now := s.clock()
	q := queries.New(s.pool)
	rateSince := now.Add(-time.Duration(llmCfg.RateLimit.WindowSeconds) * time.Second)
	recent, err := q.CountRecentRunsForPR(ctx, queries.CountRecentRunsForPRParams{
		OrgID: args.Org, Column2: dec.Repo, Column3: dec.Pr, Column4: args.Check, Column5: rateSince,
	})
	if err != nil {
		latency := s.latency(start)
		return s.fault(ctx, args, attempt, complete, fmt.Errorf("checkrun: count recent runs: %w", err), latency)
	}
	if recent >= int64(llmCfg.RateLimit.Runs) {
		return fail("rate_limited")
	}
	spendSince := now.Add(-time.Duration(llmCfg.SpendCap.WindowSeconds) * time.Second)
	priorSpend, err := q.SumRecentRunCostForCheck(ctx, queries.SumRecentRunCostForCheckParams{
		OrgID: args.Org, Column2: args.Check, Column3: spendSince,
	})
	if err != nil {
		latency := s.latency(start)
		return s.fault(ctx, args, attempt, complete, fmt.Errorf("checkrun: sum recent run cost: %w", err), latency)
	}
	worstCase, ok := ceilCost(inputBytes, int64(llmCfg.MaxOutputTokens), endpoint.Price)
	if !ok {
		return fail("model_config_invalid")
	}
	if worstCase > llmCfg.MaxCostMicros || priorSpend > llmCfg.SpendCap.Micros || worstCase > llmCfg.SpendCap.Micros-priorSpend {
		return fail("spend_cap_exceeded")
	}
	if s.modelRunner == nil {
		return fail("model_runner_unavailable")
	}
	res, infra, panicked := callModelRunner(ctx, s.modelRunner, in)
	if panicked {
		kind := engine.VerdictError
		meta := recordMeta{kind: kind, code: ReasonCheckPanic, raw: diagnosticRaw(ReasonCheckPanic), provider: provider, model: model, attempts: 1}
		latency := s.latency(start)
		if err := s.record(ctx, args, attempt, meta, latency, complete); err != nil {
			return s.fault(ctx, args, attempt, complete, err, latency)
		}
		return nil
	}
	if infra != nil {
		latency := s.latency(start)
		return s.fault(ctx, args, attempt, complete, infra, latency)
	}
	kind := res.Outcome
	code := res.Error
	raw := res.Output
	switch kind {
	case engine.VerdictPass, engine.VerdictDeny, engine.VerdictGrey:
		code = ""
	case engine.VerdictError:
		if code == "" {
			code = "provider_fault"
		}
	default:
		kind = engine.VerdictError
		code = "invalid_outcome"
	}
	if kind == engine.VerdictError {
		if res.CostMicros > llmCfg.MaxCostMicros || priorSpend > llmCfg.SpendCap.Micros ||
			res.CostMicros > llmCfg.SpendCap.Micros-priorSpend {
			if code != "spend_cap_exceeded" {
				raw = overrideOutputError(raw, "spend_cap_exceeded")
				code = "spend_cap_exceeded"
			}
		}
	} else if res.CostMicros > llmCfg.MaxCostMicros || priorSpend > llmCfg.SpendCap.Micros ||
		res.CostMicros > llmCfg.SpendCap.Micros-priorSpend {
		raw = overrideOutputError(raw, "spend_cap_exceeded")
		kind = engine.VerdictError
		code = "spend_cap_exceeded"
	}
	if len(raw) == 0 {
		raw = diagnosticRaw(code)
	}
	outProvider := res.Provider
	outModel := res.Model
	if outProvider == "" {
		outProvider = provider
	}
	if outModel == "" {
		outModel = model
	}
	meta := recordMeta{
		kind: kind, code: code, raw: raw,
		provider: outProvider, model: outModel,
		costMicros: res.CostMicros, tokensIn: res.TokensIn, tokensOut: res.TokensOut,
		attempts: res.Attempts,
	}
	latency := s.latency(start)
	if err := s.record(ctx, args, attempt, meta, latency, complete); err != nil {
		return s.fault(ctx, args, attempt, complete, err, latency)
	}
	return nil
}

func (s *Service) latency(start time.Time) int64 {
	d := s.clock().Sub(start).Milliseconds()
	if d < 0 {
		return 0
	}
	return d
}

// fault retries an infrastructure fault once (attempt 1 returns the error to
// River). On attempt 2 it records an error verdict (infra_fault) and returns
// nil. A rule's or model's own error is never routed here.
func (s *Service) fault(ctx context.Context, args flow.CheckRunArgs, attempt int, complete completeFunc, cause error, latency int64) error {
	if attempt < 2 {
		return cause
	}
	code := ReasonInfraFault
	meta := recordMeta{
		kind: engine.VerdictError, code: code, raw: diagnosticRaw(code),
		attempts: int64(attempt),
	}
	if err := s.record(ctx, args, attempt, meta, latency, complete); err != nil {
		return errors.Join(cause, err)
	}
	return nil
}

func (s *Service) record(ctx context.Context, args flow.CheckRunArgs, attempt int, meta recordMeta, latencyMS int64, complete completeFunc) error {
	raw := meta.raw
	if len(raw) == 0 {
		raw = diagnosticRaw(meta.code)
	}
	digest, err := s.blobs.Put(ctx, args.Org, raw)
	if err != nil {
		return fmt.Errorf("checkrun: store raw output: %w", err)
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("checkrun: begin record: %w", err)
	}
	defer tx.Rollback(context.Background())
	q := queries.New(tx)
	row, err := q.GetDecisionByIDForUpdate(ctx, queries.GetDecisionByIDForUpdateParams{
		OrgID: args.Org, DecisionID: args.DecisionID,
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			if err := callComplete(ctx, tx, complete); err != nil {
				return err
			}
			return tx.Commit(ctx)
		}
		return fmt.Errorf("checkrun: lock decision: %w", err)
	}
	if _, err := q.GetVerdict(ctx, queries.GetVerdictParams{
		OrgID: args.Org, DecisionID: args.DecisionID, CheckID: args.Check,
	}); err == nil {
		if err := callComplete(ctx, tx, complete); err != nil {
			return err
		}
		return tx.Commit(ctx)
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return fmt.Errorf("checkrun: lookup verdict: %w", err)
	}
	runID := facts.RunID(row.DecisionID, args.Check, row.InputHash)
	if runID == "" {
		return errors.New("checkrun: run id cannot be hashed")
	}
	at := s.clock().Unix()
	if at < 0 {
		at = 0
	}
	if _, err := s.log.Append(ctx, tx, args.Org,
		events.Draft{
			Type:    facts.TypeRunRecorded,
			Actor:   flow.ActorWorker,
			Subject: row.DecisionID,
			Payload: facts.RunRecorded{
				Run:        runID,
				Decision:   row.DecisionID,
				Check:      args.Check,
				InputHash:  row.InputHash,
				Attempts:   meta.attempts,
				Outcome:    meta.kind,
				Error:      meta.code,
				Provider:   meta.provider,
				Model:      meta.model,
				Output:     digest.Hex(),
				CostMicros: meta.costMicros,
				TokensIn:   meta.tokensIn,
				TokensOut:  meta.tokensOut,
				LatencyMS:  latencyMS,
			},
		},
		events.Draft{
			Type:    facts.TypeVerdictRecorded,
			Actor:   flow.ActorWorker,
			Subject: row.DecisionID,
			Payload: engine.Verdict{
				Check:    args.Check,
				Decision: row.DecisionID,
				Kind:     meta.kind,
				At:       at,
				Run:      runID,
			},
		},
	); err != nil {
		return fmt.Errorf("checkrun: append run and verdict: %w", err)
	}
	if _, err := s.producer.InsertTx(ctx, tx, flow.DecisionCombineArgs{
		Org: row.OrgID, DecisionID: row.DecisionID,
	}, nil); err != nil {
		return fmt.Errorf("checkrun: enqueue combine: %w", err)
	}
	if err := callComplete(ctx, tx, complete); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("checkrun: commit: %w", err)
	}
	return nil
}
