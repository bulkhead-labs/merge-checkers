// Package mirror implements the optional off-host event-log mirror exporter:
// verified keyset reads from Postgres, bounded Parquet segment streaming to
// write-once S3 objects (single conditional PUT or multipart), manifest commit
// point, anchor, and a single-transaction CAS checkpoint in mirror_state.
package mirror

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/mirror/format"
	"github.com/bulkhead-labs/merge-checkers/internal/s3"
	"github.com/bulkhead-labs/merge-checkers/internal/settings"
	"github.com/bulkhead-labs/merge-checkers/internal/store/queries"
)

// WriterVersion is the manifest writer_version emitted by this exporter,
// matching the approved format test vectors.
const WriterVersion = "mc 0.1.0"

const masterPageSize = 500

// Options configures an Exporter. Pool must connect as mc_mirror (the command
// boundary enforces the session role); Client carries the prefix-scoped S3
// credentials. Now, Sleep, SegmentID and Jitter are injectable for tests; there
// is no environment or flag bypass.
type Options struct {
	Pool          *pgxpool.Pool
	Client        *s3.Client
	Layout        format.KeyLayout
	Settings      settings.Mirror
	WriterVersion string
	Logger        *slog.Logger
	Now           func() time.Time
	Sleep         func(context.Context, time.Duration) error
	SegmentID     func() (string, error)
	Jitter        func() float64
}

// Exporter is the mirror exporter for all orgs discovered from Postgres.
type Exporter struct {
	pool          *pgxpool.Pool
	client        *s3.Client
	layout        format.KeyLayout
	settings      settings.Mirror
	writerVersion string
	logger        *slog.Logger
	now           func() time.Time
	sleep         func(context.Context, time.Duration) error
	segmentID     func() (string, error)
	jitter        func() float64
}

// New validates opts and builds an Exporter.
func New(opts Options) (*Exporter, error) {
	if opts.Pool == nil {
		return nil, errors.New("mirror: database pool is required")
	}
	if opts.Client == nil {
		return nil, errors.New("mirror: S3 client is required")
	}
	if err := opts.Layout.Validate(); err != nil {
		return nil, fmt.Errorf("mirror: invalid key layout: %w", err)
	}
	if err := opts.Settings.Validate(); err != nil {
		return nil, fmt.Errorf("mirror: %w", err)
	}
	wv := opts.WriterVersion
	if wv == "" {
		wv = WriterVersion
	}
	logger := opts.Logger
	if logger == nil {
		logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	now := opts.Now
	if now == nil {
		now = time.Now
	}
	sleep := opts.Sleep
	if sleep == nil {
		sleep = sleepContext
	}
	segID := opts.SegmentID
	if segID == nil {
		segID = randomSegmentID
	}
	jitter := opts.Jitter
	if jitter == nil {
		jitter = randomJitter
	}
	return &Exporter{
		pool:          opts.Pool,
		client:        opts.Client,
		layout:        opts.Layout,
		settings:      opts.Settings,
		writerVersion: wv,
		logger:        logger,
		now:           now,
		sleep:         sleep,
		segmentID:     segID,
		jitter:        jitter,
	}, nil
}

func sleepContext(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func randomSegmentID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", errors.New("mirror: random segment id failed")
	}
	return hex.EncodeToString(b[:]), nil
}

func randomJitter() float64 {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return 0.5
	}
	return float64(binary.BigEndian.Uint64(b[:])) / (1 << 64)
}

// backoffDelay returns the bounded exponential backoff with jitter for retry
// attempt (0-based): 1s, 2s, 4s, ... capped at 5 minutes, plus up to 50% of
// the base jitter while never exceeding the 1s..5m bounds.
func backoffDelay(attempt int, jitter float64) time.Duration {
	const base = time.Second
	const max = 5 * time.Minute
	if attempt < 0 {
		attempt = 0
	}
	if jitter < 0 {
		jitter = 0
	}
	if jitter >= 1 {
		jitter = 1 - 1e-9
	}
	d := base
	for i := 0; i < attempt && d < max; i++ {
		d *= 2
		if d > max {
			d = max
			break
		}
	}
	if d > max {
		d = max
	}
	extra := time.Duration(float64(d) * 0.5 * jitter)
	if d+extra > max {
		extra = max - d
	}
	delay := d + extra
	if delay < base {
		delay = base
	}
	if delay > max {
		delay = max
	}
	return delay
}

// listOrgs discovers orgs with events/heads in a single repeatable-read
// read-only snapshot.
func (e *Exporter) listOrgs(ctx context.Context) ([]string, error) {
	tx, err := e.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	return queries.New(tx).ListOrgs(ctx)
}

// tryLock acquires one dedicated connection and the per-org session advisory
// lock. If another exporter holds it, the connection is released and ok is
// false so discovery can retry later.
func (e *Exporter) tryLock(ctx context.Context, org string) (conn *pgxpool.Conn, ok bool, err error) {
	conn, err = e.pool.Acquire(ctx)
	if err != nil {
		return nil, false, err
	}
	if err := conn.QueryRow(ctx,
		`SELECT pg_try_advisory_lock(hashtextextended('mc_mirror:' || $1::text, 0))`, org,
	).Scan(&ok); err != nil {
		conn.Release()
		return nil, false, err
	}
	if !ok {
		conn.Release()
		return nil, false, nil
	}
	return conn, true, nil
}

func releaseOrgLock(org string, conn *pgxpool.Conn) {
	if conn == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, _ = conn.Exec(ctx, `SELECT pg_advisory_unlock(hashtextextended('mc_mirror:' || $1::text, 0))`, org)
	conn.Release()
}

// Run discovers orgs and runs one advisory-locked exporter per org until ctx
// is canceled, returning nil on a clean stop. New orgs are discovered on each
// poll interval; an org already being handled is skipped, and an org whose
// lock is held by another process is retried on the next discovery.
func (e *Exporter) Run(ctx context.Context) error {
	active := make(map[string]bool)
	done := make(chan string, 64)
	var wg sync.WaitGroup

	discover := func() {
		orgs, err := e.listOrgs(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			e.logger.Warn("mirror org discovery failed", "error", sanitizeError(err, "discover orgs"))
			return
		}
		for _, org := range orgs {
			if active[org] {
				continue
			}
			conn, ok, err := e.tryLock(ctx, org)
			if err != nil {
				if ctx.Err() != nil {
					return
				}
				e.logger.Warn("mirror org lock failed", "org", org, "error", sanitizeError(err, "acquire org lock"))
				continue
			}
			if !ok {
				e.logger.Info("mirror org locked by another exporter", "org", org)
				continue
			}
			active[org] = true
			wg.Add(1)
			go func(org string, conn *pgxpool.Conn) {
				defer wg.Done()
				e.runOrg(ctx, org, conn)
				select {
				case done <- org:
				case <-ctx.Done():
				}
			}(org, conn)
		}
	}

	discover()
	ticker := time.NewTicker(e.settings.PollInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			wg.Wait()
			return nil
		case org := <-done:
			delete(active, org)
		case <-ticker.C:
			discover()
		}
	}
}

type mirrorState struct {
	lastSeq  int64
	lastHash [32]byte
}

type orgRunner struct {
	exp    *Exporter
	org    string
	db     *pgx.Conn
	logger *slog.Logger
	state  mirrorState
}

type segmentPlan struct {
	firstSeq  int64
	lastSeq   int64
	count     int64
	bodyBytes int64
	firstAt   time.Time
	lastAt    time.Time
	segmentID string
	dataKey   string
	caughtUp  bool
}

func (e *Exporter) runOrg(ctx context.Context, org string, conn *pgxpool.Conn) {
	defer releaseOrgLock(org, conn)
	db := conn.Conn()
	r := &orgRunner{
		exp:    e,
		org:    org,
		db:     db,
		logger: e.logger,
	}
	r.logger.Info("mirror org runner started", "org", org)
	attempt := 0
	for {
		if ctx.Err() != nil {
			return
		}
		if err := queries.New(db).EnsureMirrorState(ctx, org); err == nil {
			if st, lerr := r.loadState(ctx); lerr == nil {
				r.state = st
				break
			} else {
				err = lerr
				r.logStateOnlyFailure(ctx, lerr, "ensure mirror state", attempt)
				attempt++
				if !r.sleepBackoff(ctx, attempt-1) {
					return
				}
				continue
			}
		} else {
			if ctx.Err() != nil {
				return
			}
			r.logger.Warn("mirror failure", "org", org, "error", sanitizeError(err, "ensure mirror state"))
			attempt++
			if !r.sleepBackoff(ctx, attempt-1) {
				return
			}
			continue
		}
	}

	reconcileNeeded := true
	for {
		if ctx.Err() != nil {
			return
		}
		if reconcileNeeded {
			if err := r.reconcile(ctx); err != nil {
				if ctx.Err() != nil {
					return
				}
				next, ok := r.handleFailure(ctx, err, "reconcile", attempt)
				if !ok {
					return
				}
				attempt = next
				reconcileNeeded = true
				continue
			}
			reconcileNeeded = false
		}
		if err := r.exportPass(ctx); err != nil {
			if ctx.Err() != nil {
				return
			}
			next, ok := r.handleFailure(ctx, err, "export", attempt)
			if !ok {
				return
			}
			attempt = next
			reconcileNeeded = true
			continue
		}
		attempt = 0
		if err := e.sleep(ctx, e.settings.PollInterval); err != nil {
			return
		}
	}
}

func (r *orgRunner) logStateOnlyFailure(ctx context.Context, err error, phase string, attempt int) {
	msg := sanitizeError(err, phase)
	r.logger.Warn("mirror failure", "org", r.org, "error", msg)
	_ = ctx
}

func (r *orgRunner) sleepBackoff(ctx context.Context, attempt int) bool {
	delay := backoffDelay(attempt, r.exp.jitter())
	if delay < time.Second {
		delay = time.Second
	}
	if delay > 5*time.Minute {
		delay = 5 * time.Minute
	}
	r.logger.Info("mirror retry", "org", r.org, "delay", delay.String())
	return r.exp.sleep(ctx, delay) == nil
}

func (r *orgRunner) handleFailure(ctx context.Context, err error, phase string, attempt int) (int, bool) {
	msg := sanitizeError(err, phase)
	r.logger.Warn("mirror failure", "org", r.org, "error", msg)
	if rerr := queries.New(r.db).RecordMirrorFailure(ctx, queries.RecordMirrorFailureParams{
		OrgID:         r.org,
		LastAttemptAt: pgtype.Timestamptz{Time: r.exp.now().UTC(), Valid: true},
		LastError:     pgtype.Text{String: msg, Valid: true},
	}); rerr != nil {
		if ctx.Err() != nil {
			return attempt, false
		}
		r.logger.Warn("mirror record failure failed", "org", r.org, "error", sanitizeError(rerr, "record mirror failure"))
	}
	delay := backoffDelay(attempt, r.exp.jitter())
	r.logger.Info("mirror retry", "org", r.org, "delay", delay.String())
	if err := r.exp.sleep(ctx, delay); err != nil {
		return attempt, false
	}
	return attempt + 1, true
}

func (r *orgRunner) loadState(ctx context.Context) (mirrorState, error) {
	row, err := queries.New(r.db).GetMirrorState(ctx, r.org)
	if err != nil {
		return mirrorState{}, err
	}
	if len(row.LastHash) != 32 {
		return mirrorState{}, &mirrorError{phase: "load mirror state", detail: "invalid last_hash length"}
	}
	var st mirrorState
	st.lastSeq = row.LastSeq
	copy(st.lastHash[:], row.LastHash)
	return st, nil
}

func (r *orgRunner) formatLimits() format.Limits {
	return format.Limits{
		SegmentMaxEvents:    r.exp.settings.SegmentMaxEvents,
		SegmentMaxBodyBytes: r.exp.settings.SegmentMaxBytes,
		RowGroupMaxRows:     r.exp.settings.RowGroupMaxRows,
		RowGroupMaxBytes:    r.exp.settings.RowGroupMaxBytes,
	}
}

func (r *orgRunner) readPage(ctx context.Context, cursor int64) ([]queries.Event, queries.EventHead, error) {
	tx, err := r.db.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return nil, queries.EventHead{}, err
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	q := queries.New(tx)
	head, err := q.GetHead(ctx, r.org)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, head, &verifyError{reason: events.ReasonHeadMissing, seq: 0}
		}
		return nil, head, err
	}
	if len(head.Hash) != 32 {
		return nil, head, &verifyError{reason: events.ReasonHeadMismatch, seq: head.Seq}
	}
	rows, err := q.EventsPage(ctx, queries.EventsPageParams{
		OrgID: r.org,
		Seq:   cursor,
		Limit: masterPageSize,
	})
	if err != nil {
		return nil, head, err
	}
	return rows, head, nil
}

func verifyHead(org string, cursor int64, prev [32]byte, head queries.EventHead) error {
	if len(head.Hash) != 32 {
		return &verifyError{reason: events.ReasonHeadMismatch, seq: head.Seq}
	}
	if cursor < head.Seq {
		return &verifyError{reason: events.ReasonTailTruncated, seq: cursor + 1}
	}
	if cursor > head.Seq {
		return &verifyError{reason: events.ReasonHeadMismatch, seq: head.Seq + 1}
	}
	if !bytes.Equal(prev[:], head.Hash) {
		return &verifyError{reason: events.ReasonHeadMismatch, seq: cursor}
	}
	return nil
}

func verifyPlanHead(plan *segmentPlan, lastHash [32]byte, haveLastHash bool, head queries.EventHead) error {
	if len(head.Hash) != 32 {
		return &verifyError{reason: events.ReasonHeadMismatch, seq: head.Seq}
	}
	if plan.lastSeq < head.Seq {
		return &verifyError{reason: events.ReasonTailTruncated, seq: plan.lastSeq + 1}
	}
	if plan.lastSeq > head.Seq {
		return &verifyError{reason: events.ReasonHeadMismatch, seq: head.Seq + 1}
	}
	if !haveLastHash || !bytes.Equal(lastHash[:], head.Hash) {
		return &verifyError{reason: events.ReasonHeadMismatch, seq: plan.lastSeq}
	}
	return nil
}

func (r *orgRunner) finalizePlan(plan *segmentPlan) (*segmentPlan, error) {
	if plan == nil || plan.count == 0 {
		return plan, nil
	}
	id, err := r.exp.segmentID()
	if err != nil {
		return nil, err
	}
	if len(id) != format.SegmentIDHexLen {
		return nil, &mirrorError{phase: "segment id", detail: "invalid generated segment id"}
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return nil, &mirrorError{phase: "segment id", detail: "invalid generated segment id"}
		}
	}
	plan.segmentID = id
	date := plan.firstAt.UTC().Format(format.DateLayout)
	dataKey, err := r.exp.layout.DataKey(r.org, plan.firstSeq, plan.lastSeq, id, date)
	if err != nil {
		return nil, err
	}
	plan.dataKey = dataKey
	return plan, nil
}

// planSegment determines the exact contiguous seq range and key for the next
// segment before any Parquet bytes are written, so the write-once data key is
// known when the streaming multipart upload starts. Bounds are the configured
// event/body limits and open time; when the log is exhausted the segment is
// marked caughtUp and closed after export.
func (r *orgRunner) planSegment(ctx context.Context, cursor int64, prev [32]byte) (*segmentPlan, error) {
	var plan *segmentPlan
	var openedAt time.Time
	var lastHash [32]byte
	haveLastHash := false
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		rows, head, err := r.readPage(ctx, cursor)
		if err != nil {
			return nil, err
		}
		if len(rows) == 0 {
			if plan == nil {
				if err := verifyHead(r.org, cursor, prev, head); err != nil {
					return nil, err
				}
				return &segmentPlan{caughtUp: true}, nil
			}
			if err := verifyPlanHead(plan, lastHash, haveLastHash, head); err != nil {
				return nil, err
			}
			plan.caughtUp = true
			return r.finalizePlan(plan)
		}
		for _, row := range rows {
			if plan == nil {
				openedAt = r.exp.now()
			} else if r.exp.now().Sub(openedAt) >= r.exp.settings.SegmentMaxOpen {
				return r.finalizePlan(plan)
			}
			bodyLen := int64(len(row.Body))
			if plan == nil && bodyLen > r.exp.settings.SegmentMaxBytes {
				return nil, &mirrorError{phase: "segment limits", detail: "single event exceeds segment byte limit"}
			}
			if plan != nil && (plan.count+1 > r.exp.settings.SegmentMaxEvents || plan.bodyBytes+bodyLen > r.exp.settings.SegmentMaxBytes) {
				return r.finalizePlan(plan)
			}
			if plan == nil {
				plan = &segmentPlan{
					firstSeq: row.Seq,
					firstAt:  row.At.UTC(),
				}
			}
			plan.lastSeq = row.Seq
			plan.lastAt = row.At.UTC()
			plan.bodyBytes += bodyLen
			plan.count++
			if len(row.Hash) == 32 {
				copy(lastHash[:], row.Hash)
				haveLastHash = true
			} else {
				haveLastHash = false
			}
			cursor = row.Seq
		}
		if len(rows) < masterPageSize {
			if err := verifyPlanHead(plan, lastHash, haveLastHash, head); err != nil {
				return nil, err
			}
			plan.caughtUp = true
			return r.finalizePlan(plan)
		}
	}
}

func (r *orgRunner) exportPass(ctx context.Context) error {
	for {
		plan, err := r.planSegment(ctx, r.state.lastSeq, r.state.lastHash)
		if err != nil {
			return err
		}
		if plan == nil || plan.count == 0 {
			return nil
		}
		if err := r.exportSegment(ctx, plan); err != nil {
			return err
		}
		if plan.caughtUp {
			return nil
		}
	}
}

func (r *orgRunner) exportSegment(ctx context.Context, plan *segmentPlan) (err error) {
	pw := newPartWriter(
		ctx,
		r.exp.client,
		plan.dataKey,
		int(r.exp.settings.PartBytes),
		"application/octet-stream",
		map[string]string{"mc-segment-id": plan.segmentID},
		nil,
	)
	segWriter, err := format.NewSegmentWriter(pw, format.WriterOptions{
		Org:       r.org,
		SegmentID: plan.segmentID,
		Limits:    r.formatLimits(),
	})
	if err != nil {
		pw.discard()
		return err
	}
	defer func() {
		if err != nil {
			pw.discard()
		}
	}()

	cursor := r.state.lastSeq
	prev := r.state.lastHash
	for cursor < plan.lastSeq {
		if err := ctx.Err(); err != nil {
			return err
		}
		rows, _, err := r.readPage(ctx, cursor)
		if err != nil {
			return err
		}
		if len(rows) == 0 {
			return &verifyError{reason: events.ReasonTailTruncated, seq: cursor + 1}
		}
		for _, row := range rows {
			if cursor >= plan.lastSeq {
				break
			}
			expected := cursor + 1
			ev, reason := events.VerifyRow(row, r.org, expected, prev)
			if reason != "" {
				bad := expected
				if reason != events.ReasonSeqGap {
					bad = row.Seq
				}
				return &verifyError{reason: reason, seq: bad}
			}
			if ev.Writer != "mc_app" && ev.Writer != "mc_signer" {
				return &verifyError{reason: events.ReasonColumnMismatch, seq: ev.Seq}
			}
			if ev.Seq > plan.lastSeq {
				return &verifyError{reason: events.ReasonSeqGap, seq: plan.lastSeq + 1}
			}
			if err := segWriter.WriteEvent(ev); err != nil {
				return err
			}
			cursor = ev.Seq
			prev = ev.Hash
		}
	}
	if cursor != plan.lastSeq {
		return &verifyError{reason: events.ReasonTailTruncated, seq: cursor + 1}
	}

	result, err := segWriter.Close()
	if err != nil {
		return err
	}
	dataBytes, dataSHA, err := pw.Close()
	if err != nil {
		return err
	}
	if dataBytes != result.ObjectBytes || dataSHA != result.ObjectSHA256 {
		return &mirrorError{phase: "segment export", detail: "data object hash mismatch"}
	}
	if result.FirstSeq != plan.firstSeq || result.LastSeq != plan.lastSeq || result.Count != plan.count {
		return &mirrorError{phase: "segment export", detail: "segment plan mismatch"}
	}

	sealedAt := r.exp.now().UTC().Truncate(time.Microsecond)
	if sealedAt.Before(result.LastAt.UTC()) {
		sealedAt = result.LastAt.UTC().Truncate(time.Microsecond)
	}
	manifest, err := format.BuildManifest(result.Summary, result.ObjectBytes, result.ObjectSHA256, r.exp.writerVersion, sealedAt, r.exp.layout.Prefix)
	if err != nil {
		return err
	}
	if manifest.ObjectKey != plan.dataKey {
		return &mirrorError{phase: "segment export", detail: "data key does not match manifest layout"}
	}
	manifestKey, anchorKey, err := manifestObjectKeys(manifest, r.exp.layout)
	if err != nil {
		return err
	}
	manifestBytes, err := manifest.CanonicalBytes()
	if err != nil {
		return err
	}
	if err := putWriteOnce(ctx, r.exp.client, manifestKey, manifestBytes, "application/json", format.MaxManifestBytes); err != nil {
		return err
	}
	anchor, err := format.BuildAnchor(manifest, r.exp.layout.Prefix)
	if err != nil {
		return err
	}
	anchorBytes, err := anchor.CanonicalBytes()
	if err != nil {
		return err
	}
	if err := putWriteOnce(ctx, r.exp.client, anchorKey, anchorBytes, "application/json", format.MaxAnchorBytes); err != nil {
		return err
	}
	oldSeq := r.state.lastSeq
	if err := r.advanceState(ctx, oldSeq, manifest, manifestKey, anchorKey); err != nil {
		return err
	}
	r.logger.Info("mirror segment committed",
		"org", r.org,
		"first_seq", manifest.FirstSeq,
		"last_seq", manifest.LastSeq,
		"count", manifest.Count,
		"data_key", manifest.ObjectKey,
		"manifest_key", manifestKey,
		"anchor_key", anchorKey,
		"object_bytes", manifest.ObjectBytes,
		"object_sha256", manifest.ObjectSHA256)
	return nil
}
