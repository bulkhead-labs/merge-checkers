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

const (
	masterPageSize        = 500
	sessionConnectTimeout = 10 * time.Second
	sessionOpTimeout      = 10 * time.Second
	// maxOrgRunners caps concurrent per-org dedicated session connections so
	// the exporter never opens an unbounded number of Postgres connections.
	maxOrgRunners = 16
)

// Planning reads only bounded metadata (seq/at/hash/body length), never event
// bodies. Export streams the exact planned seq range one row at a time.
const eventsMetaPageSQL = `
SELECT seq, at, hash, octet_length(body)::bigint
FROM public.events
WHERE org_id = $1 AND seq > $2
ORDER BY seq ASC
LIMIT $3`

const eventsRangePageSQL = `
SELECT org_id, seq, at, type, actor, subject, writer, body, prev_hash, hash
FROM public.events
WHERE org_id = $1 AND seq > $2 AND seq <= $3
ORDER BY seq ASC
LIMIT $4`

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

func closeSessionConn(conn *pgx.Conn) {
	if conn == nil || conn.IsClosed() {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = conn.Close(ctx)
}

// maxOrgRunners returns the bounded number of concurrent per-org session
// connections: the pool's MaxConns capped at maxOrgRunners, and at least one.
func (e *Exporter) maxOrgRunners() int {
	n := 1
	if cfg := e.pool.Config(); cfg != nil {
		if int(cfg.MaxConns) > n {
			n = int(cfg.MaxConns)
		}
	}
	if n > maxOrgRunners {
		n = maxOrgRunners
	}
	return n
}

// tryLock opens a dedicated session connection outside the discovery query
// pool (using the pool's mc_mirror connection config) and takes the per-org
// session advisory lock with bounded connect/lock timeouts. If another
// exporter holds the lock, the dedicated connection is closed and ok is false.
func (e *Exporter) tryLock(ctx context.Context, org string) (conn *pgx.Conn, ok bool, err error) {
	cfg := e.pool.Config().ConnConfig.Copy()
	connectCtx, cancel := context.WithTimeout(ctx, sessionConnectTimeout)
	conn, err = pgx.ConnectConfig(connectCtx, cfg)
	cancel()
	if err != nil {
		return nil, false, err
	}
	lockCtx, cancelLock := context.WithTimeout(ctx, sessionOpTimeout)
	defer cancelLock()
	if err := conn.QueryRow(lockCtx,
		`SELECT pg_try_advisory_lock(hashtextextended('mc_mirror:' || $1::text, 0))`, org,
	).Scan(&ok); err != nil {
		closeSessionConn(conn)
		return nil, false, err
	}
	if !ok {
		closeSessionConn(conn)
		return nil, false, nil
	}
	return conn, true, nil
}

// releaseOrgLock unlocks the per-org advisory lock and closes the dedicated
// session connection. Dedicated session connections are never returned to a
// pool; if pg_advisory_unlock errors or reports false, closing the connection
// is the required destroy path so a held lock cannot leak into reusable
// session state.
func releaseOrgLock(org string, conn *pgx.Conn) {
	if conn == nil {
		return
	}
	if !conn.IsClosed() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		var unlocked bool
		err := conn.QueryRow(ctx,
			`SELECT pg_advisory_unlock(hashtextextended('mc_mirror:' || $1::text, 0))`, org,
		).Scan(&unlocked)
		cancel()
		if err != nil || !unlocked {
			// Fail safe: destroy the session connection so any lock state
			// cannot be reused; dedicated connections are never pooled.
			closeSessionConn(conn)
			return
		}
	}
	closeSessionConn(conn)
}

type sessionResult struct {
	org     string
	err     error
	phase   string
	locked  bool
	preLock bool
}

type orgSchedule struct {
	attempt       int
	needReconcile bool
	active        bool
	pending       bool
	waiting       bool
}

// Run discovers orgs and runs short-lived advisory-locked exporter sessions
// until ctx is canceled, returning nil on a clean stop. Each session uses a
// dedicated session connection outside the discovery pool and is capped by
// maxOrgRunners, so discovery and listOrgs always retain pool capacity and
// every org (including orgs beyond the pool's MaxConns) makes progress. New
// orgs are discovered on each poll interval; an org already active or
// sleeping between passes is skipped, and an org whose lock is held by another
// process is retried on the next discovery.
func (e *Exporter) Run(ctx context.Context) error {
	schedules := make(map[string]*orgSchedule)
	pending := make([]string, 0)
	active := 0
	maxRunners := e.maxOrgRunners()
	done := make(chan sessionResult, maxRunners+1)
	wake := make(chan string, 64)
	var wg sync.WaitGroup

	ensure := func(org string) *orgSchedule {
		st := schedules[org]
		if st == nil {
			st = &orgSchedule{needReconcile: true}
			schedules[org] = st
		}
		return st
	}
	enqueue := func(org string) {
		st := ensure(org)
		if st.active || st.pending || st.waiting {
			return
		}
		st.pending = true
		pending = append(pending, org)
	}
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
			enqueue(org)
		}
	}
	spawnSleep := func(org string, delay time.Duration) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := e.sleep(ctx, delay); err != nil {
				return
			}
			select {
			case wake <- org:
			case <-ctx.Done():
			}
		}()
	}
	launch := func() {
		for active < maxRunners && len(pending) > 0 {
			org := pending[0]
			pending = pending[1:]
			st := ensure(org)
			st.pending = false
			if st.active || st.waiting {
				continue
			}
			st.active = true
			active++
			needReconcile := st.needReconcile
			wg.Add(1)
			go func(org string, needReconcile bool) {
				defer wg.Done()
				res := e.runOrgSession(ctx, org, needReconcile)
				select {
				case done <- res:
				case <-ctx.Done():
				}
			}(org, needReconcile)
		}
	}
	handle := func(res sessionResult) {
		st := ensure(res.org)
		if st.active {
			st.active = false
			if active > 0 {
				active--
			}
		}
		if res.locked || res.preLock {
			// A held lock is retried by the next discovery tick; a lock/connect
			// error is also left to the discovery tick without recording a
			// mirror failure against the org's checkpoint.
			return
		}
		if res.err != nil {
			if ctx.Err() != nil {
				return
			}
			st.attempt++
			st.needReconcile = true
			st.waiting = true
			delay := backoffDelay(st.attempt-1, e.jitter())
			e.logger.Info("mirror retry", "org", res.org, "delay", delay.String())
			spawnSleep(res.org, delay)
			return
		}
		st.attempt = 0
		st.needReconcile = false
		st.waiting = true
		spawnSleep(res.org, e.settings.PollInterval)
	}

	discover()
	launch()
	ticker := time.NewTicker(e.settings.PollInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			wg.Wait()
			return nil
		case res := <-done:
			handle(res)
			launch()
		case org := <-wake:
			st := ensure(org)
			st.waiting = false
			enqueue(org)
			launch()
		case <-ticker.C:
			discover()
			launch()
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

// runOrgSession performs one advisory-locked reconcile/export/healthy pass on
// a dedicated session connection outside the query pool. The connection is
// always closed and the advisory lock released on return.
func (e *Exporter) runOrgSession(ctx context.Context, org string, needReconcile bool) sessionResult {
	conn, ok, err := e.tryLock(ctx, org)
	if err != nil {
		if ctx.Err() == nil {
			e.logger.Warn("mirror org lock failed", "org", org, "error", sanitizeError(err, "acquire org lock"))
		}
		return sessionResult{org: org, err: err, phase: "acquire org lock", preLock: true}
	}
	if !ok {
		e.logger.Info("mirror org locked by another exporter", "org", org)
		return sessionResult{org: org, locked: true}
	}
	defer releaseOrgLock(org, conn)
	r := &orgRunner{
		exp:    e,
		org:    org,
		db:     conn,
		logger: e.logger,
	}
	if err := r.ensureAndLoad(ctx); err != nil {
		return r.failSession(ctx, err, "ensure mirror state")
	}
	if needReconcile {
		if err := r.reconcile(ctx); err != nil {
			return r.failSession(ctx, err, "reconcile")
		}
	}
	if err := r.exportPass(ctx); err != nil {
		return r.failSession(ctx, err, "export")
	}
	if err := r.markHealthy(ctx); err != nil {
		return r.failSession(ctx, err, "record healthy state")
	}
	return sessionResult{org: org}
}

func (r *orgRunner) ensureAndLoad(ctx context.Context) error {
	if err := queries.New(r.db).EnsureMirrorState(ctx, r.org); err != nil {
		return err
	}
	st, err := r.loadState(ctx)
	if err != nil {
		return err
	}
	r.state = st
	return nil
}

// markHealthy records a successful pass (including caught-up passes that
// commit no new segment) and clears stale failure state while preserving the
// checkpoint fields.
func (r *orgRunner) markHealthy(ctx context.Context) error {
	now := r.exp.now().UTC()
	rows, err := queries.New(r.db).MarkMirrorHealthy(ctx, queries.MarkMirrorHealthyParams{
		OrgID:         r.org,
		LastSuccessAt: pgtype.Timestamptz{Time: now, Valid: true},
	})
	if err != nil {
		return err
	}
	if rows != 1 {
		return &mirrorError{phase: "record healthy state", detail: "mirror state row missing"}
	}
	return nil
}

// failSession records a sanitized failure state (without touching the
// checkpoint) and logs it; backoff sleep is coordinated by Run after the
// session connection is released.
func (r *orgRunner) failSession(ctx context.Context, err error, phase string) sessionResult {
	if ctx.Err() != nil {
		return sessionResult{org: r.org, err: err, phase: phase}
	}
	msg := sanitizeError(err, phase)
	r.logger.Warn("mirror failure", "org", r.org, "error", msg)
	if rerr := queries.New(r.db).RecordMirrorFailure(ctx, queries.RecordMirrorFailureParams{
		OrgID:         r.org,
		LastAttemptAt: pgtype.Timestamptz{Time: r.exp.now().UTC(), Valid: true},
		LastError:     pgtype.Text{String: msg, Valid: true},
	}); rerr != nil {
		if ctx.Err() == nil {
			r.logger.Warn("mirror record failure failed", "org", r.org, "error", sanitizeError(rerr, "record mirror failure"))
		}
	}
	return sessionResult{org: r.org, err: err, phase: phase}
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

type metaRow struct {
	seq       int64
	at        time.Time
	hash      []byte
	bodyBytes int64
}

func (r *orgRunner) readMetaPage(ctx context.Context, cursor int64) ([]metaRow, queries.EventHead, error) {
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
	rows, err := tx.Query(ctx, eventsMetaPageSQL, r.org, cursor, masterPageSize)
	if err != nil {
		return nil, head, err
	}
	defer rows.Close()
	var out []metaRow
	for rows.Next() {
		var row metaRow
		if err := rows.Scan(&row.seq, &row.at, &row.hash, &row.bodyBytes); err != nil {
			return nil, head, err
		}
		out = append(out, row)
	}
	if err := rows.Err(); err != nil {
		return nil, head, err
	}
	return out, head, nil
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
		rows, head, err := r.readMetaPage(ctx, cursor)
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
			if row.seq != cursor+1 {
				return nil, &verifyError{reason: events.ReasonSeqGap, seq: cursor + 1}
			}
			if plan == nil {
				openedAt = r.exp.now()
			} else if r.exp.now().Sub(openedAt) >= r.exp.settings.SegmentMaxOpen {
				return r.finalizePlan(plan)
			}
			bodyLen := row.bodyBytes
			if plan == nil && bodyLen > r.exp.settings.SegmentMaxBytes {
				return nil, &mirrorError{phase: "segment limits", detail: "single event exceeds segment byte limit"}
			}
			if plan != nil && (plan.count+1 > r.exp.settings.SegmentMaxEvents || plan.bodyBytes+bodyLen > r.exp.settings.SegmentMaxBytes) {
				return r.finalizePlan(plan)
			}
			if plan == nil {
				plan = &segmentPlan{
					firstSeq: row.seq,
					firstAt:  row.at.UTC(),
				}
			}
			plan.lastSeq = row.seq
			plan.lastAt = row.at.UTC()
			plan.bodyBytes += bodyLen
			plan.count++
			if len(row.hash) == 32 {
				copy(lastHash[:], row.hash)
				haveLastHash = true
			} else {
				haveLastHash = false
			}
			cursor = row.seq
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

// streamEventRange streams the exact planned seq range (cursor, lastSeq] one
// page and one row at a time from repeatable-read, read-only snapshots,
// invoking fn per row without materializing a full page (and never holding
// more than one event body). The upper seq bound is part of the query so a
// plan can never widen or read past its planned last_seq; missing rows fail
// closed as tail_truncated.
func (r *orgRunner) streamEventRange(ctx context.Context, cursor, lastSeq int64, fn func(queries.Event) error) error {
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		if cursor >= lastSeq {
			return nil
		}
		tx, err := r.db.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
		if err != nil {
			return err
		}
		rows, err := tx.Query(ctx, eventsRangePageSQL, r.org, cursor, lastSeq, masterPageSize)
		if err != nil {
			_ = tx.Rollback(context.Background())
			return err
		}
		pageRows := 0
		for rows.Next() {
			var row queries.Event
			if err := rows.Scan(
				&row.OrgID, &row.Seq, &row.At, &row.Type, &row.Actor, &row.Subject,
				&row.Writer, &row.Body, &row.PrevHash, &row.Hash,
			); err != nil {
				rows.Close()
				_ = tx.Rollback(context.Background())
				return err
			}
			pageRows++
			if err := fn(row); err != nil {
				rows.Close()
				_ = tx.Rollback(context.Background())
				return err
			}
			if row.Seq > cursor {
				cursor = row.Seq
			}
		}
		rowErr := rows.Err()
		rows.Close()
		_ = tx.Rollback(context.Background())
		if rowErr != nil {
			return rowErr
		}
		if pageRows == 0 {
			return &verifyError{reason: events.ReasonTailTruncated, seq: cursor + 1}
		}
		if pageRows < masterPageSize && cursor < lastSeq {
			return &verifyError{reason: events.ReasonTailTruncated, seq: cursor + 1}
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
	if err := r.streamEventRange(ctx, cursor, plan.lastSeq, func(row queries.Event) error {
		if err := ctx.Err(); err != nil {
			return err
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
		if ev.Writer != "mc_app" && ev.Writer != "mc_worker" && ev.Writer != "mc_signer" {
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
		return nil
	}); err != nil {
		return err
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
