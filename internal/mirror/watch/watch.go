package watch

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/riverqueue/river"

	"github.com/bulkhead-labs/merge-checkers/internal/alerts"
	"github.com/bulkhead-labs/merge-checkers/internal/queue"
)

// Interval is the fixed River periodic watcher tick in serve.
const Interval = 30 * time.Second

// Defaults mirror settings.MirrorAlert's defaults.
const (
	DefaultAlertFailures = 3
	DefaultAlertLag      = 5 * time.Minute

	minAlertRetry = 30 * time.Second
	maxAlertRetry = 5 * time.Minute
)

// Args is the empty River periodic job args for the mirror watcher.
type Args struct{}

// Kind implements river.JobArgs.
func (Args) Kind() string { return "mirror.watch" }

// InsertOpts implements river.JobArgsWithInsertOpts so the periodic watcher
// runs on the decide queue that serve polls.
func (Args) InsertOpts() river.InsertOpts {
	return river.InsertOpts{
		Queue:       queue.QueueDecide,
		MaxAttempts: 3,
	}
}

// Sender delivers one validated mirror.lag payload. *alerts.Sender implements
// it; tests use a fake.
type Sender interface {
	Send(ctx context.Context, p alerts.Payload) error
}

// Options configures a Watcher.
type Options struct {
	Pool          *pgxpool.Pool
	Sender        Sender // nil = log-only mode
	AlertFailures int
	AlertLag      time.Duration
	Now           func() time.Time
	Logger        *slog.Logger
	IDFunc        func() (string, error)
}

// Watcher evaluates mirror_state against event_heads on each tick and keeps
// per-org active-episode/delivery retry state in memory.
type Watcher struct {
	pool          *pgxpool.Pool
	sender        Sender
	alertFailures int
	alertLag      time.Duration
	now           func() time.Time
	logger        *slog.Logger
	idFunc        func() (string, error)

	mu       sync.Mutex
	episodes map[string]*episode
}

type episode struct {
	trigger     string
	payload     alerts.Payload
	delivered   bool
	attempts    int
	nextAttempt time.Time
}

type snapshot struct {
	Org                 string
	HeadSeq             int64
	MirroredSeq         int64
	LastSuccessAt       pgtype.Timestamptz
	LastError           pgtype.Text
	ConsecutiveFailures int32
	FirstUnmirroredAt   pgtype.Timestamptz
}

// New validates opts and returns a Watcher.
func New(opts Options) (*Watcher, error) {
	if opts.Pool == nil {
		return nil, errors.New("watch: database pool is required")
	}
	failures := opts.AlertFailures
	if failures == 0 {
		failures = DefaultAlertFailures
	}
	if failures < 1 || failures > 1000 {
		return nil, errors.New("watch: MC_MIRROR_ALERT_FAILURES out of range")
	}
	lag := opts.AlertLag
	if lag == 0 {
		lag = DefaultAlertLag
	}
	if lag < time.Second || lag > 24*time.Hour {
		return nil, errors.New("watch: MC_MIRROR_ALERT_LAG out of range")
	}
	now := opts.Now
	if now == nil {
		now = time.Now
	}
	logger := opts.Logger
	if logger == nil {
		logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	idFunc := opts.IDFunc
	if idFunc == nil {
		idFunc = randomAlertID
	}
	return &Watcher{
		pool:          opts.Pool,
		sender:        opts.Sender,
		alertFailures: failures,
		alertLag:      lag,
		now:           now,
		logger:        logger,
		idFunc:        idFunc,
		episodes:      make(map[string]*episode),
	}, nil
}

func randomAlertID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", errors.New("watch: random alert id failed")
	}
	return hex.EncodeToString(b[:]), nil
}

func retryDelay(attempt int) time.Duration {
	if attempt < 1 {
		attempt = 1
	}
	d := minAlertRetry
	for i := 1; i < attempt && d < maxAlertRetry; i++ {
		d *= 2
		if d > maxAlertRetry {
			d = maxAlertRetry
		}
	}
	if d > maxAlertRetry {
		d = maxAlertRetry
	}
	return d
}

const snapshotSQL = `
SELECT ms.org_id, eh.seq, ms.last_seq, ms.last_success_at, ms.last_error,
       ms.consecutive_failures, e.at
FROM public.mirror_state AS ms
JOIN public.event_heads AS eh ON eh.org_id = ms.org_id
LEFT JOIN public.events AS e ON e.org_id = ms.org_id AND e.seq = ms.last_seq + 1
ORDER BY ms.org_id`

func (w *Watcher) readSnapshots(ctx context.Context) ([]snapshot, error) {
	tx, err := w.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	rows, err := tx.Query(ctx, snapshotSQL)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []snapshot
	for rows.Next() {
		var s snapshot
		if err := rows.Scan(&s.Org, &s.HeadSeq, &s.MirroredSeq, &s.LastSuccessAt, &s.LastError,
			&s.ConsecutiveFailures, &s.FirstUnmirroredAt); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

type evaluation struct {
	active              bool
	trigger             string
	verificationFailure bool
	verifyReason        string
	behindBy            int64
	lagSeconds          int64
}

func (w *Watcher) evaluate(s snapshot, now time.Time) evaluation {
	lagSeconds := int64(0)
	lagActive := false
	if s.HeadSeq > s.MirroredSeq && s.FirstUnmirroredAt.Valid {
		d := now.Sub(s.FirstUnmirroredAt.Time)
		if d > 0 {
			lagSeconds = int64(d / time.Second)
		}
		if d > w.alertLag {
			lagActive = true
		}
	}
	inconsistent := s.MirroredSeq > s.HeadSeq || (s.HeadSeq > s.MirroredSeq && !s.FirstUnmirroredAt.Valid)
	verifyActive := s.LastError.Valid && strings.HasPrefix(s.LastError.String, "verify:")
	verifyReason := ""
	if verifyActive {
		rest := strings.TrimPrefix(s.LastError.String, "verify:")
		if i := strings.IndexByte(rest, ' '); i >= 0 {
			rest = rest[:i]
		}
		if alerts.IsClosedVerifyReason(rest) {
			verifyReason = rest
		}
	}
	var ev evaluation
	if s.HeadSeq > s.MirroredSeq {
		ev.behindBy = s.HeadSeq - s.MirroredSeq
	}
	ev.lagSeconds = lagSeconds
	switch {
	case inconsistent:
		ev.active = true
		ev.trigger = alerts.TriggerVerificationFailure
		ev.verificationFailure = true
		ev.verifyReason = "mirror_state_inconsistent"
	case verifyActive:
		ev.active = true
		ev.trigger = alerts.TriggerVerificationFailure
		ev.verificationFailure = true
		ev.verifyReason = verifyReason
	case int(s.ConsecutiveFailures) >= w.alertFailures:
		ev.active = true
		ev.trigger = alerts.TriggerConsecutiveFailures
	case lagActive:
		ev.active = true
		ev.trigger = alerts.TriggerLag
	}
	return ev
}

// RunOnce performs one evaluation tick. Alert delivery failures are logged
// sanitized and never returned; only a database read failure is returned so
// tests can observe it, while Worker.Work always swallows it for serve.
func (w *Watcher) RunOnce(ctx context.Context) error {
	if w == nil || w.pool == nil {
		return errors.New("watch: watcher is not configured")
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	snaps, err := w.readSnapshots(ctx)
	if err != nil {
		w.logger.Warn("mirror watcher evaluation failed", "error", "database_read_failed")
		return err
	}
	now := w.now().UTC()
	seen := make(map[string]bool, len(snaps))
	for _, snap := range snaps {
		seen[snap.Org] = true
		w.evaluateOrg(ctx, snap, now)
	}
	// Clean orgs that disappeared from the snapshot also drop episode state.
	for org := range w.episodes {
		if !seen[org] {
			delete(w.episodes, org)
		}
	}
	return nil
}

func (w *Watcher) evaluateOrg(ctx context.Context, snap snapshot, now time.Time) {
	ev := w.evaluate(snap, now)
	if !ev.active {
		if _, had := w.episodes[snap.Org]; had {
			w.logger.Info("mirror alert cleared", "org", snap.Org)
		}
		delete(w.episodes, snap.Org)
		return
	}
	ep := w.episodes[snap.Org]
	if ep == nil || ep.trigger != ev.trigger {
		id, err := w.idFunc()
		if err != nil {
			w.logger.Warn("mirror alert id generation failed", "org", snap.Org, "error", "id_generation_failed")
			return
		}
		var lastSuccess *string
		if snap.LastSuccessAt.Valid {
			v := snap.LastSuccessAt.Time.UTC().Format(alerts.AtLayout)
			lastSuccess = &v
		}
		payload := alerts.Payload{
			V:                   1,
			Type:                alerts.EventMirrorLag,
			AlertID:             id,
			Org:                 snap.Org,
			OccurredAt:          now.Format(alerts.AtLayout),
			Trigger:             ev.trigger,
			VerificationFailure: ev.verificationFailure,
			HeadSeq:             snap.HeadSeq,
			MirroredSeq:         snap.MirroredSeq,
			BehindBy:            ev.behindBy,
			LagSeconds:          ev.lagSeconds,
			ConsecutiveFailures: int64(snap.ConsecutiveFailures),
			LastSuccessAt:       lastSuccess,
			VerifyReason:        ev.verifyReason,
			Message:             alerts.MessageMirrorLag,
		}
		if err := alerts.ValidatePayload(payload); err != nil {
			w.logger.Warn("mirror alert payload rejected", "org", snap.Org, "error", "payload_invalid")
			return
		}
		ep = &episode{trigger: ev.trigger, payload: payload}
		w.episodes[snap.Org] = ep
	}
	if w.sender == nil {
		if !ep.delivered {
			ep.delivered = true
			w.logger.Warn("mirror alert log-only",
				"org", snap.Org, "trigger", ep.trigger,
				"head_seq", snap.HeadSeq, "mirrored_seq", snap.MirroredSeq,
				"behind_by", ev.behindBy, "lag_seconds", ev.lagSeconds,
				"consecutive_failures", snap.ConsecutiveFailures)
		}
		return
	}
	if ep.delivered {
		return
	}
	if !ep.nextAttempt.IsZero() && now.Before(ep.nextAttempt) {
		return
	}
	if err := w.sender.Send(ctx, ep.payload); err != nil {
		ep.attempts++
		delay := retryDelay(ep.attempts)
		ep.nextAttempt = now.Add(delay)
		w.logger.Warn("mirror alert delivery failed",
			"org", snap.Org, "trigger", ep.trigger, "attempt", ep.attempts,
			"next_retry_seconds", int64(delay/time.Second))
		return
	}
	ep.delivered = true
	ep.nextAttempt = time.Time{}
	w.logger.Info("mirror alert delivered", "org", snap.Org, "trigger", ep.trigger)
}

// Worker is the River periodic mirror watcher worker. Work never returns an
// error to River/serve: database and delivery failures are logged sanitized
// and the next tick tries again.
type Worker struct {
	river.WorkerDefaults[Args]
	Watcher *Watcher
	Logger  *slog.Logger
}

// Work runs one watcher tick and always returns nil.
func (w *Worker) Work(ctx context.Context, _ *river.Job[Args]) error {
	if w == nil || w.Watcher == nil {
		return nil
	}
	if err := w.Watcher.RunOnce(ctx); err != nil {
		logger := w.Logger
		if logger == nil {
			logger = slog.New(slog.NewTextHandler(io.Discard, nil))
		}
		logger.Warn("mirror watcher tick failed", "error", "evaluation_failed")
	}
	return nil
}

// NewPeriodicJob returns serve's fixed 30-second periodic mirror watcher job.
func NewPeriodicJob() *river.PeriodicJob {
	return river.NewPeriodicJob(
		river.PeriodicInterval(Interval),
		func() (river.JobArgs, *river.InsertOpts) { return Args{}, nil },
		&river.PeriodicJobOpts{ID: "mirror-watch", RunOnStart: true},
	)
}
