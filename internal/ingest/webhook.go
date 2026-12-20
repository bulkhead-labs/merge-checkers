package ingest

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"strings"
	"sync"
	"time"
)

const maxWebhookBody = 1 << 20

// ReceiverOptions configures the GitHub webhook trigger receiver.
type ReceiverOptions struct {
	Secret        string
	Repos         []string
	Service       *Service
	Reconciler    *Reconciler
	ReconcileRepo func(ctx context.Context, repo string) error
	QueueSize     int
	Logger        *slog.Logger
}

type triggerJob struct {
	key       string
	repo      string
	pr        int64
	reconcile bool
}

// Receiver verifies X-Hub-Signature-256 before parsing a delivery and turns
// the payload into a minimal trigger. It never trusts PR fields from the body.
type Receiver struct {
	secret     []byte
	repos      map[string]string
	svc        *Service
	reconciler *Reconciler
	reconcile  func(ctx context.Context, repo string) error
	log        *slog.Logger

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup
	queue  chan triggerJob

	mu      sync.Mutex
	pending map[string]bool
	dirty   map[string]string // lower repo key -> configured repo
	closed  bool
	waiters []chan struct{}
}

// NewReceiver builds a Receiver. An empty secret is refused: there is no
// unauthenticated mode.
func NewReceiver(opts ReceiverOptions) (*Receiver, error) {
	if opts.Secret == "" {
		return nil, errors.New("ingest: webhook secret is required")
	}
	if opts.Service == nil {
		return nil, errors.New("ingest: service is required")
	}
	repos := make(map[string]string, len(opts.Repos))
	for _, full := range opts.Repos {
		owner, name, err := splitRepo(full)
		if err != nil {
			return nil, err
		}
		repos[repoKey(owner, name)] = owner + "/" + name
	}
	size := opts.QueueSize
	if size <= 0 {
		size = 256
	}
	logger := opts.Logger
	if logger == nil {
		logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	ctx, cancel := context.WithCancel(context.Background())
	r := &Receiver{
		secret:     []byte(opts.Secret),
		repos:      repos,
		svc:        opts.Service,
		reconciler: opts.Reconciler,
		reconcile:  opts.ReconcileRepo,
		log:        logger,
		ctx:        ctx,
		cancel:     cancel,
		queue:      make(chan triggerJob, size),
		pending:    map[string]bool{},
		dirty:      map[string]string{},
	}
	r.wg.Add(1)
	go r.run()
	return r, nil
}

// Close stops the trigger worker.
func (r *Receiver) Close() {
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return
	}
	r.closed = true
	r.cancel()
	r.mu.Unlock()
	r.wg.Wait()
}

func (r *Receiver) notifyLocked() {
	for _, ch := range r.waiters {
		close(ch)
	}
	r.waiters = nil
}

func (r *Receiver) enqueue(job triggerJob) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return false
	}
	if r.pending[job.key] {
		return true
	}
	select {
	case r.queue <- job:
		r.pending[job.key] = true
		return true
	default:
		r.dirty[strings.ToLower(job.repo)] = job.repo
		return false
	}
}

func (r *Receiver) finish(job triggerJob) {
	r.mu.Lock()
	delete(r.pending, job.key)
	if len(r.pending) == 0 && len(r.dirty) == 0 {
		r.notifyLocked()
	}
	r.mu.Unlock()
}

func (r *Receiver) popDirty() (triggerJob, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for key, repo := range r.dirty {
		delete(r.dirty, key)
		jk := "repo:" + key
		if r.pending[jk] || r.pending["pr:"+key] {
			// A repo reconcile is already queued; keep the dirty flag for the
			// next pass instead of dropping it.
			r.dirty[key] = repo
			return triggerJob{}, false
		}
		r.pending[jk] = true
		return triggerJob{key: jk, repo: repo, reconcile: true}, true
	}
	return triggerJob{}, false
}

func (r *Receiver) process(job triggerJob) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	if job.reconcile {
		var err error
		if r.reconcile != nil {
			err = r.reconcile(ctx, job.repo)
		} else if r.reconciler != nil {
			err = r.reconciler.TickRepo(ctx, job.repo)
		}
		if err != nil {
			r.log.Debug("ingest: reconcile trigger failed", "repo", job.repo, "error", err)
		}
		return
	}
	if err := r.svc.IngestPR(ctx, job.repo, job.pr); err != nil {
		r.log.Debug("ingest: PR trigger failed", "repo", job.repo, "pr", job.pr, "error", err)
	}
}

func (r *Receiver) run() {
	defer r.wg.Done()
	for {
		var job triggerJob
		select {
		case <-r.ctx.Done():
			return
		case job = <-r.queue:
		}
		r.process(job)
		r.finish(job)
		for {
			r.mu.Lock()
			if len(r.dirty) == 0 {
				r.mu.Unlock()
				break
			}
			r.mu.Unlock()
			dj, ok := r.popDirty()
			if !ok {
				break
			}
			r.process(dj)
			r.finish(dj)
		}
	}
}

// WaitIdle blocks until every queued trigger has been processed.
func (r *Receiver) WaitIdle(ctx context.Context) error {
	for {
		r.mu.Lock()
		if len(r.pending) == 0 && len(r.dirty) == 0 && len(r.queue) == 0 {
			r.mu.Unlock()
			return nil
		}
		ch := make(chan struct{})
		r.waiters = append(r.waiters, ch)
		r.mu.Unlock()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ch:
		}
	}
}

func verifySignature(secret, body []byte, header string) bool {
	const prefix = "sha256="
	if !strings.HasPrefix(header, prefix) {
		return false
	}
	hexPart := header[len(prefix):]
	if len(hexPart) != 64 {
		return false
	}
	for _, c := range hexPart {
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write(body)
	want := prefix + hex.EncodeToString(mac.Sum(nil))
	return hmac.Equal([]byte(header), []byte(want))
}

func (r *Receiver) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	if req.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	ct := req.Header.Get("Content-Type")
	mt, _, err := mime.ParseMediaType(ct)
	if err != nil || !strings.EqualFold(mt, "application/json") {
		http.Error(w, "unsupported media type", http.StatusUnsupportedMediaType)
		return
	}
	if req.ContentLength > maxWebhookBody {
		http.Error(w, "request body too large", http.StatusRequestEntityTooLarge)
		return
	}
	body, err := io.ReadAll(io.LimitReader(req.Body, maxWebhookBody+1))
	if err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	if len(body) > maxWebhookBody {
		http.Error(w, "request body too large", http.StatusRequestEntityTooLarge)
		return
	}
	sigVals := req.Header.Values("X-Hub-Signature-256")
	if len(sigVals) != 1 || !verifySignature(r.secret, body, sigVals[0]) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	event := req.Header.Get("X-GitHub-Event")
	delivery := req.Header.Get("X-GitHub-Delivery")
	if event == "" || delivery == "" {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	if event == "ping" {
		w.WriteHeader(http.StatusOK)
		return
	}
	var hints struct {
		Repository struct {
			Owner struct {
				Login string `json:"login"`
			} `json:"owner"`
			Name string `json:"name"`
		} `json:"repository"`
		PullRequest struct {
			Number int64 `json:"number"`
		} `json:"pull_request"`
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	if err := dec.Decode(&hints); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	owner := hints.Repository.Owner.Login
	name := hints.Repository.Name
	if owner == "" || name == "" {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	configured, ok := r.repos[repoKey(owner, name)]
	if !ok {
		w.WriteHeader(http.StatusAccepted)
		return
	}
	switch event {
	case "pull_request", "pull_request_review":
		if hints.PullRequest.Number <= 0 {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		key := "pr:" + repoKey(owner, name) + "#" + fmtInt(hints.PullRequest.Number)
		if !r.enqueue(triggerJob{key: key, repo: configured, pr: hints.PullRequest.Number}) {
			http.Error(w, "busy", http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusAccepted)
	case "push":
		key := "repo:" + repoKey(owner, name)
		if !r.enqueue(triggerJob{key: key, repo: configured, reconcile: true}) {
			http.Error(w, "busy", http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusAccepted)
	default:
		w.WriteHeader(http.StatusAccepted)
	}
}

func fmtInt(n int64) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}
