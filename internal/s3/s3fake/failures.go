package s3fake

import (
	"context"
	"net/http"
	"time"
)

// Failure describes one injected response failure for an operation. A
// zero-value Failure (or one with only Delay set) waits and then lets the
// normal handler run.
type Failure struct {
	Delay            time.Duration
	Hang             bool
	SlowBody         time.Duration
	Status           int
	Code             string
	RetryAfter       string
	RedirectLocation string
	Truncated        bool
	MalformedXML     bool
	EmbeddedError    bool
	AfterStore       bool
}

// Inject appends one-shot failures to the queue for operation op (or "*" for
// any operation not explicitly queued elsewhere).
func (s *Server) Inject(op string, failures ...Failure) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failures == nil {
		s.failures = make(map[string][]Failure)
	}
	s.failures[op] = append(s.failures[op], failures...)
}

// ClearFailures removes queued failures for op.
func (s *Server) ClearFailures(op string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.failures, op)
}

func (s *Server) popFailure(op string) (Failure, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if q := s.failures[op]; len(q) > 0 {
		f := q[0]
		if len(q) == 1 {
			delete(s.failures, op)
		} else {
			s.failures[op] = q[1:]
		}
		return f, true
	}
	if q := s.failures["*"]; len(q) > 0 {
		f := q[0]
		if len(q) == 1 {
			delete(s.failures, "*")
		} else {
			s.failures["*"] = q[1:]
		}
		return f, true
	}
	return Failure{}, false
}

func waitContext(ctx context.Context, d time.Duration) bool {
	if d <= 0 {
		return ctx.Err() == nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

func isNoopFailure(f Failure) bool {
	// Delay/Hang are handled by waitFailure before writeFailure; a failure
	// that only waits lets the normal handler run afterwards.
	return f.SlowBody == 0 && f.Status == 0 &&
		!f.Truncated && !f.MalformedXML && !f.EmbeddedError &&
		f.RedirectLocation == "" && !f.AfterStore && f.Code == "" && f.RetryAfter == ""
}

func (s *Server) waitFailure(w http.ResponseWriter, r *http.Request, f Failure) bool {
	if f.Hang {
		<-r.Context().Done()
		return false
	}
	if f.Delay > 0 {
		if !waitContext(r.Context(), f.Delay) {
			return false
		}
	}
	return true
}

// writeFailure writes an injected failure response. It handles both
// pre-operation failures and AfterStore failures. It returns true if a
// response was written.
func (s *Server) writeFailure(w http.ResponseWriter, r *http.Request, f Failure) bool {
	if isNoopFailure(f) {
		return false
	}
	status := f.Status
	if status == 0 {
		if f.AfterStore {
			status = http.StatusInternalServerError
		}
	}
	if f.SlowBody > 0 {
		w.Header().Set("Content-Type", "application/xml")
		w.Header().Set("Content-Length", "128")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("<?xml"))
		if flusher, ok := w.(http.Flusher); ok {
			flusher.Flush()
		}
		_ = waitContext(r.Context(), f.SlowBody)
		return true
	}
	if f.Truncated {
		w.Header().Set("Content-Type", "application/xml")
		w.Header().Set("Content-Length", "4096")
		if status == 0 {
			status = http.StatusOK
		}
		w.WriteHeader(status)
		_, _ = w.Write([]byte("<truncated"))
		return true
	}
	if f.RedirectLocation != "" || (status >= 300 && status < 400) {
		if status == 0 {
			status = http.StatusTemporaryRedirect
		}
		location := f.RedirectLocation
		if location == "" {
			location = "https://example.invalid/redirect"
		}
		w.Header().Set("Location", location)
		w.WriteHeader(status)
		return true
	}
	if f.MalformedXML {
		if status == 0 {
			status = http.StatusOK
		}
		w.Header().Set("Content-Type", "application/xml")
		w.WriteHeader(status)
		_, _ = w.Write([]byte("<?xml version=\"1.0\"?><Broken><"))
		return true
	}
	if f.EmbeddedError {
		if status == 0 {
			status = http.StatusOK
		}
		code := f.Code
		if code == "" {
			code = "InternalError"
		}
		writeXMLError(w, status, code, "injected", s.nextRequestID())
		return true
	}
	if status == 0 {
		// A failure with only Code/RetryAfter but no status defaults to 503.
		status = http.StatusServiceUnavailable
	}
	code := f.Code
	if code == "" {
		code = defaultErrorCode(status)
	}
	if f.RetryAfter != "" {
		w.Header().Set("Retry-After", f.RetryAfter)
	}
	writeXMLError(w, status, code, "injected", s.nextRequestID())
	return true
}

func defaultErrorCode(status int) string {
	switch status {
	case http.StatusPreconditionFailed:
		return "PreconditionFailed"
	case http.StatusConflict:
		return "ConditionalRequestConflict"
	case http.StatusForbidden:
		return "AccessDenied"
	case http.StatusNotFound:
		return "NoSuchKey"
	case http.StatusTooManyRequests:
		return "SlowDown"
	case http.StatusServiceUnavailable:
		return "SlowDown"
	case http.StatusInternalServerError:
		return "InternalError"
	case http.StatusBadRequest:
		return "InvalidArgument"
	default:
		return "InternalError"
	}
}
