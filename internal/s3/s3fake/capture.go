package s3fake

import (
	"net/http"
	"sort"
	"strings"
)

// RequestRecord is one captured fake S3 request. Sensitive headers and
// credential values are always replaced with "[redacted]" and request bodies
// are never captured.
type RequestRecord struct {
	Method               string
	Path                 string
	Query                string
	Operation            string
	Status               int
	Headers              http.Header
	AuthorizationPresent bool
	SecurityTokenPresent bool
	CookiePresent        bool
	BodyBytes            int
}

func cloneHeader(h http.Header) http.Header {
	out := make(http.Header, len(h))
	for k, v := range h {
		out[k] = append([]string(nil), v...)
	}
	return out
}

func sensitiveHeaderName(name string) bool {
	switch strings.ToLower(name) {
	case "authorization", "proxy-authorization", "x-amz-security-token", "cookie", "set-cookie":
		return true
	}
	return false
}

func (s *Server) sensitiveValues() []string {
	var values []string
	for _, id := range s.identities {
		for _, v := range []string{id.AccessKeyID, id.SecretAccessKey, id.SessionToken} {
			if len(v) >= 4 {
				values = append(values, v)
			}
		}
	}
	return values
}

func redactCredentialText(text string, secrets []string) string {
	for _, secret := range secrets {
		if secret != "" && strings.Contains(text, secret) {
			text = strings.ReplaceAll(text, secret, "[redacted]")
		}
	}
	return text
}

func redactQuery(raw string, secrets []string) string {
	if raw == "" {
		return ""
	}
	parts := strings.Split(raw, "&")
	for i, part := range parts {
		key, value, ok := strings.Cut(part, "=")
		if ok {
			lower := strings.ToLower(key)
			if lower == "x-amz-credential" || lower == "x-amz-signature" || lower == "x-amz-security-token" {
				parts[i] = key + "=[redacted]"
				continue
			}
			parts[i] = key + "=" + redactCredentialText(value, secrets)
		}
	}
	return redactCredentialText(strings.Join(parts, "&"), secrets)
}

func (s *Server) redactHeaders(h http.Header) http.Header {
	secrets := s.sensitiveValues()
	names := make([]string, 0, len(h))
	for name := range h {
		names = append(names, name)
	}
	sort.Strings(names)
	if len(names) > maxCapturedHeaders {
		names = names[:maxCapturedHeaders]
	}
	out := make(http.Header, len(names))
	for _, name := range names {
		values := h[name]
		cp := make([]string, len(values))
		for i, value := range values {
			if sensitiveHeaderName(name) {
				cp[i] = "[redacted]"
			} else {
				cp[i] = truncateCapture(redactCredentialText(value, secrets), maxCapturedHeaderValue)
			}
		}
		out[http.CanonicalHeaderKey(name)] = cp
	}
	return out
}

const (
	maxCapturedHeaders     = 32
	maxCapturedHeaderValue = 256
	maxCapturedPath        = 2048
	maxCapturedQuery       = 2048
)

func truncateCapture(value string, max int) string {
	if len(value) <= max {
		return value
	}
	return value[:max] + "[truncated]"
}

func (s *Server) recordRequest(rec RequestRecord) {
	secrets := s.sensitiveValues()
	rec.Path = truncateCapture(redactCredentialText(rec.Path, secrets), maxCapturedPath)
	rec.Query = truncateCapture(redactQuery(rec.Query, secrets), maxCapturedQuery)
	rec.Headers = s.redactHeaders(rec.Headers)
	limit := s.cfg.CaptureLimit
	if limit <= 0 {
		limit = 512
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.captures = append(s.captures, cloneRecord(rec))
	if len(s.captures) > limit {
		drop := len(s.captures) - limit
		s.capturedOver += drop
		remaining := make([]RequestRecord, limit)
		copy(remaining, s.captures[drop:])
		s.captures = remaining
	}
}

func cloneRecord(r RequestRecord) RequestRecord {
	r.Headers = cloneHeader(r.Headers)
	return r
}

// Requests returns a copy of captured requests in arrival order. Captures are
// bounded to CaptureLimit (oldest dropped).
func (s *Server) Requests() []RequestRecord {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]RequestRecord, len(s.captures))
	for i, r := range s.captures {
		out[i] = cloneRecord(r)
	}
	return out
}

// RequestCount returns the number of retained captured requests.
func (s *Server) RequestCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.captures)
}

type statusWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusWriter) WriteHeader(status int) {
	if w.status == 0 {
		w.status = status
	}
	w.ResponseWriter.WriteHeader(status)
}

func (w *statusWriter) Write(p []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return w.ResponseWriter.Write(p)
}

func (w *statusWriter) Flush() {
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}
