package httpapi

import (
	"math"
	"net/http"
	"strconv"
	"strings"

	"github.com/bulkhead-labs/merge-checkers/internal/api"
	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
)

type eventsFormat int

const (
	eventsFormatNone eventsFormat = iota
	eventsFormatSSE
	eventsFormatJSON
)

const (
	defaultEventsJSONLimit = 100
	maxEventsJSONLimit     = api.MaxPageSize
)

// negotiateEventsAccept implements the /v1/events content negotiation rules:
// missing Accept, */* and text/event-stream keep SSE; application/json is
// chosen only when listed explicitly with a q value at least as high as
// text/event-stream (or text/event-stream absent). Anything else is 406.
func negotiateEventsAccept(header string) eventsFormat {
	if strings.TrimSpace(header) == "" {
		return eventsFormatSSE
	}
	var (
		haveJSON bool
		qJSON    float64
		haveSSE  bool
		qSSE     float64
		haveWild bool
		qWild    float64
	)
	for _, part := range strings.Split(header, ",") {
		media, q := parseAcceptRange(part)
		if media == "" {
			continue
		}
		switch media {
		case "application/json":
			haveJSON = true
			if q > qJSON {
				qJSON = q
			}
		case "text/event-stream":
			haveSSE = true
			if q > qSSE {
				qSSE = q
			}
		case "*/*":
			haveWild = true
			if q > qWild {
				qWild = q
			}
		}
	}
	switch {
	case haveJSON && qJSON > 0:
		if haveSSE {
			if qSSE == 0 || qJSON >= qSSE {
				return eventsFormatJSON
			}
			return eventsFormatSSE
		}
		return eventsFormatJSON
	case haveSSE:
		if qSSE > 0 {
			return eventsFormatSSE
		}
		return eventsFormatNone
	case haveWild:
		if qWild > 0 {
			return eventsFormatSSE
		}
		return eventsFormatNone
	default:
		return eventsFormatNone
	}
}

// parseAcceptRange returns the lowercased media range and its q value. A
// missing or invalid/out-of-range q refuses the range (q=0).
func parseAcceptRange(part string) (string, float64) {
	segments := strings.Split(part, ";")
	media := strings.ToLower(strings.TrimSpace(segments[0]))
	if media == "" {
		return "", 0
	}
	q := 1.0
	for _, param := range segments[1:] {
		name, value, found := strings.Cut(strings.TrimSpace(param), "=")
		if !found || !strings.EqualFold(strings.TrimSpace(name), "q") {
			continue
		}
		f, err := strconv.ParseFloat(strings.TrimSpace(value), 64)
		if err != nil || math.IsNaN(f) || f <= 0 || f > 1 {
			q = 0
			continue
		}
		q = f
	}
	return media, q
}

// serveEventsJSON serves the JSON page form of GET /v1/events. It takes no
// stream slot.
func (s *Server) serveEventsJSON(w http.ResponseWriter, r *http.Request, p api.Principal, after int64, params apigen.StreamEventsParams) {
	limit := defaultEventsJSONLimit
	if params.Limit != nil {
		limit = *params.Limit
		if limit < 1 || limit > maxEventsJSONLimit {
			writeProblem(w, http.StatusBadRequest, apigen.ProblemCodeInvalidParameter, "limit must be between 1 and 500")
			return
		}
	}
	page, err := s.service.ListEvents(r.Context(), p, after, limit)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	body := apigen.EventsPage{
		Events:    page.Events,
		NextAfter: page.Next,
		Head:      page.Head,
		More:      page.More,
	}
	if body.Events == nil {
		body.Events = []apigen.EventRecord{}
	}
	writeJSON(w, http.StatusOK, body)
}
