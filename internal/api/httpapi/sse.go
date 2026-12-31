package httpapi

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/api"
	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
)

// StreamEvents serves GET /v1/events as a text/event-stream of verified
// EventRecord messages.
func (s *Server) StreamEvents(w http.ResponseWriter, r *http.Request, params apigen.StreamEventsParams) {
	p, ok := PrincipalFromContext(r.Context())
	if !ok {
		unauthorized(w)
		return
	}

	after, ok := cursorParam(params)
	if !ok {
		writeProblem(w, http.StatusBadRequest, apigen.ProblemCodeInvalidParameter, "invalid cursor parameter")
		return
	}
	format := negotiateEventsAccept(r.Header.Get("Accept"))
	switch format {
	case eventsFormatNone:
		writeProblem(w, http.StatusNotAcceptable, apigen.ProblemCodeNotAcceptable, "Accept must allow text/event-stream or application/json")
		return
	case eventsFormatJSON:
		s.serveEventsJSON(w, r, p, after, params)
		return
	}
	if params.Limit != nil {
		writeProblem(w, http.StatusBadRequest, apigen.ProblemCodeInvalidParameter, "limit is only allowed for the JSON event page")
		return
	}
	if !s.acquireStream() {
		w.Header().Set("Retry-After", "1")
		writeProblem(w, http.StatusServiceUnavailable, apigen.ProblemCodeTooManyStreams, "too many concurrent event streams")
		return
	}
	defer s.releaseStream()

	// Verify the first batch before committing to a 200 so an invalid cursor
	// is a proper 400 problem+json response.
	page, err := s.service.ListEvents(r.Context(), p, after, api.MaxPageSize)
	if err != nil {
		if errors.Is(err, api.ErrChainInvalid) {
			startStream(w, r, s.opts)
			writeStreamError(w, r, s.opts, err)
			return
		}
		writeServiceError(w, err)
		return
	}

	startStream(w, r, s.opts)
	ctrl := http.NewResponseController(w)
	cursor := after
	nextPoll := time.Now().Add(s.opts.PollInterval)
	nextKeepAlive := time.Now().Add(s.opts.KeepAliveInterval)
	closed := s.streamClosed()

	for {
		if len(page.Events) > 0 {
			if err := s.writeEvents(w, ctrl, page.Events); err != nil {
				return
			}
			cursor = page.Next
			nextPoll = time.Now().Add(s.opts.PollInterval)
			full := len(page.Events) == api.MaxPageSize
			page = api.Page{}
			if full {
				page, err = s.service.ListEvents(r.Context(), p, cursor, api.MaxPageSize)
				if err != nil {
					writeStreamError(w, r, s.opts, err)
					return
				}
				select {
				case <-closed:
					return
				default:
				}
				continue
			}
		}

		nextEvent := nextPoll
		if nextKeepAlive.Before(nextEvent) {
			nextEvent = nextKeepAlive
		}
		wait := time.Until(nextEvent)
		if wait < 0 {
			wait = 0
		}
		timer := time.NewTimer(wait)
		select {
		case <-r.Context().Done():
			timer.Stop()
			return
		case <-closed:
			timer.Stop()
			return
		case <-timer.C:
		}

		now := time.Now()
		if !now.Before(nextKeepAlive) {
			if err := s.writeKeepAlive(w, ctrl); err != nil {
				return
			}
			nextKeepAlive = now.Add(s.opts.KeepAliveInterval)
		}
		if !now.Before(nextPoll) {
			page, err = s.service.ListEvents(r.Context(), p, cursor, api.MaxPageSize)
			if err != nil {
				writeStreamError(w, r, s.opts, err)
				return
			}
			nextPoll = now.Add(s.opts.PollInterval)
		}
	}
}

func cursorParam(params apigen.StreamEventsParams) (int64, bool) {
	if params.LastEventID != nil {
		raw := *params.LastEventID
		if raw == "" {
			return 0, false
		}
		for _, ch := range raw {
			if ch < '0' || ch > '9' {
				return 0, false
			}
		}
		n, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || n < 0 {
			return 0, false
		}
		return n, true
	}
	if params.After == nil {
		return 0, true
	}
	if *params.After < 0 {
		return 0, false
	}
	return *params.After, true
}

func startStream(w http.ResponseWriter, r *http.Request, opts Options) {
	h := w.Header()
	h.Set("Content-Type", "text/event-stream")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
	ctrl := http.NewResponseController(w)
	_ = ctrl.SetWriteDeadline(time.Now().Add(opts.WriteTimeout))
	_, _ = fmt.Fprint(w, "retry: 1000\n\n")
	_ = ctrl.Flush()
}

func (s *Server) writeEvents(w http.ResponseWriter, ctrl *http.ResponseController, events []apigen.EventRecord) error {
	if err := ctrl.SetWriteDeadline(time.Now().Add(s.opts.WriteTimeout)); err != nil && !errors.Is(err, http.ErrNotSupported) {
		return err
	}
	for _, ev := range events {
		data, err := json.Marshal(ev)
		if err != nil {
			return err
		}
		if _, err := fmt.Fprintf(w, "id: %d\ndata: %s\n\n", ev.Seq, data); err != nil {
			return err
		}
	}
	if err := ctrl.Flush(); err != nil && !errors.Is(err, http.ErrNotSupported) {
		return err
	}
	return nil
}

func (s *Server) writeKeepAlive(w http.ResponseWriter, ctrl *http.ResponseController) error {
	if err := ctrl.SetWriteDeadline(time.Now().Add(s.opts.WriteTimeout)); err != nil && !errors.Is(err, http.ErrNotSupported) {
		return err
	}
	if _, err := fmt.Fprint(w, ": keepalive\n\n"); err != nil {
		return err
	}
	if err := ctrl.Flush(); err != nil && !errors.Is(err, http.ErrNotSupported) {
		return err
	}
	return nil
}

func writeServiceError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, api.ErrUnauthenticated):
		unauthorized(w)
	case errors.Is(err, api.ErrInsufficientScope):
		writeProblem(w, http.StatusForbidden, apigen.ProblemCodeInsufficientScope, "token scope does not allow this operation")
	case errors.Is(err, api.ErrInvalidParameter):
		writeProblem(w, http.StatusBadRequest, apigen.ProblemCodeInvalidParameter, "invalid request parameter")
	case errors.Is(err, api.ErrInvalidCursor):
		writeProblem(w, http.StatusBadRequest, apigen.ProblemCodeInvalidCursor, "malformed or out-of-range cursor")
	case errors.Is(err, api.ErrNotFound):
		writeProblem(w, http.StatusNotFound, apigen.ProblemCodeNotFound, "not found")
	case errors.Is(err, api.ErrSyncedKeyNotAllowed):
		writeProblem(w, http.StatusForbidden, apigen.ProblemCodeForbidden, enrollSyncedPasskeyMessage)
	case errors.Is(err, api.ErrKeyModelNotAllowed):
		writeProblem(w, http.StatusForbidden, apigen.ProblemCodeForbidden, addKeyModelRefusedReason)
	case errors.Is(err, api.ErrRejectOwnRemoval):
		writeProblem(w, http.StatusForbidden, apigen.ProblemCodeForbidden, rejectOwnRemovalMessage)
	case errors.Is(err, api.ErrDenyNotListed):
		writeProblem(w, http.StatusForbidden, apigen.ProblemCodeForbidden, denyNotListedMessage)
	case errors.Is(err, api.ErrDenyKeyRefused):
		writeProblem(w, http.StatusForbidden, apigen.ProblemCodeForbidden, denyKeyRefusedMessage)
	case errors.Is(err, api.ErrForbidden):
		writeProblem(w, http.StatusForbidden, apigen.ProblemCodeForbidden, "caller is not allowed to perform this operation")
	case errors.Is(err, api.ErrAddKeyRestart):
		writeProblem(w, http.StatusConflict, apigen.ProblemCodeInvalidState, addKeyRestartMessage)
	case errors.Is(err, api.ErrKeyWaiting):
		writeProblem(w, http.StatusConflict, apigen.ProblemCodeInvalidState, addKeyWaitingMessage)
	case errors.Is(err, api.ErrDenyRestart):
		writeProblem(w, http.StatusConflict, apigen.ProblemCodeInvalidState, denyRestartMessage)
	case errors.Is(err, api.ErrDenyKeyWaiting):
		writeProblem(w, http.StatusConflict, apigen.ProblemCodeInvalidState, denyKeyWaitingMessage)
	case errors.Is(err, api.ErrDenyRepeated):
		writeProblem(w, http.StatusConflict, apigen.ProblemCodeInvalidState, denyRepeatedMessage)
	case errors.Is(err, api.ErrDenyLimit):
		writeProblem(w, http.StatusConflict, apigen.ProblemCodeInvalidState, denyLimitMessage)
	case errors.Is(err, api.ErrDenyNotReady):
		writeProblem(w, http.StatusConflict, apigen.ProblemCodeInvalidState, denyNotReadyMessage)
	case errors.Is(err, api.ErrRejectRestart):
		writeProblem(w, http.StatusConflict, apigen.ProblemCodeInvalidState, rejectRestartMessage)
	case errors.Is(err, api.ErrRejectKeyWaiting):
		writeProblem(w, http.StatusConflict, apigen.ProblemCodeInvalidState, rejectKeyWaitingMessage)
	case errors.Is(err, api.ErrInvalidState):
		writeProblem(w, http.StatusConflict, apigen.ProblemCodeInvalidState, "resource state does not allow this operation")
	case errors.Is(err, api.ErrDenyRulesChanged):
		writeProblem(w, http.StatusConflict, apigen.ProblemCodeConflict, denyRulesChangedMessage)
	case errors.Is(err, api.ErrConflict):
		writeProblem(w, http.StatusConflict, apigen.ProblemCodeConflict, "resource conflict")
	case errors.Is(err, api.ErrNotImplemented):
		writeProblem(w, http.StatusNotImplemented, apigen.ProblemCodeNotImplemented, "operation is not implemented")
	case errors.Is(err, api.ErrChainInvalid):
		writeProblem(w, http.StatusInternalServerError, apigen.ProblemCodeChainInvalid, "event log chain verification failed")
	case errors.Is(err, api.ErrInternal):
		writeProblem(w, http.StatusInternalServerError, apigen.ProblemCodeInternal, "internal error")
	default:
		writeProblem(w, http.StatusInternalServerError, apigen.ProblemCodeInternal, "internal error")
	}
}

func writeStreamError(w http.ResponseWriter, r *http.Request, opts Options, err error) {
	status := http.StatusInternalServerError
	code := apigen.ProblemCodeInternal
	detail := "internal error"
	switch {
	case errors.Is(err, api.ErrUnauthenticated):
		status, code, detail = http.StatusUnauthorized, apigen.ProblemCodeUnauthenticated, "token is no longer valid"
	case errors.Is(err, api.ErrInsufficientScope):
		status, code, detail = http.StatusForbidden, apigen.ProblemCodeInsufficientScope, "token scope no longer allows this operation"
	case errors.Is(err, api.ErrInvalidCursor):
		status, code, detail = http.StatusBadRequest, apigen.ProblemCodeInvalidCursor, "malformed or out-of-range cursor"
	case errors.Is(err, api.ErrChainInvalid):
		status, code, detail = http.StatusInternalServerError, apigen.ProblemCodeChainInvalid, "event log chain verification failed"
	}
	body, merr := json.Marshal(problemBody(status, code, detail))
	if merr != nil {
		return
	}
	ctrl := http.NewResponseController(w)
	_ = ctrl.SetWriteDeadline(time.Now().Add(opts.WriteTimeout))
	_, _ = fmt.Fprintf(w, "event: error\ndata: %s\n\n", body)
	_ = ctrl.Flush()
}

func (s *Server) acquireStream() bool {
	s.streamsMu.Lock()
	defer s.streamsMu.Unlock()
	if s.activeStreams >= s.opts.MaxStreams {
		return false
	}
	s.activeStreams++
	return true
}

func (s *Server) releaseStream() {
	s.streamsMu.Lock()
	defer s.streamsMu.Unlock()
	if s.activeStreams > 0 {
		s.activeStreams--
	}
}
