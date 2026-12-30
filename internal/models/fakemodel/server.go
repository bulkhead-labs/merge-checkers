package fakemodel

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

const maxFakeRequestBody = 8 << 20

// MessageRecord is a captured request message.
type MessageRecord struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

// RequestRecord is one captured model request. Headers are redacted: the
// Authorization, x-api-key, api-key, proxy-authorization and cookie values are
// replaced with "[redacted]" and never stored or logged in raw form.
type RequestRecord struct {
	Method               string
	Path                 string
	Query                string
	Headers              http.Header
	AuthorizationPresent bool
	APIKeyPresent        bool
	Provider             string
	Model                string
	MaxTokens            int64
	System               string
	Messages             []MessageRecord
	ResponseFormatType   string
	JSONSchemaName       string
	JSONSchemaStrict     bool
	JSONSchemaPresent    bool
	OutputConfigFormat   bool
	OutputConfigType     string
	FallbackRequested    bool
	RequestedTier        int
}

// Server is the scripted fake model HTTP handler. It is intended for loopback
// httptest servers and local dev use only.
type Server struct {
	script *Script
	mu     sync.Mutex
	next   int
	reqs   []RequestRecord
}

// NewServer validates a script and creates a fake server.
func NewServer(script *Script) (*Server, error) {
	if script == nil {
		return nil, fmt.Errorf("%s: script is nil", ScriptSchema)
	}
	norm, err := normalizeScript(*script)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", ScriptSchema, err)
	}
	return &Server{script: &norm}, nil
}

// Handler returns the HTTP handler for httptest.NewServer or another loopback
// listener.
func (s *Server) Handler() http.Handler { return s }

// Requests returns a copy of the captured requests.
func (s *Server) Requests() []RequestRecord {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]RequestRecord, len(s.reqs))
	for i, r := range s.reqs {
		out[i] = cloneRecord(r)
	}
	return out
}

// RequestCount returns the number of captured model requests.
func (s *Server) RequestCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.reqs)
}

func isLoopbackRemote(remote string) bool {
	host, _, err := net.SplitHostPort(remote)
	if err != nil {
		host = remote
	}
	if host == "" {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func cloneRecord(r RequestRecord) RequestRecord {
	r.Headers = cloneHeader(r.Headers)
	r.Messages = append([]MessageRecord(nil), r.Messages...)
	return r
}

func cloneHeader(h http.Header) http.Header {
	out := make(http.Header, len(h))
	for k, v := range h {
		out[k] = append([]string(nil), v...)
	}
	return out
}

// matchResponse returns the first match entry whose Contains appears in the
// decoded system or user message text, without touching the queue.
func (s *Server) matchResponse(rec RequestRecord) (ResponseSpec, bool) {
	if len(s.script.Match) == 0 {
		return ResponseSpec{}, false
	}
	texts := make([]string, 0, len(rec.Messages)+1)
	if rec.System != "" {
		texts = append(texts, rec.System)
	}
	for _, m := range rec.Messages {
		if m.Role == "system" || m.Role == "user" {
			texts = append(texts, m.Content)
		}
	}
	for _, entry := range s.script.Match {
		for _, text := range texts {
			if strings.Contains(text, entry.Contains) {
				return entry.Response, true
			}
		}
	}
	return ResponseSpec{}, false
}

func (s *Server) take(rec RequestRecord) (spec ResponseSpec, exhausted bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.reqs = append(s.reqs, cloneRecord(rec))
	if matched, ok := s.matchResponse(rec); ok {
		return matched, false
	}
	if len(s.script.Queue) == 0 {
		return *s.script.Default, false
	}
	if s.next < len(s.script.Queue) {
		spec = s.script.Queue[s.next]
		s.next++
		return spec, false
	}
	s.next++
	if s.script.Exhausted == "default" {
		return *s.script.Default, false
	}
	return ResponseSpec{}, true
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !isLoopbackRemote(r.RemoteAddr) {
		writeErrorBody(w, http.StatusForbidden, "openai", "fakemodel accepts loopback requests only")
		return
	}
	if r.Method == http.MethodGet && r.URL.Path == "/v1/models" {
		writeJSON(w, http.StatusOK, map[string]any{
			"object": "list",
			"data": []any{map[string]any{
				"id": "fake-model", "object": "model", "owned_by": "fakemodel",
			}},
		})
		return
	}
	switch {
	case r.Method == http.MethodPost && r.URL.Path == "/v1/chat/completions":
		s.handleOpenAI(w, r)
	case r.Method == http.MethodPost && r.URL.Path == "/v1/messages":
		s.handleAnthropic(w, r)
	case r.URL.Path == "/v1/chat/completions" || r.URL.Path == "/v1/messages" || r.URL.Path == "/v1/models":
		writeErrorBody(w, http.StatusMethodNotAllowed, "openai", "method not allowed")
	default:
		writeErrorBody(w, http.StatusNotFound, "openai", "not found")
	}
}

func readBody(w http.ResponseWriter, r *http.Request) ([]byte, bool) {
	data, err := io.ReadAll(io.LimitReader(r.Body, maxFakeRequestBody+1))
	if err != nil {
		writeErrorBody(w, http.StatusBadRequest, "openai", "request body is unreadable")
		return nil, false
	}
	if len(data) > maxFakeRequestBody {
		writeErrorBody(w, http.StatusRequestEntityTooLarge, "openai", "request body is too large")
		return nil, false
	}
	return data, true
}

func baseRecord(r *http.Request, provider string) RequestRecord {
	return RequestRecord{
		Method:               r.Method,
		Path:                 r.URL.Path,
		Query:                r.URL.RawQuery,
		Headers:              redactHeaders(r.Header),
		AuthorizationPresent: headerPresent(r.Header, "Authorization"),
		APIKeyPresent:        headerPresent(r.Header, "X-Api-Key") || headerPresent(r.Header, "Api-Key"),
		Provider:             provider,
	}
}

func headerPresent(h http.Header, name string) bool {
	for k, vals := range h {
		if strings.EqualFold(k, name) && len(vals) > 0 && strings.TrimSpace(vals[0]) != "" {
			return true
		}
	}
	return false
}

func redactHeaders(h http.Header) http.Header {
	out := make(http.Header, len(h))
	for k, vals := range h {
		cp := append([]string(nil), vals...)
		if sensitiveHeader(k) {
			for i := range cp {
				cp[i] = "[redacted]"
			}
		}
		out[k] = cp
	}
	return out
}

func sensitiveHeader(name string) bool {
	switch strings.ToLower(name) {
	case "authorization", "proxy-authorization", "x-api-key", "api-key", "cookie", "set-cookie":
		return true
	}
	return false
}

type openAIInMessage struct {
	Role    string          `json:"role"`
	Content json.RawMessage `json:"content"`
}

type openAIIn struct {
	Model          string            `json:"model"`
	MaxTokens      int64             `json:"max_tokens"`
	Messages       []openAIInMessage `json:"messages"`
	ResponseFormat json.RawMessage   `json:"response_format"`
	Tools          json.RawMessage   `json:"tools"`
}

func (s *Server) handleOpenAI(w http.ResponseWriter, r *http.Request) {
	data, ok := readBody(w, r)
	if !ok {
		return
	}
	var in openAIIn
	if err := json.Unmarshal(data, &in); err != nil {
		writeErrorBody(w, http.StatusBadRequest, "openai", "malformed JSON request")
		return
	}
	if err := validateModelID(in.Model); err != nil || in.MaxTokens <= 0 || len(in.Messages) == 0 {
		writeErrorBody(w, http.StatusBadRequest, "openai", "invalid model, max_tokens or messages")
		return
	}
	if rawPresent(in.Tools) {
		writeErrorBody(w, http.StatusBadRequest, "openai", "tools are not supported")
		return
	}
	rec := baseRecord(r, "openai-compatible")
	rec.Model = in.Model
	rec.MaxTokens = in.MaxTokens
	hasUser := false
	for _, m := range in.Messages {
		if m.Role != "system" && m.Role != "user" && m.Role != "assistant" {
			writeErrorBody(w, http.StatusBadRequest, "openai", "invalid message role")
			return
		}
		var content string
		if len(m.Content) == 0 || string(m.Content) == "null" || json.Unmarshal(m.Content, &content) != nil {
			writeErrorBody(w, http.StatusBadRequest, "openai", "message content must be a string")
			return
		}
		if m.Role == "system" {
			if rec.System != "" {
				rec.System += "\n"
			}
			rec.System += content
		}
		if m.Role == "user" {
			hasUser = true
		}
		rec.Messages = append(rec.Messages, MessageRecord{Role: m.Role, Content: content})
	}
	if !hasUser {
		writeErrorBody(w, http.StatusBadRequest, "openai", "messages require a user message")
		return
	}
	tier, err := parseOpenAIResponseFormat(in.ResponseFormat, &rec)
	if err != nil {
		writeErrorBody(w, http.StatusBadRequest, "openai", err.Error())
		return
	}
	rec.RequestedTier = tier
	spec, exhausted := s.take(rec)
	if exhausted {
		writeErrorBody(w, http.StatusInternalServerError, "openai", "script_exhausted")
		return
	}
	if tierUnsupported(spec, tier) {
		writeUnsupported(w, "openai", spec)
		return
	}
	s.respond(w, r, "openai", spec, rec)
}

func rawAbsentOrNull(raw json.RawMessage) bool {
	if len(raw) == 0 {
		return true
	}
	s := strings.TrimSpace(string(raw))
	return s == "" || s == "null"
}

func parseOpenAIResponseFormat(raw json.RawMessage, rec *RequestRecord) (int, error) {
	if rawAbsentOrNull(raw) {
		rec.RequestedTier = 3
		return 3, nil
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(raw, &obj); err != nil || obj == nil {
		return 0, fmt.Errorf("response_format must be an object")
	}
	if len(obj) == 0 || obj["type"] == nil {
		return 0, fmt.Errorf("response_format requires a type")
	}
	var typ string
	if err := json.Unmarshal(obj["type"], &typ); err != nil {
		return 0, fmt.Errorf("response_format type must be a string")
	}
	rec.ResponseFormatType = typ
	for k := range obj {
		if k != "type" && k != "json_schema" {
			return 0, fmt.Errorf("response_format has an unknown field")
		}
	}
	switch typ {
	case "json_schema":
		rawSchema := obj["json_schema"]
		if len(rawSchema) == 0 {
			return 0, fmt.Errorf("response_format json_schema is missing")
		}
		var schemaObj map[string]json.RawMessage
		if err := json.Unmarshal(rawSchema, &schemaObj); err != nil || schemaObj == nil {
			return 0, fmt.Errorf("json_schema must be an object")
		}
		for k := range schemaObj {
			if k != "name" && k != "strict" && k != "schema" {
				return 0, fmt.Errorf("json_schema has an unknown field")
			}
		}
		var name string
		if err := json.Unmarshal(schemaObj["name"], &name); err != nil || name == "" || len(name) > 64 {
			return 0, fmt.Errorf("json_schema name is invalid")
		}
		var strict bool
		if err := json.Unmarshal(schemaObj["strict"], &strict); err != nil {
			return 0, fmt.Errorf("json_schema strict must be a boolean")
		}
		if !strict {
			return 0, fmt.Errorf("json_schema strict must be true")
		}
		rawInner := schemaObj["schema"]
		if !isJSONObject(rawInner) {
			return 0, fmt.Errorf("json_schema schema must be an object")
		}
		rec.JSONSchemaName = name
		rec.JSONSchemaStrict = strict
		rec.JSONSchemaPresent = true
		return 1, nil
	case "json_object":
		if len(obj) != 1 {
			return 0, fmt.Errorf("json_object response_format accepts only type")
		}
		return 2, nil
	default:
		return 0, fmt.Errorf("unsupported response_format type")
	}
}

type anthropicIn struct {
	Model     string `json:"model"`
	MaxTokens int64  `json:"max_tokens"`
	Messages  []struct {
		Role    string          `json:"role"`
		Content json.RawMessage `json:"content"`
	} `json:"messages"`
	System       json.RawMessage `json:"system"`
	OutputConfig json.RawMessage `json:"output_config"`
	Tools        json.RawMessage `json:"tools"`
	Fallbacks    json.RawMessage `json:"fallbacks"`
}

func (s *Server) handleAnthropic(w http.ResponseWriter, r *http.Request) {
	data, ok := readBody(w, r)
	if !ok {
		return
	}
	var in anthropicIn
	if err := json.Unmarshal(data, &in); err != nil {
		writeErrorBody(w, http.StatusBadRequest, "anthropic", "malformed JSON request")
		return
	}
	if err := validateModelID(in.Model); err != nil || in.MaxTokens <= 0 || len(in.Messages) == 0 {
		writeErrorBody(w, http.StatusBadRequest, "anthropic", "invalid model, max_tokens or messages")
		return
	}
	if rawPresent(in.Tools) {
		writeErrorBody(w, http.StatusBadRequest, "anthropic", "tools are not supported")
		return
	}
	rec := baseRecord(r, "anthropic")
	rec.Model = in.Model
	rec.MaxTokens = in.MaxTokens
	rec.FallbackRequested = rawPresent(in.Fallbacks)
	for _, m := range in.Messages {
		if m.Role != "user" && m.Role != "assistant" {
			writeErrorBody(w, http.StatusBadRequest, "anthropic", "invalid message role")
			return
		}
		content, err := anthropicTextContent(m.Content)
		if err != nil {
			writeErrorBody(w, http.StatusBadRequest, "anthropic", err.Error())
			return
		}
		rec.Messages = append(rec.Messages, MessageRecord{Role: m.Role, Content: content})
	}
	if rawPresent(in.System) {
		sys, err := anthropicTextContent(in.System)
		if err != nil {
			writeErrorBody(w, http.StatusBadRequest, "anthropic", "invalid system content")
			return
		}
		rec.System = sys
	}
	tier, err := parseAnthropicOutputConfig(in.OutputConfig, &rec)
	if err != nil {
		writeErrorBody(w, http.StatusBadRequest, "anthropic", err.Error())
		return
	}
	rec.RequestedTier = tier
	spec, exhausted := s.take(rec)
	if exhausted {
		writeErrorBody(w, http.StatusInternalServerError, "anthropic", "script_exhausted")
		return
	}
	if tierUnsupported(spec, tier) {
		writeUnsupported(w, "anthropic", spec)
		return
	}
	s.respond(w, r, "anthropic", spec, rec)
}

func anthropicTextContent(raw json.RawMessage) (string, error) {
	if len(raw) == 0 || string(raw) == "null" {
		return "", fmt.Errorf("content is missing")
	}
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		return s, nil
	}
	var blocks []map[string]json.RawMessage
	if err := json.Unmarshal(raw, &blocks); err != nil {
		return "", fmt.Errorf("content must be a string or text blocks")
	}
	var b strings.Builder
	for _, block := range blocks {
		var typ, text string
		if err := json.Unmarshal(block["type"], &typ); err != nil || typ != "text" {
			return "", fmt.Errorf("content blocks must be text")
		}
		if err := json.Unmarshal(block["text"], &text); err != nil {
			return "", fmt.Errorf("text block requires text")
		}
		for k := range block {
			if k != "type" && k != "text" && k != "cache_control" && k != "citations" {
				return "", fmt.Errorf("text block has an unknown field")
			}
		}
		b.WriteString(text)
	}
	return b.String(), nil
}

func parseAnthropicOutputConfig(raw json.RawMessage, rec *RequestRecord) (int, error) {
	if rawAbsentOrNull(raw) {
		rec.RequestedTier = 3
		return 3, nil
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(raw, &obj); err != nil || obj == nil {
		return 0, fmt.Errorf("output_config must be an object")
	}
	for k := range obj {
		if k != "format" && k != "effort" {
			return 0, fmt.Errorf("output_config has an unknown field")
		}
	}
	rawFormat := obj["format"]
	if !rawPresent(rawFormat) {
		return 0, fmt.Errorf("output_config requires format")
	}
	var fmtObj map[string]json.RawMessage
	if err := json.Unmarshal(rawFormat, &fmtObj); err != nil || fmtObj == nil {
		return 0, fmt.Errorf("output_config format must be an object")
	}
	for k := range fmtObj {
		if k != "type" && k != "schema" {
			return 0, fmt.Errorf("output_config format has an unknown field")
		}
	}
	var typ string
	if err := json.Unmarshal(fmtObj["type"], &typ); err != nil || typ != "json_schema" {
		return 0, fmt.Errorf("output_config format type must be json_schema")
	}
	if !isJSONObject(fmtObj["schema"]) {
		return 0, fmt.Errorf("output_config format schema must be an object")
	}
	rec.OutputConfigFormat = true
	rec.OutputConfigType = typ
	return 1, nil
}

func rawPresent(raw json.RawMessage) bool {
	if len(raw) == 0 {
		return false
	}
	s := strings.TrimSpace(string(raw))
	return s != "" && s != "null" && s != "false" && s != "[]" && s != "{}"
}

func isJSONObject(raw json.RawMessage) bool {
	if len(raw) == 0 {
		return false
	}
	s := strings.TrimSpace(string(raw))
	if !strings.HasPrefix(s, "{") || !json.Valid(raw) {
		return false
	}
	var m map[string]any
	return json.Unmarshal(raw, &m) == nil && m != nil
}

func tierUnsupported(spec ResponseSpec, tier int) bool {
	if spec.UnsupportedTiers == nil {
		return false
	}
	for _, t := range spec.UnsupportedTiers {
		if t == tier {
			return true
		}
	}
	return false
}

func (s *Server) respond(w http.ResponseWriter, r *http.Request, provider string, spec ResponseSpec, rec RequestRecord) {
	switch spec.Kind {
	case "timeout":
		<-r.Context().Done()
		return
	case "delay":
		t := time.NewTimer(time.Duration(spec.DelayMS) * time.Millisecond)
		defer t.Stop()
		select {
		case <-r.Context().Done():
			return
		case <-t.C:
		}
	case "http_error":
		writeHTTPError(w, provider, spec)
		return
	case "invalid_json":
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		if provider == "anthropic" {
			_, _ = w.Write([]byte(`{"id":"msg_fake","type":`))
		} else {
			_, _ = w.Write([]byte(`{"choices":[`))
		}
		return
	case "truncated":
		writeTruncated(w, provider)
		return
	case "oversized":
		writeOversized(w, spec.Size)
		return
	}
	content, err := specContent(spec)
	if err != nil {
		writeErrorBody(w, http.StatusInternalServerError, provider, "invalid script content")
		return
	}
	switch spec.Kind {
	case "think":
		if spec.Think != "" {
			content = "<think>" + spec.Think + "</think>" + content
		}
	case "refusal":
		content = ""
	}
	model := spec.Model
	if model == "" {
		model = rec.Model
	}
	if provider == "anthropic" {
		writeAnthropicMessage(w, spec, model, content)
	} else {
		writeOpenAIMessage(w, spec, model, content)
	}
}

func specContent(spec ResponseSpec) (string, error) {
	if spec.Kind == "refusal" {
		return "", nil
	}
	if spec.Content != "" {
		return spec.Content, nil
	}
	if spec.Verdict != "" {
		return RenderVerdict(spec.Verdict, spec.Findings, spec.Summary)
	}
	return "", fmt.Errorf("script has no content")
}

func usageValues(spec ResponseSpec) (prompt, completion int64, ok bool) {
	if spec.OmitUsage {
		return 0, 0, false
	}
	if spec.Usage == nil {
		return 10, 5, true
	}
	if spec.Usage.PromptTokens == nil || spec.Usage.CompletionTokens == nil {
		return 0, 0, false
	}
	return *spec.Usage.PromptTokens, *spec.Usage.CompletionTokens, true
}

type openAIOutMessage struct {
	Role             string  `json:"role"`
	Content          *string `json:"content"`
	Refusal          string  `json:"refusal,omitempty"`
	ReasoningContent string  `json:"reasoning_content,omitempty"`
}

type openAIOutChoice struct {
	Index        int              `json:"index"`
	Message      openAIOutMessage `json:"message"`
	FinishReason string           `json:"finish_reason"`
}

type openAIOut struct {
	ID      string            `json:"id"`
	Object  string            `json:"object"`
	Model   string            `json:"model"`
	Choices []openAIOutChoice `json:"choices"`
	Usage   map[string]any    `json:"usage,omitempty"`
}

func writeOpenAIMessage(w http.ResponseWriter, spec ResponseSpec, model, content string) {
	msg := openAIOutMessage{Role: "assistant", ReasoningContent: spec.ReasoningContent}
	finish := spec.FinishReason
	if spec.Kind == "refusal" {
		refusal := "refused"
		msg.Refusal = refusal
		if finish == "" {
			finish = "refusal"
		}
	} else {
		c := content
		msg.Content = &c
		if finish == "" {
			finish = "stop"
		}
	}
	out := openAIOut{
		ID:     "chatcmpl-fakemodel",
		Object: "chat.completion",
		Model:  model,
		Choices: []openAIOutChoice{{
			Index:        0,
			Message:      msg,
			FinishReason: finish,
		}},
	}
	if p, c, ok := usageValues(spec); ok {
		out.Usage = map[string]any{"prompt_tokens": p, "completion_tokens": c}
	}
	writeJSON(w, http.StatusOK, out)
}

type anthropicOutBlock struct {
	Type      string `json:"type"`
	Text      string `json:"text,omitempty"`
	Thinking  string `json:"thinking,omitempty"`
	Signature string `json:"signature,omitempty"`
}

type anthropicOut struct {
	ID           string              `json:"id"`
	Type         string              `json:"type"`
	Role         string              `json:"role"`
	Model        string              `json:"model"`
	Content      []anthropicOutBlock `json:"content"`
	StopReason   string              `json:"stop_reason"`
	StopSequence any                 `json:"stop_sequence"`
	Usage        map[string]any      `json:"usage,omitempty"`
}

func writeAnthropicMessage(w http.ResponseWriter, spec ResponseSpec, model, content string) {
	blocks := make([]anthropicOutBlock, 0, 2)
	stop := spec.FinishReason
	if spec.Kind == "refusal" {
		if stop == "" {
			stop = "refusal"
		}
	} else {
		if spec.ReasoningContent != "" {
			blocks = append(blocks, anthropicOutBlock{Type: "thinking", Thinking: spec.ReasoningContent, Signature: "fake-signature"})
		}
		blocks = append(blocks, anthropicOutBlock{Type: "text", Text: content})
		if stop == "" {
			stop = "end_turn"
		}
	}
	out := anthropicOut{
		ID:           "msg_fakemodel",
		Type:         "message",
		Role:         "assistant",
		Model:        model,
		Content:      blocks,
		StopReason:   stop,
		StopSequence: nil,
	}
	if p, c, ok := usageValues(spec); ok {
		usage := map[string]any{"input_tokens": p, "output_tokens": c}
		if spec.Usage != nil {
			if spec.Usage.CacheReadInputTokens != nil {
				usage["cache_read_input_tokens"] = *spec.Usage.CacheReadInputTokens
			}
			if spec.Usage.CacheCreationInputTokens != nil {
				usage["cache_creation_input_tokens"] = *spec.Usage.CacheCreationInputTokens
			}
		}
		out.Usage = usage
	}
	writeJSON(w, http.StatusOK, out)
}

func writeHTTPError(w http.ResponseWriter, provider string, spec ResponseSpec) {
	status := spec.Status
	if status == 0 {
		status = 500
	}
	msg := spec.ErrorMessage
	if msg == "" {
		msg = "fake model error"
	}
	typ := spec.ErrorType
	if typ == "" {
		typ = "api_error"
		if status >= 400 && status < 500 {
			typ = "invalid_request_error"
		}
	}
	if provider == "anthropic" {
		writeJSON(w, status, map[string]any{
			"type": "error",
			"error": map[string]any{
				"type":    typ,
				"message": msg,
			},
		})
		return
	}
	errObj := map[string]any{"message": msg, "type": typ}
	if spec.ErrorCode != "" {
		errObj["code"] = spec.ErrorCode
	}
	writeJSON(w, status, map[string]any{"error": errObj})
}

func writeUnsupported(w http.ResponseWriter, provider string, spec ResponseSpec) {
	status := spec.Status
	if status < 400 || status > 599 {
		status = http.StatusBadRequest
	}
	if spec.ErrorMessage != "" {
		writeHTTPError(w, provider, ResponseSpec{
			Status: status, ErrorMessage: spec.ErrorMessage,
			ErrorType: spec.ErrorType, ErrorCode: spec.ErrorCode,
		})
		return
	}
	if provider == "anthropic" {
		writeJSON(w, status, map[string]any{
			"type": "error",
			"error": map[string]any{
				"type":    "invalid_request_error",
				"message": "output_config.format is not supported by this fake model",
			},
		})
		return
	}
	writeJSON(w, status, map[string]any{
		"error": map[string]any{
			"message": "response_format json_schema or json_object is not supported by this fake model",
			"type":    "invalid_request_error",
			"code":    "unsupported_parameter",
		},
	})
}

func writeTruncated(w http.ResponseWriter, provider string) {
	partial := `{"choices":[{"message":`
	if provider == "anthropic" {
		partial = `{"id":"msg_fake","type":"message","content":`
	}
	if hj, ok := w.(http.Hijacker); ok {
		conn, rw, err := hj.Hijack()
		if err == nil {
			_, _ = rw.WriteString("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 4096\r\nConnection: close\r\n\r\n")
			_, _ = rw.WriteString(partial)
			_ = rw.Flush()
			_ = conn.Close()
			return
		}
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", "4096")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(partial))
}

func writeOversized(w http.ResponseWriter, size int64) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", strconv.FormatInt(size, 10))
	w.WriteHeader(http.StatusOK)
	chunk := bytes.Repeat([]byte("x"), 64<<10)
	remaining := size
	for remaining > 0 {
		n := int64(len(chunk))
		if n > remaining {
			n = remaining
		}
		if _, err := w.Write(chunk[:n]); err != nil {
			return
		}
		remaining -= n
	}
}

func writeErrorBody(w http.ResponseWriter, status int, provider, message string) {
	if provider == "anthropic" {
		writeJSON(w, status, map[string]any{
			"type":  "error",
			"error": map[string]any{"type": "invalid_request_error", "message": message},
		})
		return
	}
	writeJSON(w, status, map[string]any{
		"error": map[string]any{"message": message, "type": "invalid_request_error"},
	})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	data, err := json.Marshal(v)
	if err != nil {
		http.Error(w, "fakemodel encode error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(data)
}
