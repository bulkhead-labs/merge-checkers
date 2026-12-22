package eval

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
)

// Offline model providers supported by eval. ModelProviderOpenAICompatible is
// defined alongside the config parser.
const (
	ModelProviderFake    = "fake"
	ModelProviderFixture = "fixture"
)

// Model response kinds. Any non-ok kind becomes an error verdict; nothing but
// a valid verdict-v1 ok response can produce pass, deny or grey.
const (
	ResponseOK        = "ok"
	ResponseMalformed = "malformed"
	ResponseRefusal   = "refusal"
	ResponseError     = "error"
	ResponseTimeout   = "timeout"
)

const maxFixtureBytes = 1 << 20

// Usage is token usage reported by a model attempt.
type Usage struct {
	PromptTokens     int64 `json:"prompt_tokens"`
	CompletionTokens int64 `json:"completion_tokens"`
}

// ModelRequest is the input to one model attempt. Prompt is the rendered
// instructions plus the tag-bound untrusted data block. Repair is true for
// the single repair retry; the fixture request key is unchanged by retries
// and by the delimiter tag.
type ModelRequest struct {
	Check      string
	Case       string
	Model      string
	PromptHash string
	InputHash  string
	Prompt     string
	Repair     bool
}

// ModelResponse is one model attempt's raw response and usage.
type ModelResponse struct {
	Kind  string
	Text  string
	Usage Usage
}

// ModelError is a non-verdict model failure (for example a missing fixture).
// It is always converted to an error verdict, never pass.
type ModelError struct {
	Code   string
	Detail string
}

func (e *ModelError) Error() string {
	if e == nil {
		return "model error"
	}
	if e.Detail == "" {
		return "model error: " + e.Code
	}
	return "model error: " + e.Code + ": " + e.Detail
}

// Model is the sealed model client seam. Implementations live only in this
// package: fake (scripted in-process), fixture (recorded local files) and the
// capped openai-compatible real model backed by internal/models.
type Model interface {
	Generate(ctx context.Context, req ModelRequest) (ModelResponse, error)
	close()
	isEvalModel()
}

// FakeScript is one scripted fake model response from eval-config-v1.
type FakeScript struct {
	Kind     string
	Text     string
	HasText  bool
	Verdict  string
	Findings []Finding
	Usage    Usage
}

type fakeModel struct {
	defaultScript FakeScript
	byCase        map[string]FakeScript
}

func (m *fakeModel) isEvalModel() {}
func (m *fakeModel) close()       {}

func (m *fakeModel) Generate(ctx context.Context, req ModelRequest) (ModelResponse, error) {
	if err := ctx.Err(); err != nil {
		return ModelResponse{}, &ModelError{Code: "model_error", Detail: "context canceled"}
	}
	script := m.defaultScript
	key := req.Case + "/" + req.Check
	if sc, ok := m.byCase[key]; ok {
		script = sc
	}
	switch script.Kind {
	case ResponseOK:
		if script.HasText {
			return ModelResponse{Kind: ResponseOK, Text: script.Text, Usage: script.Usage}, nil
		}
		text, err := EncodeVerdict(Verdict{Verdict: script.Verdict, Findings: script.Findings})
		if err != nil {
			return ModelResponse{}, &ModelError{Code: "model_error", Detail: err.Error()}
		}
		return ModelResponse{Kind: ResponseOK, Text: text, Usage: script.Usage}, nil
	default:
		return ModelResponse{Kind: script.Kind, Text: script.Text, Usage: script.Usage}, nil
	}
}

type fixtureModel struct {
	modelName string
	dir       string
}

func (m *fixtureModel) isEvalModel() {}
func (m *fixtureModel) close()       {}

// FixtureResponse is the recorded response object in a fixture file.
type FixtureResponse struct {
	Kind  string `json:"kind"`
	Text  string `json:"text"`
	Usage Usage  `json:"usage"`
}

// FixtureDoc is the strict schema of evals/fixtures/<check>/<key>.json.
type FixtureDoc struct {
	V          int             `json:"v"`
	Check      string          `json:"check"`
	Case       string          `json:"case"`
	Model      string          `json:"model"`
	PromptHash string          `json:"prompt_hash"`
	InputHash  string          `json:"input_hash"`
	Response   FixtureResponse `json:"response"`
}

func isValidResponseKind(kind string) bool {
	switch kind {
	case ResponseOK, ResponseMalformed, ResponseRefusal, ResponseError, ResponseTimeout:
		return true
	}
	return false
}

func validHexLen(s string, n int) bool {
	if len(s) != n {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

// DecodeFixture strictly decodes one fixture file.
func DecodeFixture(data []byte) (FixtureDoc, error) {
	obj, err := parseStrictObject(data, maxFixtureBytes, "fixture")
	if err != nil {
		return FixtureDoc{}, err
	}
	if err := exactKeys(obj, "v", "check", "case", "model", "prompt_hash", "input_hash", "response"); err != nil {
		return FixtureDoc{}, fmt.Errorf("fixture %w", err)
	}
	var doc FixtureDoc
	v, err := intField(obj, "v")
	if err != nil {
		return FixtureDoc{}, fmt.Errorf("fixture: %w", err)
	}
	if v != 1 {
		return FixtureDoc{}, fmt.Errorf("fixture: unsupported version %d", v)
	}
	doc.V = 1
	if doc.Check, err = stringField(obj, "check", 64); err != nil {
		return FixtureDoc{}, fmt.Errorf("fixture: %w", err)
	}
	if !validCheckID(doc.Check) {
		return FixtureDoc{}, fmt.Errorf("fixture: malformed check id")
	}
	if doc.Case, err = stringField(obj, "case", 256); err != nil {
		return FixtureDoc{}, fmt.Errorf("fixture: %w", err)
	}
	if !validFixtureCaseID(doc.Case) {
		return FixtureDoc{}, fmt.Errorf("fixture: malformed case id")
	}
	if doc.Model, err = stringField(obj, "model", 128); err != nil {
		return FixtureDoc{}, fmt.Errorf("fixture: %w", err)
	}
	if !validModelIdentifier(doc.Model) {
		return FixtureDoc{}, fmt.Errorf("fixture: malformed model identifier")
	}
	if doc.PromptHash, err = stringField(obj, "prompt_hash", 64); err != nil {
		return FixtureDoc{}, fmt.Errorf("fixture: %w", err)
	}
	if !validHexLen(doc.PromptHash, 64) {
		return FixtureDoc{}, fmt.Errorf("fixture: prompt_hash must be 64 lowercase hex")
	}
	if doc.InputHash, err = stringField(obj, "input_hash", 64); err != nil {
		return FixtureDoc{}, fmt.Errorf("fixture: %w", err)
	}
	if !validHexLen(doc.InputHash, 64) {
		return FixtureDoc{}, fmt.Errorf("fixture: input_hash must be 64 lowercase hex")
	}
	resp, err := objectField(obj, "response")
	if err != nil {
		return FixtureDoc{}, fmt.Errorf("fixture: %w", err)
	}
	if err := exactKeys(resp, "kind", "text", "usage"); err != nil {
		return FixtureDoc{}, fmt.Errorf("fixture response %w", err)
	}
	if doc.Response.Kind, err = stringField(resp, "kind", 16); err != nil {
		return FixtureDoc{}, fmt.Errorf("fixture response: %w", err)
	}
	if !isValidResponseKind(doc.Response.Kind) {
		return FixtureDoc{}, fmt.Errorf("fixture response: invalid kind %q", doc.Response.Kind)
	}
	if doc.Response.Text, err = stringField(resp, "text", maxModelOutputBytes); err != nil {
		return FixtureDoc{}, fmt.Errorf("fixture response: %w", err)
	}
	if err := checkNoNUL("fixture response text", doc.Response.Text); err != nil {
		return FixtureDoc{}, err
	}
	usageObj, err := objectField(resp, "usage")
	if err != nil {
		return FixtureDoc{}, fmt.Errorf("fixture response: %w", err)
	}
	if doc.Response.Usage, err = parseUsageObject(usageObj, "fixture response usage"); err != nil {
		return FixtureDoc{}, err
	}
	return doc, nil
}

func parseUsageValue(v any, what string) (Usage, error) {
	obj, ok := v.(map[string]any)
	if !ok {
		return Usage{}, fmt.Errorf("%s must be a JSON object", what)
	}
	return parseUsageObject(obj, what)
}

func parseUsageObject(obj map[string]any, what string) (Usage, error) {
	if err := exactKeys(obj, "prompt_tokens", "completion_tokens"); err != nil {
		return Usage{}, fmt.Errorf("%s %w", what, err)
	}
	var u Usage
	var err error
	if u.PromptTokens, err = intField(obj, "prompt_tokens"); err != nil {
		return Usage{}, fmt.Errorf("%s: %w", what, err)
	}
	if u.CompletionTokens, err = intField(obj, "completion_tokens"); err != nil {
		return Usage{}, fmt.Errorf("%s: %w", what, err)
	}
	if u.PromptTokens < 0 || u.CompletionTokens < 0 {
		return Usage{}, fmt.Errorf("%s: token counts must be non-negative", what)
	}
	return u, nil
}

func (m *fixtureModel) Generate(ctx context.Context, req ModelRequest) (ModelResponse, error) {
	if err := ctx.Err(); err != nil {
		return ModelResponse{}, &ModelError{Code: "model_error", Detail: "context canceled"}
	}
	if !validCheckID(req.Check) || req.Model != m.modelName || req.PromptHash == "" || req.InputHash == "" {
		return ModelResponse{}, &ModelError{Code: "fixture_invalid", Detail: "request is malformed"}
	}
	key := RequestKey(req.Check, req.Case, req.Model, req.PromptHash, req.InputHash)
	checkDir := filepath.Join(m.dir, req.Check)
	if info, err := os.Lstat(checkDir); err != nil {
		if os.IsNotExist(err) {
			return ModelResponse{}, &ModelError{Code: "fixture_missing", Detail: "fixture directory is missing"}
		}
		return ModelResponse{}, &ModelError{Code: "fixture_invalid", Detail: "fixture directory is unreadable"}
	} else if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return ModelResponse{}, &ModelError{Code: "fixture_invalid", Detail: "fixture directory is invalid"}
	}
	filePath := filepath.Join(checkDir, key+".json")
	if _, err := os.Lstat(filePath); err != nil {
		if os.IsNotExist(err) {
			return ModelResponse{}, &ModelError{Code: "fixture_missing", Detail: "fixture file is missing"}
		}
		return ModelResponse{}, &ModelError{Code: "fixture_invalid", Detail: "fixture file is unreadable"}
	}
	data, err := readRegularFile("fixture file", filePath, maxFixtureBytes, true)
	if err != nil {
		if os.IsNotExist(err) {
			return ModelResponse{}, &ModelError{Code: "fixture_missing", Detail: "fixture file is missing"}
		}
		return ModelResponse{}, &ModelError{Code: "fixture_invalid", Detail: "fixture file is unreadable"}
	}
	doc, err := DecodeFixture(data)
	if err != nil {
		return ModelResponse{}, &ModelError{Code: "fixture_invalid", Detail: "fixture file is invalid"}
	}
	if doc.Check != req.Check || doc.Case != req.Case || doc.Model != req.Model ||
		doc.PromptHash != req.PromptHash || doc.InputHash != req.InputHash {
		return ModelResponse{}, &ModelError{Code: "fixture_mismatch", Detail: "fixture identity does not match request"}
	}
	return ModelResponse{Kind: doc.Response.Kind, Text: doc.Response.Text, Usage: doc.Response.Usage}, nil
}

func newModel(cfg ModelConfig, state *runState) (Model, error) {
	switch cfg.Provider {
	case ModelProviderFake:
		byCase := make(map[string]FakeScript, len(cfg.ByCase))
		for k, v := range cfg.ByCase {
			byCase[k] = v
		}
		return &fakeModel{defaultScript: cfg.Default, byCase: byCase}, nil
	case ModelProviderFixture:
		if cfg.FixturesDir == "" {
			return nil, fmt.Errorf("fixture model %q has no fixtures directory", cfg.Name)
		}
		return &fixtureModel{modelName: cfg.Model, dir: cfg.FixturesDir}, nil
	case ModelProviderOpenAICompatible, ModelProviderAnthropic:
		return newRealModel(cfg, state)
	default:
		return nil, fmt.Errorf("model %q uses unsupported provider %q", cfg.Name, cfg.Provider)
	}
}

func validModelIdentifier(s string) bool {
	if s == "" || len(s) > 128 {
		return false
	}
	first := s[0]
	if !((first >= 'a' && first <= 'z') || (first >= 'A' && first <= 'Z') || (first >= '0' && first <= '9')) {
		return false
	}
	for i := 1; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
			c == '.' || c == '_' || c == ':' || c == '-' {
			continue
		}
		if c == '/' {
			if i == len(s)-1 || s[i+1] == '/' {
				return false
			}
			continue
		}
		return false
	}
	return true
}
