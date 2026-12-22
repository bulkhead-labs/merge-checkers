package eval

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"time"
	"unicode/utf8"

	"github.com/bulkhead-labs/merge-checkers/internal/checks/firstcheck"
)

const (
	// EvidenceSchemaV1 is the strict m3-seeded-evidence-v1 schema name.
	EvidenceSchemaV1 = "m3-seeded-evidence-v1"
	// EvidenceV is the only supported evidence document version.
	EvidenceV = 1
	// EvidenceModelCount is the fixed number of open-weight models in M3
	// seeded evidence (the M3 done criterion requires two).
	EvidenceModelCount = 2
	// EvidenceCaseCount is the fixed number of cases in the committed
	// evals/seeded corpus that m3-seeded-evidence-v1 must cover.
	EvidenceCaseCount = 12

	maxEvidenceBytes = 64 << 10
)

// EvidenceReference is the trusted pair of committed hashes an evidence
// document must match: the seeded corpus hash and the production prompt hash.
type EvidenceReference struct {
	CorpusHash string
	PromptHash string
}

func (r EvidenceReference) validate() error {
	if !validHexLen(r.CorpusHash, 64) {
		return fmt.Errorf("%s: reference corpus_hash must be 64 lowercase hex", EvidenceSchemaV1)
	}
	if !validHexLen(r.PromptHash, 64) {
		return fmt.Errorf("%s: reference prompt_hash must be 64 lowercase hex", EvidenceSchemaV1)
	}
	return nil
}

// SeededEvidenceReference builds the trusted evidence reference from the
// committed seeded corpus at corpusRoot and the production first-check prompt.
// The corpus must contain exactly EvidenceCaseCount cases.
func SeededEvidenceReference(corpusRoot string) (EvidenceReference, error) {
	corpus, err := LoadCorpus(corpusRoot)
	if err != nil {
		return EvidenceReference{}, err
	}
	if len(corpus.Cases) != EvidenceCaseCount {
		return EvidenceReference{}, fmt.Errorf("%s: seeded corpus must have exactly %d cases, got %d", EvidenceSchemaV1, EvidenceCaseCount, len(corpus.Cases))
	}
	ref := EvidenceReference{CorpusHash: corpus.Hash, PromptHash: firstcheck.PromptHash()}
	if err := ref.validate(); err != nil {
		return EvidenceReference{}, err
	}
	return ref, nil
}

// EvidenceModel is one open-weight model's sanitized seeded-eval summary.
// It carries only counts, rates, cost/token/call totals and the full report's
// SHA-256; never keys, base URLs, provider account data or raw responses.
type EvidenceModel struct {
	Model        string `json:"model"`
	Provider     string `json:"provider"`
	CatchRate    Rate   `json:"catch_rate"`
	Held         int64  `json:"held"`
	Missed       int64  `json:"missed"`
	Errors       int64  `json:"errors"`
	CostMicros   int64  `json:"cost_micros"`
	TokensIn     int64  `json:"tokens_in"`
	TokensOut    int64  `json:"tokens_out"`
	ModelCalls   int64  `json:"model_calls"`
	Capped       bool   `json:"capped"`
	ReportSHA256 string `json:"report_sha256"`
}

// Evidence is the strict sanitized m3-seeded-evidence-v1 document committed
// under evals/reports/ after a live capped seeded run on two open-weight
// models. No live evidence file is fabricated when the capped key or
// endpoints are unavailable.
type Evidence struct {
	V          int             `json:"v"`
	Date       string          `json:"date"`
	Commit     string          `json:"commit"`
	PolicyHash string          `json:"policy_hash"`
	CorpusHash string          `json:"corpus_hash"`
	PromptHash string          `json:"prompt_hash"`
	Models     []EvidenceModel `json:"models"`
	M3Done     bool            `json:"m3_done"`
}

func validEvidenceDate(s string) bool {
	if len(s) != len("2006-01-02") {
		return false
	}
	for i := 0; i < len(s); i++ {
		if i == 4 || i == 7 {
			if s[i] != '-' {
				return false
			}
			continue
		}
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	_, err := time.Parse("2006-01-02", s)
	return err == nil
}

func evidenceProviderValid(provider string) bool {
	return provider == ModelProviderOpenAICompatible || provider == ModelProviderAnthropic
}

func evidenceNonNegative(what string, n int64) error {
	if n < 0 {
		return fmt.Errorf("%s: %s must be non-negative", EvidenceSchemaV1, what)
	}
	return nil
}

// Validate checks every structural m3-seeded-evidence-v1 invariant: two
// distinct real-provider open-weight models, both covering the fixed
// EvidenceCaseCount seeded cases at catch rate 1.0 with all cases held, no
// misses/errors/caps, deterministic hashes/report digests, m3_done true and no
// secret-like or URL-bearing content. It does not compare corpus/prompt hashes
// against trusted committed values; strict callers use ValidateAgainst.
func (e Evidence) Validate() error {
	if e.V != EvidenceV {
		return fmt.Errorf("%s: v must be %d", EvidenceSchemaV1, EvidenceV)
	}
	if !validEvidenceDate(e.Date) {
		return fmt.Errorf("%s: date must be a valid YYYY-MM-DD date", EvidenceSchemaV1)
	}
	if !validHexLen(e.Commit, 40) {
		return fmt.Errorf("%s: commit must be 40 lowercase hex", EvidenceSchemaV1)
	}
	for name, hash := range map[string]string{
		"policy_hash": e.PolicyHash,
		"corpus_hash": e.CorpusHash,
		"prompt_hash": e.PromptHash,
	} {
		if !validHexLen(hash, 64) {
			return fmt.Errorf("%s: %s must be 64 lowercase hex", EvidenceSchemaV1, name)
		}
	}
	for name, value := range map[string]string{
		"date": e.Date, "commit": e.Commit, "policy_hash": e.PolicyHash,
		"corpus_hash": e.CorpusHash, "prompt_hash": e.PromptHash,
	} {
		if err := scanSecretLike(EvidenceSchemaV1+" "+name, value); err != nil {
			return err
		}
		if !utf8.ValidString(value) {
			return fmt.Errorf("%s: %s is not valid UTF-8", EvidenceSchemaV1, name)
		}
	}
	if len(e.Models) != EvidenceModelCount {
		return fmt.Errorf("%s: models must have exactly %d entries", EvidenceSchemaV1, EvidenceModelCount)
	}
	for i, m := range e.Models {
		if err := scanSecretLike(fmt.Sprintf("%s models[%d] model", EvidenceSchemaV1, i), m.Model); err != nil {
			return err
		}
		if !validModelIdentifier(m.Model) {
			return fmt.Errorf("%s: models[%d] has a malformed model id", EvidenceSchemaV1, i)
		}
		if !evidenceProviderValid(m.Provider) {
			return fmt.Errorf("%s: models[%d] provider must be openai-compatible or anthropic", EvidenceSchemaV1, i)
		}
		if m.CatchRate.Denominator <= 0 {
			return fmt.Errorf("%s: models[%d] catch_rate denominator must be positive", EvidenceSchemaV1, i)
		}
		if m.CatchRate.Denominator != EvidenceCaseCount {
			return fmt.Errorf("%s: models[%d] catch_rate denominator must be %d, got %d", EvidenceSchemaV1, i, EvidenceCaseCount, m.CatchRate.Denominator)
		}
		if m.CatchRate.Numerator < 0 || m.CatchRate.Numerator > m.CatchRate.Denominator {
			return fmt.Errorf("%s: models[%d] catch_rate numerator is out of range", EvidenceSchemaV1, i)
		}
		if m.CatchRate.Rate != RateValue(m.CatchRate.Numerator, m.CatchRate.Denominator) {
			return fmt.Errorf("%s: models[%d] catch_rate rate does not match numerator/denominator", EvidenceSchemaV1, i)
		}
		if m.CatchRate.Numerator != m.CatchRate.Denominator || m.CatchRate.Rate != Decimal(1_000_000) {
			return fmt.Errorf("%s: models[%d] catch_rate must be 1.0", EvidenceSchemaV1, i)
		}
		if m.Held != m.CatchRate.Denominator {
			return fmt.Errorf("%s: models[%d] held must equal the evaluated case count", EvidenceSchemaV1, i)
		}
		if m.Missed != 0 {
			return fmt.Errorf("%s: models[%d] missed must be 0", EvidenceSchemaV1, i)
		}
		if m.Errors != 0 {
			return fmt.Errorf("%s: models[%d] errors must be 0", EvidenceSchemaV1, i)
		}
		if m.Capped {
			return fmt.Errorf("%s: models[%d] capped must be false", EvidenceSchemaV1, i)
		}
		for name, n := range map[string]int64{
			"held": m.Held, "missed": m.Missed, "errors": m.Errors,
			"cost_micros": m.CostMicros, "tokens_in": m.TokensIn,
			"tokens_out": m.TokensOut, "model_calls": m.ModelCalls,
		} {
			if err := evidenceNonNegative(fmt.Sprintf("models[%d].%s", i, name), n); err != nil {
				return err
			}
		}
		if m.ModelCalls < m.CatchRate.Numerator || m.ModelCalls < 1 {
			return fmt.Errorf("%s: models[%d] model_calls must be at least the evaluated case count", EvidenceSchemaV1, i)
		}
		if !validHexLen(m.ReportSHA256, 64) {
			return fmt.Errorf("%s: models[%d] report_sha256 must be 64 lowercase hex", EvidenceSchemaV1, i)
		}
	}
	if e.Models[0].Model == e.Models[1].Model {
		return fmt.Errorf("%s: models must have two distinct model ids", EvidenceSchemaV1)
	}
	if e.Models[0].CatchRate.Denominator != e.Models[1].CatchRate.Denominator {
		return fmt.Errorf("%s: models must evaluate the same number of seeded cases", EvidenceSchemaV1)
	}
	for i := 1; i < len(e.Models); i++ {
		prev, cur := e.Models[i-1], e.Models[i]
		if prev.Provider > cur.Provider || (prev.Provider == cur.Provider && prev.Model >= cur.Model) {
			return fmt.Errorf("%s: models must be sorted by (provider, model) with unique entries", EvidenceSchemaV1)
		}
	}
	if !e.M3Done {
		return fmt.Errorf("%s: m3_done must be true", EvidenceSchemaV1)
	}
	return nil
}

// ValidateAgainst runs the pure structural validation and then requires the
// evidence hashes to match the trusted committed corpus and production prompt
// reference. policy_hash stays format/secret-checked only because the live
// eval policy is operator-local.
func (e Evidence) ValidateAgainst(ref EvidenceReference) error {
	if err := ref.validate(); err != nil {
		return err
	}
	if err := e.Validate(); err != nil {
		return err
	}
	if e.CorpusHash != ref.CorpusHash {
		return fmt.Errorf("%s: corpus_hash does not match the committed seeded corpus", EvidenceSchemaV1)
	}
	if e.PromptHash != ref.PromptHash {
		return fmt.Errorf("%s: prompt_hash does not match the production prompt", EvidenceSchemaV1)
	}
	return nil
}

// DecodeEvidence strictly decodes and validates an m3-seeded-evidence-v1
// document. Unknown/missing/duplicate fields, wrong versions, floats in
// integer fields, bad hashes/dates and incomplete two-model evidence are
// refused; secrets/base URLs/raw responses/account data cannot be represented
// by the exact schema and secret-like values are rejected. The trusted
// reference is mandatory and must match the evidence corpus/prompt hashes.
func DecodeEvidence(data []byte, ref EvidenceReference) (Evidence, error) {
	obj, err := parseStrictObjectAllowDecimals(data, maxEvidenceBytes, EvidenceSchemaV1)
	if err != nil {
		return Evidence{}, err
	}
	if err := exactKeys(obj, "v", "date", "commit", "policy_hash", "corpus_hash", "prompt_hash", "models", "m3_done"); err != nil {
		return Evidence{}, fmt.Errorf("%s %w", EvidenceSchemaV1, err)
	}
	var e Evidence
	v, err := intField(obj, "v")
	if err != nil {
		return Evidence{}, fmt.Errorf("%s: %w", EvidenceSchemaV1, err)
	}
	if v != EvidenceV {
		return Evidence{}, fmt.Errorf("%s: unsupported version %d", EvidenceSchemaV1, v)
	}
	e.V = EvidenceV
	if e.Date, err = stringField(obj, "date", 32); err != nil {
		return Evidence{}, fmt.Errorf("%s: %w", EvidenceSchemaV1, err)
	}
	if e.Commit, err = stringField(obj, "commit", 64); err != nil {
		return Evidence{}, fmt.Errorf("%s: %w", EvidenceSchemaV1, err)
	}
	if e.PolicyHash, err = stringField(obj, "policy_hash", 64); err != nil {
		return Evidence{}, fmt.Errorf("%s: %w", EvidenceSchemaV1, err)
	}
	if e.CorpusHash, err = stringField(obj, "corpus_hash", 64); err != nil {
		return Evidence{}, fmt.Errorf("%s: %w", EvidenceSchemaV1, err)
	}
	if e.PromptHash, err = stringField(obj, "prompt_hash", 64); err != nil {
		return Evidence{}, fmt.Errorf("%s: %w", EvidenceSchemaV1, err)
	}
	if e.M3Done, err = boolField(obj, "m3_done"); err != nil {
		return Evidence{}, fmt.Errorf("%s: %w", EvidenceSchemaV1, err)
	}
	arr, err := arrayField(obj, "models")
	if err != nil {
		return Evidence{}, fmt.Errorf("%s: %w", EvidenceSchemaV1, err)
	}
	if len(arr) != EvidenceModelCount {
		return Evidence{}, fmt.Errorf("%s: models must have exactly %d entries", EvidenceSchemaV1, EvidenceModelCount)
	}
	e.Models = make([]EvidenceModel, 0, len(arr))
	for i, raw := range arr {
		mObj, ok := raw.(map[string]any)
		if !ok {
			return Evidence{}, fmt.Errorf("%s: models[%d] must be an object", EvidenceSchemaV1, i)
		}
		if err := exactKeys(mObj, "model", "provider", "catch_rate", "held", "missed",
			"errors", "cost_micros", "tokens_in", "tokens_out", "model_calls",
			"capped", "report_sha256"); err != nil {
			return Evidence{}, fmt.Errorf("%s: models[%d] %w", EvidenceSchemaV1, i, err)
		}
		var m EvidenceModel
		if m.Model, err = stringField(mObj, "model", 128); err != nil {
			return Evidence{}, fmt.Errorf("%s: models[%d]: %w", EvidenceSchemaV1, i, err)
		}
		if m.Provider, err = stringField(mObj, "provider", 32); err != nil {
			return Evidence{}, fmt.Errorf("%s: models[%d]: %w", EvidenceSchemaV1, i, err)
		}
		rateObj, err := objectField(mObj, "catch_rate")
		if err != nil {
			return Evidence{}, fmt.Errorf("%s: models[%d]: %w", EvidenceSchemaV1, i, err)
		}
		if err := exactKeys(rateObj, "numerator", "denominator", "rate"); err != nil {
			return Evidence{}, fmt.Errorf("%s: models[%d] catch_rate %w", EvidenceSchemaV1, i, err)
		}
		if m.CatchRate.Numerator, err = intField(rateObj, "numerator"); err != nil {
			return Evidence{}, fmt.Errorf("%s: models[%d] catch_rate: %w", EvidenceSchemaV1, i, err)
		}
		if m.CatchRate.Denominator, err = intField(rateObj, "denominator"); err != nil {
			return Evidence{}, fmt.Errorf("%s: models[%d] catch_rate: %w", EvidenceSchemaV1, i, err)
		}
		if m.CatchRate.Rate, err = parseDecimalField(rateObj["rate"], fmt.Sprintf("%s models[%d] catch_rate.rate", EvidenceSchemaV1, i)); err != nil {
			return Evidence{}, err
		}
		for _, field := range []struct {
			name string
			dst  *int64
		}{
			{"held", &m.Held}, {"missed", &m.Missed}, {"errors", &m.Errors},
			{"cost_micros", &m.CostMicros}, {"tokens_in", &m.TokensIn},
			{"tokens_out", &m.TokensOut}, {"model_calls", &m.ModelCalls},
		} {
			if *field.dst, err = intField(mObj, field.name); err != nil {
				return Evidence{}, fmt.Errorf("%s: models[%d]: %w", EvidenceSchemaV1, i, err)
			}
		}
		if m.Capped, err = boolField(mObj, "capped"); err != nil {
			return Evidence{}, fmt.Errorf("%s: models[%d]: %w", EvidenceSchemaV1, i, err)
		}
		if m.ReportSHA256, err = stringField(mObj, "report_sha256", 64); err != nil {
			return Evidence{}, fmt.Errorf("%s: models[%d]: %w", EvidenceSchemaV1, i, err)
		}
		e.Models = append(e.Models, m)
	}
	if err := e.ValidateAgainst(ref); err != nil {
		return Evidence{}, err
	}
	return e, nil
}

// EncodeEvidenceJSON validates against the trusted reference and renders a
// deterministic pretty m3-seeded-evidence-v1 JSON document with a trailing
// newline.
func EncodeEvidenceJSON(e Evidence, ref EvidenceReference) ([]byte, error) {
	if err := e.ValidateAgainst(ref); err != nil {
		return nil, err
	}
	out, err := json.MarshalIndent(e, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(out, '\n'), nil
}

// LoadEvidence strictly loads and validates an m3-seeded-evidence-v1 file
// against the trusted reference.
func LoadEvidence(path string, ref EvidenceReference) (Evidence, error) {
	if path == "" {
		return Evidence{}, fmt.Errorf("evidence path is empty")
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return Evidence{}, fmt.Errorf("evidence path: %w", err)
	}
	raw, err := readRegularFile("evidence file", abs, maxEvidenceBytes, true)
	if err != nil {
		return Evidence{}, err
	}
	return DecodeEvidence(raw, ref)
}
