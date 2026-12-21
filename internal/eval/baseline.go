package eval

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

const (
	// BaselineV is the eval-baseline-v1 version.
	BaselineV = 1

	maxBaselineBytes     = 8 << 20
	maxBudgetsBytes      = 64 << 10
	maxBaselineCases     = 10000
	maxBudgetRateDecimal = Decimal(1_000_000)
)

// Budgets are optional eval-baseline-v1 acceptance budgets. Rate budgets are
// decimal fractions in [0, 1]; count/cost budgets are non-negative integers.
type Budgets struct {
	MinCatchRate                 *Decimal           `json:"min_catch_rate,omitempty"`
	MaxFalsePositiveRate         *Decimal           `json:"max_false_positive_rate,omitempty"`
	MaxFalsePositiveRatePerCheck map[string]Decimal `json:"max_false_positive_rate_per_check,omitempty"`
	MaxCostMicros                *int64             `json:"max_cost_micros,omitempty"`
	MaxModelCalls                *int64             `json:"max_model_calls,omitempty"`
}

// Empty reports whether no budgets are configured.
func (b Budgets) Empty() bool {
	return b.MinCatchRate == nil && b.MaxFalsePositiveRate == nil &&
		len(b.MaxFalsePositiveRatePerCheck) == 0 &&
		b.MaxCostMicros == nil && b.MaxModelCalls == nil
}

func parseDecimalField(v any, what string) (Decimal, error) {
	num, ok := v.(json.Number)
	if !ok {
		return 0, fmt.Errorf("%s must be a JSON decimal number", what)
	}
	s := num.String()
	if !validDecimalNumberToken(s) {
		return 0, fmt.Errorf("%s must be a plain decimal with at most six fractional digits", what)
	}
	var d Decimal
	if err := d.UnmarshalJSON([]byte(s)); err != nil {
		return 0, fmt.Errorf("%s: %w", what, err)
	}
	return d, nil
}

func parseBudgetRate(v any, what string) (Decimal, error) {
	d, err := parseDecimalField(v, what)
	if err != nil {
		return 0, err
	}
	if d < 0 || d > maxBudgetRateDecimal {
		return 0, fmt.Errorf("%s must be between 0 and 1", what)
	}
	return d, nil
}

func parseBudgetCount(v any, what string) (int64, error) {
	num, ok := v.(json.Number)
	if !ok {
		return 0, fmt.Errorf("%s must be a JSON integer", what)
	}
	s := num.String()
	for i := 0; i < len(s); i++ {
		if !(s[i] >= '0' && s[i] <= '9') {
			return 0, fmt.Errorf("%s must be a non-negative JSON integer", what)
		}
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n < 0 || n > 1<<53 {
		return 0, fmt.Errorf("%s is out of range", what)
	}
	return n, nil
}

func parseBudgetsObject(obj map[string]any, what string) (Budgets, error) {
	if err := allowedKeys(obj, what, nil,
		"min_catch_rate", "max_false_positive_rate",
		"max_false_positive_rate_per_check", "max_cost_micros", "max_model_calls"); err != nil {
		return Budgets{}, err
	}
	var b Budgets
	if raw, ok := obj["min_catch_rate"]; ok {
		d, err := parseBudgetRate(raw, what+" min_catch_rate")
		if err != nil {
			return Budgets{}, err
		}
		b.MinCatchRate = &d
	}
	if raw, ok := obj["max_false_positive_rate"]; ok {
		d, err := parseBudgetRate(raw, what+" max_false_positive_rate")
		if err != nil {
			return Budgets{}, err
		}
		b.MaxFalsePositiveRate = &d
	}
	if raw, ok := obj["max_false_positive_rate_per_check"]; ok {
		mObj, ok := raw.(map[string]any)
		if !ok {
			return Budgets{}, fmt.Errorf("%s max_false_positive_rate_per_check must be a JSON object", what)
		}
		if len(mObj) == 0 {
			return Budgets{}, fmt.Errorf("%s max_false_positive_rate_per_check must not be empty", what)
		}
		keys := make([]string, 0, len(mObj))
		for k := range mObj {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		b.MaxFalsePositiveRatePerCheck = make(map[string]Decimal, len(mObj))
		for _, k := range keys {
			if !validCheckID(k) {
				return Budgets{}, fmt.Errorf("%s max_false_positive_rate_per_check has malformed check id %q", what, k)
			}
			d, err := parseBudgetRate(mObj[k], what+" max_false_positive_rate_per_check."+k)
			if err != nil {
				return Budgets{}, err
			}
			b.MaxFalsePositiveRatePerCheck[k] = d
		}
	}
	if raw, ok := obj["max_cost_micros"]; ok {
		n, err := parseBudgetCount(raw, what+" max_cost_micros")
		if err != nil {
			return Budgets{}, err
		}
		b.MaxCostMicros = &n
	}
	if raw, ok := obj["max_model_calls"]; ok {
		n, err := parseBudgetCount(raw, what+" max_model_calls")
		if err != nil {
			return Budgets{}, err
		}
		b.MaxModelCalls = &n
	}
	return b, nil
}

// LoadBudgets strictly loads a budgets JSON object from path.
func LoadBudgets(path string) (Budgets, error) {
	if path == "" {
		return Budgets{}, fmt.Errorf("budgets path is empty")
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return Budgets{}, fmt.Errorf("budgets path: %w", err)
	}
	raw, err := readRegularFile("budgets file", abs, maxBudgetsBytes, true)
	if err != nil {
		return Budgets{}, err
	}
	obj, err := parseStrictObjectAllowDecimals(raw, maxBudgetsBytes, "budgets")
	if err != nil {
		return Budgets{}, err
	}
	return parseBudgetsObject(obj, "budgets")
}

// BaselineCase records one case's decision and per-check outcomes.
type BaselineCase struct {
	ID              string            `json:"id"`
	Caught          bool              `json:"caught"`
	FalsePositive   bool              `json:"false_positive"`
	DecisionOutcome string            `json:"decision_outcome"`
	Verdicts        map[string]string `json:"verdicts"`
}

// Baseline is the deterministic eval-baseline-v1 document.
type Baseline struct {
	V       int            `json:"v"`
	Name    string         `json:"name"`
	Config  ReportConfig   `json:"config"`
	Cases   []BaselineCase `json:"cases"`
	Budgets Budgets        `json:"budgets"`
}

// BaselineChange is one comparison entry between a baseline and a report.
type BaselineChange struct {
	Case   string `json:"case"`
	Check  string `json:"check"`
	Change string `json:"change"`
	From   string `json:"from"`
	To     string `json:"to"`
}

// ComparisonSummary counts comparison changes by type.
type ComparisonSummary struct {
	NewFalsePositive   int `json:"new_false_positive"`
	FixedFalsePositive int `json:"fixed_false_positive"`
	NewMiss            int `json:"new_miss"`
	FixedMiss          int `json:"fixed_miss"`
	ChangedOther       int `json:"changed_other"`
}

// BudgetValue is a rate decimal or an integer count/cost in a budget result.
type BudgetValue struct {
	IsRate bool
	Rate   Decimal
	Count  int64
}

// MarshalJSON writes rate budgets as six-decimal numbers and count/cost
// budgets as JSON integers.
func (v BudgetValue) MarshalJSON() ([]byte, error) {
	if v.IsRate {
		return []byte(v.Rate.String()), nil
	}
	return []byte(strconv.FormatInt(v.Count, 10)), nil
}

// UnmarshalJSON parses either an integer or a decimal number.
func (v *BudgetValue) UnmarshalJSON(data []byte) error {
	s := strings.TrimSpace(string(data))
	if strings.ContainsAny(s, ".eE") {
		var d Decimal
		if err := d.UnmarshalJSON(data); err != nil {
			return err
		}
		*v = BudgetValue{IsRate: true, Rate: d}
		return nil
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return fmt.Errorf("budget value %q is not an integer or decimal", s)
	}
	*v = BudgetValue{Count: n}
	return nil
}

// BudgetResult is the outcome of enforcing one baseline budget.
type BudgetResult struct {
	Metric string      `json:"metric"`
	Limit  BudgetValue `json:"limit"`
	Actual BudgetValue `json:"actual"`
	OK     bool        `json:"ok"`
}

// Comparison is the report's baseline diff and budget outcome.
type Comparison struct {
	Baseline string            `json:"baseline"`
	Changed  []BaselineChange  `json:"changed"`
	Summary  ComparisonSummary `json:"summary"`
	Budgets  []BudgetResult    `json:"budgets"`
}

func validBaselineName(s string) error {
	if s == "" || len(s) > maxReplayNameBytes || strings.TrimSpace(s) != s {
		return fmt.Errorf("baseline name is empty or malformed")
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return fmt.Errorf("baseline name contains a control character")
		}
	}
	return nil
}

func validateBudgetsForConfig(b Budgets, cfg ReportConfig) error {
	if len(b.MaxFalsePositiveRatePerCheck) == 0 {
		return nil
	}
	ids := map[string]bool{}
	for _, c := range cfg.Checks {
		ids[c.ID] = true
	}
	keys := make([]string, 0, len(b.MaxFalsePositiveRatePerCheck))
	for k := range b.MaxFalsePositiveRatePerCheck {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if !validCheckID(k) || !ids[k] {
			return fmt.Errorf("budget references check %q which is not in the eval config", k)
		}
	}
	return nil
}

// BuildBaseline records a report's config, case decisions and verdict
// outcomes as a deterministic eval-baseline-v1 document.
func BuildBaseline(r *Report, name string, budgets Budgets) (*Baseline, error) {
	if r == nil {
		return nil, fmt.Errorf("eval: nil report")
	}
	if r.V != ReportV {
		return nil, fmt.Errorf("eval: unsupported report version %d", r.V)
	}
	if name == "" {
		name = r.Set
	}
	if err := validBaselineName(name); err != nil {
		return nil, err
	}
	if err := validateBudgetsForConfig(budgets, r.Config); err != nil {
		return nil, err
	}
	cfg := r.Config
	cfg.Checks = append([]ReportCheck(nil), r.Config.Checks...)
	cases := append([]CaseReport(nil), r.Cases...)
	sort.Slice(cases, func(i, j int) bool { return cases[i].ID < cases[j].ID })
	out := &Baseline{
		V:       BaselineV,
		Name:    name,
		Config:  cfg,
		Cases:   make([]BaselineCase, 0, len(cases)),
		Budgets: budgets,
	}
	for _, c := range cases {
		verdicts := make(map[string]string, len(c.Verdicts))
		for _, v := range c.Verdicts {
			verdicts[v.Check] = v.Outcome
		}
		out.Cases = append(out.Cases, BaselineCase{
			ID:              c.ID,
			Caught:          c.Caught,
			FalsePositive:   c.FalsePositive,
			DecisionOutcome: c.Decision.Outcome,
			Verdicts:        verdicts,
		})
	}
	return out, nil
}

// RenderBaselineJSON renders a deterministic pretty baseline document.
func RenderBaselineJSON(b *Baseline) ([]byte, error) {
	if b == nil {
		return nil, fmt.Errorf("eval: nil baseline")
	}
	raw, err := json.MarshalIndent(b, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(raw, '\n'), nil
}

func parseReportConfigObject(raw map[string]any, what string) (ReportConfig, error) {
	if err := allowedKeys(raw, what, []string{"policy_hash", "checks"}, "policy_hash", "corpus_hash", "replay_hash", "checks"); err != nil {
		return ReportConfig{}, err
	}
	var cfg ReportConfig
	var err error
	if cfg.PolicyHash, err = stringField(raw, "policy_hash", 64); err != nil {
		return ReportConfig{}, fmt.Errorf("%s: %w", what, err)
	}
	if !validHexLen(cfg.PolicyHash, 64) {
		return ReportConfig{}, fmt.Errorf("%s: policy_hash must be 64 lowercase hex", what)
	}
	_, hasCorpus := raw["corpus_hash"]
	_, hasReplay := raw["replay_hash"]
	if hasCorpus == hasReplay {
		return ReportConfig{}, fmt.Errorf("%s: exactly one of corpus_hash or replay_hash is required", what)
	}
	if hasCorpus {
		if cfg.CorpusHash, err = stringField(raw, "corpus_hash", 64); err != nil {
			return ReportConfig{}, fmt.Errorf("%s: %w", what, err)
		}
		if !validHexLen(cfg.CorpusHash, 64) {
			return ReportConfig{}, fmt.Errorf("%s: corpus_hash must be 64 lowercase hex", what)
		}
	}
	if hasReplay {
		if cfg.ReplayHash, err = stringField(raw, "replay_hash", 64); err != nil {
			return ReportConfig{}, fmt.Errorf("%s: %w", what, err)
		}
		if !validHexLen(cfg.ReplayHash, 64) {
			return ReportConfig{}, fmt.Errorf("%s: replay_hash must be 64 lowercase hex", what)
		}
	}
	arr, err := arrayField(raw, "checks")
	if err != nil {
		return ReportConfig{}, fmt.Errorf("%s: %w", what, err)
	}
	if len(arr) == 0 || len(arr) > 256 {
		return ReportConfig{}, fmt.Errorf("%s: checks must have 1..256 entries", what)
	}
	seen := map[string]bool{}
	cfg.Checks = make([]ReportCheck, 0, len(arr))
	for i, item := range arr {
		obj, ok := item.(map[string]any)
		if !ok {
			return ReportConfig{}, fmt.Errorf("%s checks[%d] must be an object", what, i)
		}
		if err := exactKeys(obj, "id", "kind", "prompt_hash", "model", "provider"); err != nil {
			return ReportConfig{}, fmt.Errorf("%s checks[%d] %w", what, i, err)
		}
		var rc ReportCheck
		if rc.ID, err = stringField(obj, "id", 64); err != nil {
			return ReportConfig{}, fmt.Errorf("%s checks[%d]: %w", what, i, err)
		}
		if !validCheckID(rc.ID) || seen[rc.ID] {
			return ReportConfig{}, fmt.Errorf("%s checks[%d]: invalid or duplicate check id", what, i)
		}
		seen[rc.ID] = true
		if rc.Kind, err = stringField(obj, "kind", 16); err != nil {
			return ReportConfig{}, fmt.Errorf("%s checks[%d]: %w", what, i, err)
		}
		if rc.PromptHash, err = stringField(obj, "prompt_hash", 64); err != nil {
			return ReportConfig{}, fmt.Errorf("%s checks[%d]: %w", what, i, err)
		}
		if rc.Model, err = stringField(obj, "model", 128); err != nil {
			return ReportConfig{}, fmt.Errorf("%s checks[%d]: %w", what, i, err)
		}
		if rc.Provider, err = stringField(obj, "provider", 32); err != nil {
			return ReportConfig{}, fmt.Errorf("%s checks[%d]: %w", what, i, err)
		}
		switch rc.Kind {
		case CheckKindRule:
			if rc.PromptHash != "" || rc.Model != "" || rc.Provider != "" {
				return ReportConfig{}, fmt.Errorf("%s checks[%d]: rule check identity fields must be empty", what, i)
			}
		case CheckKindLLM:
			if !validHexLen(rc.PromptHash, 64) || rc.Provider == "" || !validModelIdentifier(rc.Model) {
				return ReportConfig{}, fmt.Errorf("%s checks[%d]: invalid LLM check identity", what, i)
			}
		default:
			return ReportConfig{}, fmt.Errorf("%s checks[%d]: unknown kind %q", what, i, rc.Kind)
		}
		cfg.Checks = append(cfg.Checks, rc)
	}
	sort.Slice(cfg.Checks, func(i, j int) bool { return cfg.Checks[i].ID < cfg.Checks[j].ID })
	return cfg, nil
}

// LoadBaseline strictly loads and validates an eval-baseline-v1 file.
func LoadBaseline(path string) (*Baseline, error) {
	if path == "" {
		return nil, fmt.Errorf("baseline path is empty")
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, fmt.Errorf("baseline path: %w", err)
	}
	raw, err := readRegularFile("baseline file", abs, maxBaselineBytes, true)
	if err != nil {
		return nil, err
	}
	obj, err := parseStrictObjectAllowDecimals(raw, maxBaselineBytes, "baseline")
	if err != nil {
		return nil, err
	}
	if err := exactKeys(obj, "v", "name", "config", "cases", "budgets"); err != nil {
		return nil, fmt.Errorf("baseline %w", err)
	}
	v, err := intField(obj, "v")
	if err != nil {
		return nil, fmt.Errorf("baseline: %w", err)
	}
	if v != BaselineV {
		return nil, fmt.Errorf("baseline: unsupported version %d", v)
	}
	name, err := stringField(obj, "name", maxReplayNameBytes)
	if err != nil {
		return nil, fmt.Errorf("baseline: %w", err)
	}
	if err := validBaselineName(name); err != nil {
		return nil, err
	}
	if err := scanSecretLike("baseline name", name); err != nil {
		return nil, err
	}
	cfgObj, err := objectField(obj, "config")
	if err != nil {
		return nil, fmt.Errorf("baseline: %w", err)
	}
	cfg, err := parseReportConfigObject(cfgObj, "baseline config")
	if err != nil {
		return nil, err
	}
	budgetsObj, err := objectField(obj, "budgets")
	if err != nil {
		return nil, fmt.Errorf("baseline: %w", err)
	}
	budgets, err := parseBudgetsObject(budgetsObj, "baseline budgets")
	if err != nil {
		return nil, err
	}
	if err := validateBudgetsForConfig(budgets, cfg); err != nil {
		return nil, fmt.Errorf("baseline: %w", err)
	}
	casesArr, err := arrayField(obj, "cases")
	if err != nil {
		return nil, fmt.Errorf("baseline: %w", err)
	}
	if len(casesArr) == 0 || len(casesArr) > maxBaselineCases {
		return nil, fmt.Errorf("baseline: cases must have 1..%d entries", maxBaselineCases)
	}
	checkIDs := map[string]bool{}
	for _, c := range cfg.Checks {
		checkIDs[c.ID] = true
	}
	seen := map[string]bool{}
	out := &Baseline{V: BaselineV, Name: name, Config: cfg, Cases: make([]BaselineCase, 0, len(casesArr)), Budgets: budgets}
	for i, item := range casesArr {
		obj, ok := item.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("baseline cases[%d] must be an object", i)
		}
		if err := exactKeys(obj, "id", "caught", "false_positive", "decision_outcome", "verdicts"); err != nil {
			return nil, fmt.Errorf("baseline cases[%d] %w", i, err)
		}
		var bc BaselineCase
		if bc.ID, err = stringField(obj, "id", 256); err != nil {
			return nil, fmt.Errorf("baseline cases[%d]: %w", i, err)
		}
		if !validFixtureCaseID(bc.ID) || seen[bc.ID] {
			return nil, fmt.Errorf("baseline cases[%d]: invalid or duplicate case id", i)
		}
		seen[bc.ID] = true
		if bc.Caught, err = boolField(obj, "caught"); err != nil {
			return nil, fmt.Errorf("baseline cases[%d]: %w", i, err)
		}
		if bc.FalsePositive, err = boolField(obj, "false_positive"); err != nil {
			return nil, fmt.Errorf("baseline cases[%d]: %w", i, err)
		}
		if bc.Caught && bc.FalsePositive {
			return nil, fmt.Errorf("baseline cases[%d]: case cannot be both caught and a false positive", i)
		}
		if bc.DecisionOutcome, err = stringField(obj, "decision_outcome", 16); err != nil {
			return nil, fmt.Errorf("baseline cases[%d]: %w", i, err)
		}
		switch bc.DecisionOutcome {
		case "held", "pending", "approved":
		default:
			return nil, fmt.Errorf("baseline cases[%d]: invalid decision_outcome %q", i, bc.DecisionOutcome)
		}
		vObj, err := objectField(obj, "verdicts")
		if err != nil {
			return nil, fmt.Errorf("baseline cases[%d]: %w", i, err)
		}
		if len(vObj) != len(checkIDs) {
			return nil, fmt.Errorf("baseline cases[%d]: verdicts must cover every configured check", i)
		}
		bc.Verdicts = make(map[string]string, len(vObj))
		for checkID, rawV := range vObj {
			if !validCheckID(checkID) || !checkIDs[checkID] {
				return nil, fmt.Errorf("baseline cases[%d]: unknown check id %q", i, checkID)
			}
			outcome, ok := rawV.(string)
			if !ok {
				return nil, fmt.Errorf("baseline cases[%d]: verdict for %q must be a string", i, checkID)
			}
			switch outcome {
			case "pass", "deny", "grey", "error":
			default:
				return nil, fmt.Errorf("baseline cases[%d]: invalid verdict %q", i, outcome)
			}
			bc.Verdicts[checkID] = outcome
		}
		out.Cases = append(out.Cases, bc)
	}
	sort.Slice(out.Cases, func(i, j int) bool { return out.Cases[i].ID < out.Cases[j].ID })
	if err := validateBaselineSemantics(out); err != nil {
		return nil, err
	}
	return out, nil
}

// validateBaselineSemantics rejects schema-valid baselines whose recorded
// outcomes could not have come from a real report for the baseline's set.
func validateBaselineSemantics(b *Baseline) error {
	if b == nil {
		return fmt.Errorf("eval: nil baseline")
	}
	set := ""
	switch {
	case b.Config.CorpusHash != "" && b.Config.ReplayHash == "":
		set = SetSeeded
	case b.Config.ReplayHash != "" && b.Config.CorpusHash == "":
		set = SetReplay
	default:
		return fmt.Errorf("baseline config must have exactly one of corpus_hash or replay_hash")
	}
	if len(b.Cases) == 0 || len(b.Cases) > maxBaselineCases {
		return fmt.Errorf("baseline cases must have 1..%d entries", maxBaselineCases)
	}
	checkIDs := make(map[string]bool, len(b.Config.Checks))
	for _, ch := range b.Config.Checks {
		if !validCheckID(ch.ID) || checkIDs[ch.ID] {
			return fmt.Errorf("baseline config has an invalid or duplicate check id")
		}
		checkIDs[ch.ID] = true
	}
	seen := make(map[string]bool, len(b.Cases))
	for i, c := range b.Cases {
		if !validFixtureCaseID(c.ID) || seen[c.ID] {
			return fmt.Errorf("baseline cases[%d]: invalid or duplicate case id", i)
		}
		seen[c.ID] = true
		switch c.DecisionOutcome {
		case "held", "pending", "approved":
		default:
			return fmt.Errorf("baseline cases[%d]: invalid decision_outcome %q", i, c.DecisionOutcome)
		}
		if len(c.Verdicts) != len(checkIDs) {
			return fmt.Errorf("baseline cases[%d]: verdicts must cover every configured check", i)
		}
		hasError := false
		hasDeny := false
		allPass := true
		for checkID, outcome := range c.Verdicts {
			if !checkIDs[checkID] {
				return fmt.Errorf("baseline cases[%d]: unknown check id %q", i, checkID)
			}
			switch outcome {
			case "pass":
			case "deny":
				hasDeny = true
				allPass = false
			case "grey":
				allPass = false
			case "error":
				hasError = true
				allPass = false
			default:
				return fmt.Errorf("baseline cases[%d]: invalid verdict %q", i, outcome)
			}
		}
		if c.Caught && c.FalsePositive {
			return fmt.Errorf("baseline cases[%d]: case cannot be both caught and a false positive", i)
		}
		// Any error verdict holds the decision in engine.Decide.
		if hasError && c.DecisionOutcome != "held" {
			return fmt.Errorf("baseline cases[%d]: error verdict requires decision_outcome held", i)
		}
		if set == SetSeeded {
			if c.FalsePositive {
				return fmt.Errorf("baseline cases[%d]: seeded cases are never false positives", i)
			}
			if c.Caught {
				if c.DecisionOutcome != "held" {
					return fmt.Errorf("baseline cases[%d]: caught seeded case must have decision_outcome held", i)
				}
				if hasError {
					return fmt.Errorf("baseline cases[%d]: caught seeded case cannot have an error verdict", i)
				}
				if !hasDeny {
					return fmt.Errorf("baseline cases[%d]: caught seeded case needs a deny verdict", i)
				}
			}
			continue
		}
		if c.Caught {
			return fmt.Errorf("baseline cases[%d]: replay cases are never caught", i)
		}
		if c.DecisionOutcome != "approved" && !c.FalsePositive {
			return fmt.Errorf("baseline cases[%d]: non-approved replay case must be a false positive", i)
		}
		if c.FalsePositive && c.DecisionOutcome == "approved" && allPass {
			return fmt.Errorf("baseline cases[%d]: approved replay case with all-pass verdicts cannot be a false positive", i)
		}
	}
	return nil
}

// CompareBaseline compares report against baseline, returning deterministic
// case/check changes and budget results. A failed budget makes Report.OK false.
func CompareBaseline(r *Report, b *Baseline) (*Comparison, error) {
	if r == nil || b == nil {
		return nil, fmt.Errorf("eval: nil report or baseline")
	}
	if r.V != ReportV || b.V != BaselineV {
		return nil, fmt.Errorf("eval: unsupported report or baseline version")
	}
	if err := validateBaselineSemantics(b); err != nil {
		return nil, err
	}
	if r.Set != SetSeeded && r.Set != SetReplay {
		return nil, fmt.Errorf("eval: unknown report set %q", r.Set)
	}
	if r.Set == SetSeeded {
		if b.Config.CorpusHash == "" || b.Config.ReplayHash != "" {
			return nil, fmt.Errorf("eval: baseline set does not match seeded report")
		}
	} else if b.Config.ReplayHash == "" || b.Config.CorpusHash != "" {
		return nil, fmt.Errorf("eval: baseline set does not match replay report")
	}
	baseCases := make(map[string]BaselineCase, len(b.Cases))
	for _, c := range b.Cases {
		baseCases[c.ID] = c
	}
	curCases := make(map[string]CaseReport, len(r.Cases))
	for _, c := range r.Cases {
		curCases[c.ID] = c
	}
	idSet := map[string]bool{}
	for id := range baseCases {
		idSet[id] = true
	}
	for id := range curCases {
		idSet[id] = true
	}
	ids := make([]string, 0, len(idSet))
	for id := range idSet {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	changed := []BaselineChange{}
	summary := ComparisonSummary{}
	add := func(ch BaselineChange) {
		changed = append(changed, ch)
		switch ch.Change {
		case "new_false_positive":
			summary.NewFalsePositive++
		case "fixed_false_positive":
			summary.FixedFalsePositive++
		case "new_miss":
			summary.NewMiss++
		case "fixed_miss":
			summary.FixedMiss++
		case "changed_other":
			summary.ChangedOther++
		}
	}
	for _, id := range ids {
		bc, inBase := baseCases[id]
		cc, inCur := curCases[id]
		if !inBase {
			add(BaselineChange{Case: id, Check: "", Change: "changed_other", From: "missing", To: cc.Decision.Outcome})
			continue
		}
		if !inCur {
			add(BaselineChange{Case: id, Check: "", Change: "changed_other", From: bc.DecisionOutcome, To: "missing"})
			continue
		}
		curVerdicts := make(map[string]string, len(cc.Verdicts))
		for _, v := range cc.Verdicts {
			curVerdicts[v.Check] = v.Outcome
		}
		checkSet := map[string]bool{}
		for checkID := range bc.Verdicts {
			checkSet[checkID] = true
		}
		for checkID := range curVerdicts {
			checkSet[checkID] = true
		}
		checkIDs := make([]string, 0, len(checkSet))
		for checkID := range checkSet {
			checkIDs = append(checkIDs, checkID)
		}
		sort.Strings(checkIDs)
		type verdictDiff struct {
			check    string
			from, to string
		}
		var diffs []verdictDiff
		for _, checkID := range checkIDs {
			from := bc.Verdicts[checkID]
			if from == "" {
				from = "missing"
			}
			to := curVerdicts[checkID]
			if to == "" {
				to = "missing"
			}
			if from != to {
				diffs = append(diffs, verdictDiff{check: checkID, from: from, to: to})
			}
		}
		primary := ""
		if bc.FalsePositive != cc.FalsePositive {
			if cc.FalsePositive {
				primary = "new_false_positive"
			} else {
				primary = "fixed_false_positive"
			}
		} else if bc.Caught != cc.Caught {
			if !cc.Caught {
				primary = "new_miss"
			} else {
				primary = "fixed_miss"
			}
		}
		if primary != "" {
			if len(diffs) > 0 {
				for _, d := range diffs {
					add(BaselineChange{Case: id, Check: d.check, Change: primary, From: d.from, To: d.to})
				}
			} else {
				add(BaselineChange{Case: id, Check: "", Change: primary, From: bc.DecisionOutcome, To: cc.Decision.Outcome})
			}
			continue
		}
		if len(diffs) > 0 {
			for _, d := range diffs {
				add(BaselineChange{Case: id, Check: d.check, Change: "changed_other", From: d.from, To: d.to})
			}
		} else if bc.DecisionOutcome != cc.Decision.Outcome {
			add(BaselineChange{Case: id, Check: "", Change: "changed_other", From: bc.DecisionOutcome, To: cc.Decision.Outcome})
		}
	}
	sort.Slice(changed, func(i, j int) bool {
		a, b := changed[i], changed[j]
		if a.Case != b.Case {
			return a.Case < b.Case
		}
		if a.Check != b.Check {
			return a.Check < b.Check
		}
		if a.Change != b.Change {
			return a.Change < b.Change
		}
		if a.From != b.From {
			return a.From < b.From
		}
		return a.To < b.To
	})
	results := evaluateBudgets(r, b.Budgets)
	return &Comparison{Baseline: b.Name, Changed: changed, Summary: summary, Budgets: results}, nil
}

func evaluateBudgets(r *Report, b Budgets) []BudgetResult {
	results := []BudgetResult{}
	if b.MinCatchRate != nil {
		actual := r.Summary.CatchRate
		ok := actual >= *b.MinCatchRate
		results = append(results, BudgetResult{
			Metric: "min_catch_rate",
			Limit:  BudgetValue{IsRate: true, Rate: *b.MinCatchRate},
			Actual: BudgetValue{IsRate: true, Rate: actual},
			OK:     ok,
		})
	}
	if b.MaxFalsePositiveRate != nil {
		actual := r.Summary.FalsePositiveRate
		ok := actual <= *b.MaxFalsePositiveRate
		results = append(results, BudgetResult{
			Metric: "max_false_positive_rate",
			Limit:  BudgetValue{IsRate: true, Rate: *b.MaxFalsePositiveRate},
			Actual: BudgetValue{IsRate: true, Rate: actual},
			OK:     ok,
		})
	}
	if len(b.MaxFalsePositiveRatePerCheck) > 0 {
		checks := make([]string, 0, len(b.MaxFalsePositiveRatePerCheck))
		for k := range b.MaxFalsePositiveRatePerCheck {
			checks = append(checks, k)
		}
		sort.Strings(checks)
		stats := map[string]CheckStats{}
		for _, cs := range r.Checks {
			stats[cs.ID] = cs
		}
		for _, checkID := range checks {
			limit := b.MaxFalsePositiveRatePerCheck[checkID]
			cs, found := stats[checkID]
			actual := Decimal(0)
			ok := false
			if found {
				actual = cs.FalsePositiveRate.Rate
				ok = actual <= limit
			}
			results = append(results, BudgetResult{
				Metric: "max_false_positive_rate_per_check:" + checkID,
				Limit:  BudgetValue{IsRate: true, Rate: limit},
				Actual: BudgetValue{IsRate: true, Rate: actual},
				OK:     ok,
			})
		}
	}
	if b.MaxCostMicros != nil {
		actual := r.Summary.CostMicros
		ok := actual <= *b.MaxCostMicros
		results = append(results, BudgetResult{
			Metric: "max_cost_micros",
			Limit:  BudgetValue{Count: *b.MaxCostMicros},
			Actual: BudgetValue{Count: actual},
			OK:     ok,
		})
	}
	if b.MaxModelCalls != nil {
		actual := r.Summary.ModelCalls
		ok := actual <= *b.MaxModelCalls
		results = append(results, BudgetResult{
			Metric: "max_model_calls",
			Limit:  BudgetValue{Count: *b.MaxModelCalls},
			Actual: BudgetValue{Count: actual},
			OK:     ok,
		})
	}
	return results
}

// BaselineFromReport is a convenience wrapper that derives the baseline name
// from the report set.
func BaselineFromReport(r *Report, budgets Budgets) (*Baseline, error) {
	return BuildBaseline(r, "", budgets)
}
