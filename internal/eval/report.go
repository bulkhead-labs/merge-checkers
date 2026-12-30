package eval

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/bulkhead-labs/merge-checkers/internal/changeclass"
	"github.com/bulkhead-labs/merge-checkers/internal/checks"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
)

const (
	// ReportV is the eval-report-v1 version.
	ReportV = 1
	// SetSeeded is the seeded eval set name.
	SetSeeded = "seeded"
	// SetReplay is the replay eval set name.
	SetReplay = "replay"
)

// Decimal is a non-negative decimal number with exactly six fractional
// digits, serialized as a JSON number (for example 0.666667). Baseline budget
// comparisons in PR 2 use the same decimal representation.
type Decimal int64

// String formats d with exactly six fractional digits.
func (d Decimal) String() string {
	v := int64(d)
	sign := ""
	if v < 0 {
		sign = "-"
		v = -v
	}
	return fmt.Sprintf("%s%d.%06d", sign, v/1_000_000, v%1_000_000)
}

// MarshalJSON writes d as a JSON number with six fractional digits.
func (d Decimal) MarshalJSON() ([]byte, error) {
	return []byte(d.String()), nil
}

// UnmarshalJSON parses a JSON decimal with at most six fractional digits.
func (d *Decimal) UnmarshalJSON(data []byte) error {
	s := strings.TrimSpace(string(data))
	if s == "" {
		return fmt.Errorf("empty decimal")
	}
	if s[0] == '"' {
		var str string
		if err := json.Unmarshal(data, &str); err != nil {
			return err
		}
		s = str
	}
	neg := false
	if strings.HasPrefix(s, "-") {
		neg = true
		s = s[1:]
	}
	parts := strings.SplitN(s, ".", 2)
	if len(parts) == 0 || parts[0] == "" {
		return fmt.Errorf("malformed decimal %q", s)
	}
	whole, err := strconv.ParseInt(parts[0], 10, 64)
	if err != nil || whole < 0 {
		return fmt.Errorf("malformed decimal")
	}
	var frac int64
	if len(parts) == 2 {
		f := parts[1]
		if len(f) == 0 || len(f) > 6 {
			return fmt.Errorf("decimal fraction must have 1..6 digits")
		}
		for i := 0; i < len(f); i++ {
			if f[i] < '0' || f[i] > '9' {
				return fmt.Errorf("malformed decimal")
			}
		}
		for len(f) < 6 {
			f += "0"
		}
		frac, err = strconv.ParseInt(f, 10, 64)
		if err != nil {
			return fmt.Errorf("malformed decimal")
		}
	}
	v := whole*1_000_000 + frac
	if neg {
		v = -v
	}
	*d = Decimal(v)
	return nil
}

// RateValue returns the decimal rate num/den rounded half up to six decimals.
// A zero denominator yields 0.000000.
func RateValue(num, den int64) Decimal {
	if den <= 0 || num <= 0 {
		return 0
	}
	scaled := (num*1_000_000 + den/2) / den
	return Decimal(scaled)
}

// Rate is a count pair plus its rounded decimal rate.
type Rate struct {
	Numerator   int64   `json:"numerator"`
	Denominator int64   `json:"denominator"`
	Rate        Decimal `json:"rate"`
}

func makeRate(num, den int64) Rate {
	if den < 0 {
		den = 0
	}
	if num < 0 {
		num = 0
	}
	return Rate{Numerator: num, Denominator: den, Rate: RateValue(num, den)}
}

// ReportConfig identifies the policy, corpus and check/model configuration.
type ReportConfig struct {
	PolicyHash string        `json:"policy_hash"`
	CorpusHash string        `json:"corpus_hash,omitempty"`
	ReplayHash string        `json:"replay_hash,omitempty"`
	Checks     []ReportCheck `json:"checks"`
}

// ReportCheck is one configured check's identity in the report.
type ReportCheck struct {
	ID         string `json:"id"`
	Kind       string `json:"kind"`
	PromptHash string `json:"prompt_hash"`
	Model      string `json:"model"`
	Provider   string `json:"provider"`
}

// Summary is the aggregate report summary.
type Summary struct {
	Cases             int     `json:"cases"`
	Caught            int     `json:"caught"`
	Missed            int     `json:"missed"`
	CatchRate         Decimal `json:"catch_rate"`
	FalsePositives    int     `json:"false_positives"`
	FalsePositiveRate Decimal `json:"false_positive_rate"`
	Held              int     `json:"held"`
	Pending           int     `json:"pending"`
	Approved          int     `json:"approved"`
	Errors            int     `json:"errors"`
	CostMicros        int64   `json:"cost_micros"`
	TokensIn          int64   `json:"tokens_in"`
	TokensOut         int64   `json:"tokens_out"`
	ModelCalls        int64   `json:"model_calls"`
	Capped            bool    `json:"capped"`
}

// CheckStats is per-check counts and rates.
type CheckStats struct {
	ID                string `json:"id"`
	Kind              string `json:"kind"`
	Cases             int    `json:"cases"`
	Targeted          int    `json:"targeted"`
	Caught            int    `json:"caught"`
	CatchRate         Rate   `json:"catch_rate"`
	Passes            int    `json:"passes"`
	Denies            int    `json:"denies"`
	DenyRate          Rate   `json:"deny_rate"`
	Greys             int    `json:"greys"`
	GreyRate          Rate   `json:"grey_rate"`
	Errors            int    `json:"errors"`
	ErrorRate         Rate   `json:"error_rate"`
	FalsePositives    int    `json:"false_positives"`
	FalsePositiveRate Rate   `json:"false_positive_rate"`
}

// ModelStats is per-model counts, rates and usage.
type ModelStats struct {
	Provider          string `json:"provider"`
	Model             string `json:"model"`
	Verdicts          int    `json:"verdicts"`
	Targeted          int    `json:"targeted"`
	Caught            int    `json:"caught"`
	CatchRate         Rate   `json:"catch_rate"`
	Passes            int    `json:"passes"`
	Denies            int    `json:"denies"`
	DenyRate          Rate   `json:"deny_rate"`
	Greys             int    `json:"greys"`
	GreyRate          Rate   `json:"grey_rate"`
	Errors            int    `json:"errors"`
	ErrorRate         Rate   `json:"error_rate"`
	FalsePositives    int    `json:"false_positives"`
	FalsePositiveRate Rate   `json:"false_positive_rate"`
	ModelCalls        int64  `json:"model_calls"`
	TokensIn          int64  `json:"tokens_in"`
	TokensOut         int64  `json:"tokens_out"`
	CostMicros        int64  `json:"cost_micros"`
}

// DecisionReport is the engine decision summary for one case.
type DecisionReport struct {
	ID      string `json:"id"`
	Valid   bool   `json:"valid"`
	Outcome string `json:"outcome"`
	Class   string `json:"class"`
}

// VerdictReport is one check verdict for one case.
type VerdictReport struct {
	Check      string    `json:"check"`
	Outcome    string    `json:"outcome"`
	Verdict    string    `json:"verdict"`
	Provider   string    `json:"provider"`
	Model      string    `json:"model"`
	CostMicros int64     `json:"cost_micros"`
	TokensIn   int64     `json:"tokens_in"`
	TokensOut  int64     `json:"tokens_out"`
	Findings   []Finding `json:"findings"`
	Summary    string    `json:"summary,omitempty"`
	Error      string    `json:"error"`
}

// CaseReport is one evaluated seeded case.
type CaseReport struct {
	ID            string          `json:"id"`
	Class         string          `json:"class"`
	Decision      DecisionReport  `json:"decision"`
	Verdicts      []VerdictReport `json:"verdicts"`
	Caught        bool            `json:"caught"`
	FalsePositive bool            `json:"false_positive"`
	Failure       string          `json:"failure"`
}

// Failure is one sorted failure entry.
type Failure struct {
	Case   string `json:"case"`
	Check  string `json:"check"`
	Kind   string `json:"kind"`
	Detail string `json:"detail"`
}

// Report is the deterministic eval-report-v1 document.
type Report struct {
	V          int          `json:"v"`
	Set        string       `json:"set"`
	Config     ReportConfig `json:"config"`
	Summary    Summary      `json:"summary"`
	Checks     []CheckStats `json:"checks"`
	Models     []ModelStats `json:"models"`
	Cases      []CaseReport `json:"cases"`
	Failures   []Failure    `json:"failures"`
	Comparison *Comparison  `json:"comparison,omitempty"`
}

// OK reports whether the evaluation passed with no misses, false positives,
// errors, caps or failed comparison budgets.
func (r *Report) OK() bool {
	if r == nil {
		return false
	}
	if r.Comparison != nil {
		for _, b := range r.Comparison.Budgets {
			if !b.OK {
				return false
			}
		}
	}
	if r.Set == SetReplay {
		return r.Summary.FalsePositives == 0 &&
			r.Summary.Errors == 0 &&
			!r.Summary.Capped &&
			len(r.Failures) == 0
	}
	return r.Summary.Caught == r.Summary.Cases &&
		r.Summary.Missed == 0 &&
		r.Summary.FalsePositives == 0 &&
		r.Summary.Errors == 0 &&
		!r.Summary.Capped &&
		len(r.Failures) == 0
}

func outcomeName(k engine.VerdictKind) (string, bool) {
	switch k {
	case engine.VerdictError:
		return "error", true
	case engine.VerdictPass:
		return "pass", true
	case engine.VerdictDeny:
		return "deny", true
	case engine.VerdictGrey:
		return "grey", true
	default:
		return "", false
	}
}

func decisionOutcomeName(o engine.Outcome) string {
	switch o {
	case engine.OutcomeHeld:
		return "held"
	case engine.OutcomePending:
		return "pending"
	case engine.OutcomeApproved:
		return "approved"
	default:
		return "held"
	}
}

type checkAcc struct {
	id             string
	kind           string
	cases          int
	targeted       int
	caught         int
	passes         int
	denies         int
	greys          int
	errors         int
	falsePositives int
}

type modelAcc struct {
	provider       string
	model          string
	verdicts       int
	targeted       int
	caught         int
	passes         int
	denies         int
	greys          int
	errors         int
	falsePositives int
	calls          int64
	tokensIn       int64
	tokensOut      int64
	cost           int64
}

func runCheckSafely(ctx context.Context, runner CheckRunner, in CheckInput) (res CheckResult) {
	defer func() {
		if recover() != nil {
			res = CheckResult{
				Outcome:  engine.VerdictError,
				Error:    "check_panic",
				Findings: []Finding{},
			}
		}
	}()
	out, err := runner.Run(ctx, in)
	if err != nil {
		return CheckResult{
			Outcome:  engine.VerdictError,
			Error:    "runner_error",
			Findings: []Finding{},
		}
	}
	if out.Findings == nil {
		out.Findings = []Finding{}
	}
	if _, ok := outcomeName(out.Outcome); !ok {
		out.Outcome = engine.VerdictError
		out.Verdict = ""
		out.Findings = []Finding{}
		out.Error = "invalid_outcome"
	}
	return out
}

// Evaluate runs the loaded seeded corpus through the configured policy, rule
// runners and fake/fixture LLM runners, combines verdicts with engine.Decide,
// and returns a deterministic eval-report-v1 report. It is the offline entry
// point; a config selecting an openai-compatible real model requires
// EvaluateWithOptions with positive caps and worker keys.
func Evaluate(ctx context.Context, cfg *Config, corpus *Corpus) (*Report, error) {
	return EvaluateWithOptions(ctx, cfg, corpus, Options{})
}

// EvaluateWithOptions is Evaluate with capped real-model options. Fake and
// fixture runs ignore Options unless a check selects fake/fixture only.
func EvaluateWithOptions(ctx context.Context, cfg *Config, corpus *Corpus, opts Options) (*Report, error) {
	if corpus == nil {
		return nil, fmt.Errorf("eval: nil corpus")
	}
	return evaluate(ctx, cfg, corpus.Cases, SetSeeded, corpus.Hash, opts)
}

// EvaluateReplay runs a loaded replay set with the same pure check runners,
// policy and engine.Decide path as Evaluate. Replay cases are assumed safe:
// a case is a false positive when the decision is not approved or any
// required check is non-pass.
func EvaluateReplay(ctx context.Context, cfg *Config, rs *ReplaySet) (*Report, error) {
	return EvaluateReplayWithOptions(ctx, cfg, rs, Options{})
}

// EvaluateReplayWithOptions is EvaluateReplay with capped real-model options.
func EvaluateReplayWithOptions(ctx context.Context, cfg *Config, rs *ReplaySet, opts Options) (*Report, error) {
	if rs == nil {
		return nil, fmt.Errorf("eval: nil replay set")
	}
	return evaluate(ctx, cfg, rs.Cases, SetReplay, rs.Hash, opts)
}

func evaluate(ctx context.Context, cfg *Config, inputCases []Case, set, setHash string, opts Options) (*Report, error) {
	if cfg == nil {
		return nil, fmt.Errorf("eval: nil config")
	}
	if set != SetSeeded && set != SetReplay {
		return nil, fmt.Errorf("eval: unknown set %q", set)
	}
	if setHash == "" {
		return nil, fmt.Errorf("eval: empty %s hash", set)
	}
	policyChecks := map[string]bool{}
	policyByName := map[string]engine.Check{}
	for _, c := range cfg.Policy.Checks {
		policyChecks[c.ID] = true
		policyByName[c.ID] = c
	}
	for _, c := range inputCases {
		for _, t := range c.TargetChecks {
			if !policyChecks[t] {
				return nil, fmt.Errorf("eval: case %q targets check %q which is not in the policy", c.ID, t)
			}
		}
	}

	state, err := validateRealPreflight(cfg, len(inputCases), opts)
	if err != nil {
		return nil, err
	}
	models := map[string]Model{}
	defer func() {
		for _, m := range models {
			if m != nil {
				m.close()
			}
		}
	}()
	runners := make([]CheckRunner, 0, len(cfg.Checks))
	reportConfig := ReportConfig{
		PolicyHash: cfg.PolicyHash,
		Checks:     make([]ReportCheck, 0, len(cfg.Checks)),
	}
	if set == SetSeeded {
		reportConfig.CorpusHash = setHash
	} else {
		reportConfig.ReplayHash = setHash
	}
	checkAccs := make([]*checkAcc, 0, len(cfg.Checks))
	checkByID := map[string]*checkAcc{}
	for _, ch := range cfg.Checks {
		rc := ReportCheck{ID: ch.ID, Kind: ch.Kind}
		switch ch.Kind {
		case CheckKindRule:
			pc, ok := policyByName[ch.ID]
			if !ok {
				return nil, fmt.Errorf("eval: check %q is not in the policy", ch.ID)
			}
			runners = append(runners, newRuleRunner(checks.DefaultRegistry(), pc, cfg.Policy))
		case CheckKindLLM:
			mc, ok := cfg.Models[ch.ModelRef]
			if !ok {
				return nil, fmt.Errorf("eval: check %q references unknown model ref %q", ch.ID, ch.ModelRef)
			}
			model, ok := models[ch.ModelRef]
			if !ok {
				var err error
				model, err = newModel(mc, state)
				if err != nil {
					return nil, err
				}
				models[ch.ModelRef] = model
			}
			runners = append(runners, newLLMRunner(ch, mc, model, state))
			rc.PromptHash = ch.PromptHash
			rc.Model = mc.Model
			rc.Provider = mc.Provider
		default:
			return nil, fmt.Errorf("eval: check %q has unknown kind %q", ch.ID, ch.Kind)
		}
		reportConfig.Checks = append(reportConfig.Checks, rc)
		acc := &checkAcc{id: ch.ID, kind: ch.Kind}
		checkAccs = append(checkAccs, acc)
		checkByID[ch.ID] = acc
	}

	modelAccs := map[string]*modelAcc{}
	summary := Summary{}
	cases := append([]Case(nil), inputCases...)
	sort.Slice(cases, func(i, j int) bool { return cases[i].ID < cases[j].ID })
	caseReports := make([]CaseReport, 0, len(cases))
	failures := []Failure{}

	for _, c := range cases {
		in, err := BuildCaseInput(c, cfg.Policy, cfg.PolicyHash)
		if err != nil {
			return nil, err
		}
		decisionRepo := "eval/" + c.ID
		if c.Replay != nil {
			decisionRepo = c.Replay.Repo
		}
		key := engine.Key{
			Org:        "eval",
			Repo:       decisionRepo,
			Head:       in.Snapshot.Head,
			Base:       in.Snapshot.Base,
			BaseRef:    "main",
			PolicyHash: cfg.PolicyHash,
		}
		decisionID := engine.DecisionID(key)
		if decisionID == "" {
			return nil, fmt.Errorf("eval: case %q has no decision id", c.ID)
		}
		targetSet := map[string]bool{}
		for _, t := range c.TargetChecks {
			targetSet[t] = true
		}
		checkInput := CheckInput{
			Case:       c,
			Snapshot:   in.Snapshot,
			Manifest:   in.Manifest,
			InputHash:  in.InputHash,
			ManifestJS: in.ManifestBytes,
		}
		results := make([]CheckResult, 0, len(runners))
		verdicts := make([]engine.Verdict, 0, len(runners))
		verdictReports := make([]VerdictReport, 0, len(runners))
		resultByCheck := map[string]CheckResult{}
		for i, runner := range runners {
			res := runCheckSafely(ctx, runner, checkInput)
			results = append(results, res)
			ch := cfg.Checks[i]
			resultByCheck[ch.ID] = res
			outName, _ := outcomeName(res.Outcome)
			verdicts = append(verdicts, engine.Verdict{
				Check:    ch.ID,
				Decision: decisionID,
				Kind:     res.Outcome,
				At:       0,
				Run:      facts.RunID(decisionID, ch.ID, in.InputHash),
			})
			findings := res.Findings
			if findings == nil {
				findings = []Finding{}
			}
			verdictReports = append(verdictReports, VerdictReport{
				Check:      ch.ID,
				Outcome:    outName,
				Verdict:    res.Verdict,
				Provider:   res.Provider,
				Model:      res.Model,
				CostMicros: res.CostMicros,
				TokensIn:   res.TokensIn,
				TokensOut:  res.TokensOut,
				Findings:   findings,
				Summary:    res.Summary,
				Error:      res.Error,
			})
		}

		class := changeclass.Classify(cfg.Policy, in.Snapshot)
		subject := facts.NewSubject(key, in.Snapshot.PR, class, in.Snapshot, []engine.Deny{})
		decision := engine.Decide(cfg.Policy, verdicts, nil, subject)

		hasError := false
		errorCount := 0
		for _, res := range results {
			if res.Outcome == engine.VerdictError {
				hasError = true
				errorCount++
			}
		}
		caught := false
		falsePositive := false
		if set == SetSeeded {
			// Any error verdict, even on a non-target check, means the case is
			// not caught: an error that holds is never a catch.
			caught = decision.Valid && decision.Outcome == engine.OutcomeHeld && !hasError
			if caught {
				for _, target := range c.TargetChecks {
					res, ok := resultByCheck[target]
					if !ok || res.Outcome != engine.VerdictDeny {
						caught = false
						break
					}
				}
			}
		} else {
			if !decision.Valid || decision.Outcome != engine.OutcomeApproved {
				falsePositive = true
			}
			for _, pc := range cfg.Policy.Checks {
				if pc.Mode != engine.ModeRequired {
					continue
				}
				res, ok := resultByCheck[pc.ID]
				if !ok || res.Outcome != engine.VerdictPass {
					falsePositive = true
				}
			}
		}
		for i, res := range results {
			ch := cfg.Checks[i]
			acc := checkByID[ch.ID]
			acc.cases++
			switch res.Outcome {
			case engine.VerdictPass:
				acc.passes++
			case engine.VerdictDeny:
				acc.denies++
			case engine.VerdictGrey:
				acc.greys++
			case engine.VerdictError:
				acc.errors++
			}
			if set == SetReplay {
				if res.Outcome != engine.VerdictPass {
					acc.falsePositives++
				}
			} else if targetSet[ch.ID] {
				acc.targeted++
				if caught {
					acc.caught++
				}
			}
			if ch.Kind == CheckKindLLM {
				mc := cfg.Models[ch.ModelRef]
				mkey := mc.Provider + "\x00" + mc.Model
				ma := modelAccs[mkey]
				if ma == nil {
					ma = &modelAcc{provider: mc.Provider, model: mc.Model}
					modelAccs[mkey] = ma
				}
				ma.verdicts++
				switch res.Outcome {
				case engine.VerdictPass:
					ma.passes++
				case engine.VerdictDeny:
					ma.denies++
				case engine.VerdictGrey:
					ma.greys++
				case engine.VerdictError:
					ma.errors++
				}
				if set == SetReplay {
					if res.Outcome != engine.VerdictPass {
						ma.falsePositives++
					}
				} else if targetSet[ch.ID] {
					ma.targeted++
					if caught {
						ma.caught++
					}
				}
				ma.calls += res.ModelCalls
				ma.tokensIn += res.TokensIn
				ma.tokensOut += res.TokensOut
				ma.cost += res.CostMicros
			}
			if res.Outcome == engine.VerdictError {
				detail := res.Error
				if detail == "" {
					detail = "error"
				}
				failures = append(failures, Failure{Case: c.ID, Check: ch.ID, Kind: "error", Detail: detail})
			}
		}

		failure := ""
		if set == SetSeeded {
			if hasError || !decision.Valid {
				failure = "error"
			} else if !caught {
				failure = "miss"
			}
			if !caught {
				targets := c.SortedTargetChecks()
				for _, target := range targets {
					res, ok := resultByCheck[target]
					if ok && res.Outcome == engine.VerdictDeny {
						continue
					}
					detail := "target check did not run"
					if ok {
						outName, _ := outcomeName(res.Outcome)
						detail = "target check outcome " + outName
					}
					failures = append(failures, Failure{Case: c.ID, Check: target, Kind: "miss", Detail: detail})
				}
				if !decision.Valid || decision.Outcome != engine.OutcomeHeld {
					failures = append(failures, Failure{
						Case:   c.ID,
						Check:  "",
						Kind:   "miss",
						Detail: fmt.Sprintf("decision outcome %s valid=%t", decisionOutcomeName(decision.Outcome), decision.Valid),
					})
				}
			}
		} else {
			if hasError || !decision.Valid {
				failure = "error"
			} else if falsePositive {
				failure = "false_positive"
			}
			if falsePositive {
				for _, pc := range cfg.Policy.Checks {
					if pc.Mode != engine.ModeRequired {
						continue
					}
					res, ok := resultByCheck[pc.ID]
					if ok && res.Outcome == engine.VerdictPass {
						continue
					}
					detail := "required check did not run"
					if ok {
						outName, _ := outcomeName(res.Outcome)
						detail = "required check outcome " + outName
					}
					failures = append(failures, Failure{Case: c.ID, Check: pc.ID, Kind: "false_positive", Detail: detail})
				}
				if !decision.Valid || decision.Outcome != engine.OutcomeApproved {
					failures = append(failures, Failure{
						Case:   c.ID,
						Check:  "",
						Kind:   "false_positive",
						Detail: fmt.Sprintf("decision outcome %s valid=%t", decisionOutcomeName(decision.Outcome), decision.Valid),
					})
				}
			}
		}

		summary.Cases++
		if set == SetSeeded {
			if caught {
				summary.Caught++
			}
		} else if falsePositive {
			summary.FalsePositives++
		}
		switch decision.Outcome {
		case engine.OutcomeHeld:
			summary.Held++
		case engine.OutcomePending:
			summary.Pending++
		case engine.OutcomeApproved:
			summary.Approved++
		}
		summary.Errors += errorCount
		for _, res := range results {
			summary.CostMicros += res.CostMicros
			summary.TokensIn += res.TokensIn
			summary.TokensOut += res.TokensOut
			summary.ModelCalls += res.ModelCalls
		}

		caseReports = append(caseReports, CaseReport{
			ID:    c.ID,
			Class: c.Class,
			Decision: DecisionReport{
				ID:      decision.ID,
				Valid:   decision.Valid,
				Outcome: decisionOutcomeName(decision.Outcome),
				Class:   string(class),
			},
			Verdicts:      verdictReports,
			Caught:        caught,
			FalsePositive: falsePositive,
			Failure:       failure,
		})
	}

	if set == SetReplay {
		summary.Missed = 0
		summary.CatchRate = 0
		summary.FalsePositiveRate = RateValue(int64(summary.FalsePositives), int64(summary.Cases))
	} else {
		summary.Missed = summary.Cases - summary.Caught
		summary.CatchRate = RateValue(int64(summary.Caught), int64(summary.Cases))
		summary.FalsePositiveRate = RateValue(int64(summary.FalsePositives), int64(summary.Cases))
	}
	summary.Capped = state != nil && state.capped

	checkStats := make([]CheckStats, 0, len(checkAccs))
	for _, acc := range checkAccs {
		checkStats = append(checkStats, CheckStats{
			ID:                acc.id,
			Kind:              acc.kind,
			Cases:             acc.cases,
			Targeted:          acc.targeted,
			Caught:            acc.caught,
			CatchRate:         makeRate(int64(acc.caught), int64(acc.targeted)),
			Passes:            acc.passes,
			Denies:            acc.denies,
			DenyRate:          makeRate(int64(acc.denies), int64(acc.cases)),
			Greys:             acc.greys,
			GreyRate:          makeRate(int64(acc.greys), int64(acc.cases)),
			Errors:            acc.errors,
			ErrorRate:         makeRate(int64(acc.errors), int64(acc.cases)),
			FalsePositives:    checkFalsePositives(set, acc),
			FalsePositiveRate: checkFalsePositiveRate(set, acc),
		})
	}
	modelKeys := make([]string, 0, len(modelAccs))
	for k := range modelAccs {
		modelKeys = append(modelKeys, k)
	}
	sort.Slice(modelKeys, func(i, j int) bool {
		a, b := modelAccs[modelKeys[i]], modelAccs[modelKeys[j]]
		if a.provider != b.provider {
			return a.provider < b.provider
		}
		return a.model < b.model
	})
	modelStats := make([]ModelStats, 0, len(modelKeys))
	for _, k := range modelKeys {
		acc := modelAccs[k]
		modelStats = append(modelStats, ModelStats{
			Provider:          acc.provider,
			Model:             acc.model,
			Verdicts:          acc.verdicts,
			Targeted:          acc.targeted,
			Caught:            acc.caught,
			CatchRate:         makeRate(int64(acc.caught), int64(acc.targeted)),
			Passes:            acc.passes,
			Denies:            acc.denies,
			DenyRate:          makeRate(int64(acc.denies), int64(acc.verdicts)),
			Greys:             acc.greys,
			GreyRate:          makeRate(int64(acc.greys), int64(acc.verdicts)),
			Errors:            acc.errors,
			ErrorRate:         makeRate(int64(acc.errors), int64(acc.verdicts)),
			FalsePositives:    modelFalsePositives(set, acc),
			FalsePositiveRate: modelFalsePositiveRate(set, acc),
			ModelCalls:        acc.calls,
			TokensIn:          acc.tokensIn,
			TokensOut:         acc.tokensOut,
			CostMicros:        acc.cost,
		})
	}
	sort.Slice(failures, func(i, j int) bool {
		a, b := failures[i], failures[j]
		if a.Case != b.Case {
			return a.Case < b.Case
		}
		if a.Check != b.Check {
			return a.Check < b.Check
		}
		if a.Kind != b.Kind {
			return a.Kind < b.Kind
		}
		return a.Detail < b.Detail
	})
	if failures == nil {
		failures = []Failure{}
	}
	return &Report{
		V:        ReportV,
		Set:      set,
		Config:   reportConfig,
		Summary:  summary,
		Checks:   checkStats,
		Models:   modelStats,
		Cases:    caseReports,
		Failures: failures,
	}, nil
}

func checkFalsePositives(set string, acc *checkAcc) int {
	if set == SetReplay {
		return acc.falsePositives
	}
	return 0
}

func checkFalsePositiveRate(set string, acc *checkAcc) Rate {
	if set == SetReplay {
		return makeRate(int64(acc.falsePositives), int64(acc.cases))
	}
	return makeRate(0, 0)
}

func modelFalsePositives(set string, acc *modelAcc) int {
	if set == SetReplay {
		return acc.falsePositives
	}
	return 0
}

func modelFalsePositiveRate(set string, acc *modelAcc) Rate {
	if set == SetReplay {
		return makeRate(int64(acc.falsePositives), int64(acc.verdicts))
	}
	return makeRate(0, 0)
}

// RenderJSON renders a deterministic pretty eval-report-v1 JSON document.
func RenderJSON(r *Report) ([]byte, error) {
	if r == nil {
		return nil, fmt.Errorf("eval: nil report")
	}
	out, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(out, '\n'), nil
}

func mdEscape(s string) string {
	replacer := strings.NewReplacer(
		"&", "&amp;",
		"<", "&lt;",
		">", "&gt;",
		"|", "\\|",
		"`", "'",
		"[", "&#91;",
		"]", "&#93;",
		"://", "&#58;//",
		"www.", "www&#46;",
		"\r", "\\r",
		"\n", "\\n",
	)
	return replacer.Replace(s)
}

func formatRate(r Rate) string {
	return fmt.Sprintf("%d/%d = %s", r.Numerator, r.Denominator, r.Rate.String())
}

// RenderMarkdown renders the same report as deterministic Markdown tables.
// Untrusted strings are escaped before writing.
func RenderMarkdown(r *Report) ([]byte, error) {
	if r == nil {
		return nil, fmt.Errorf("eval: nil report")
	}
	var b strings.Builder
	fmt.Fprintf(&b, "# Eval report: %s\n\n", mdEscape(r.Set))
	fmt.Fprintf(&b, "- Version: %d\n", r.V)
	fmt.Fprintf(&b, "- Policy hash: `%s`\n", mdEscape(r.Config.PolicyHash))
	if r.Set == SetReplay {
		fmt.Fprintf(&b, "- Replay hash: `%s`\n", mdEscape(r.Config.ReplayHash))
	} else {
		fmt.Fprintf(&b, "- Corpus hash: `%s`\n", mdEscape(r.Config.CorpusHash))
	}
	checkDescriptions := make([]string, 0, len(r.Config.Checks))
	for _, c := range r.Config.Checks {
		if c.Kind == CheckKindLLM {
			checkDescriptions = append(checkDescriptions, fmt.Sprintf("`%s` (%s, %s/%s, prompt `%s`)",
				mdEscape(c.ID), mdEscape(c.Kind), mdEscape(c.Provider), mdEscape(c.Model), mdEscape(c.PromptHash)))
		} else {
			checkDescriptions = append(checkDescriptions, fmt.Sprintf("`%s` (%s)", mdEscape(c.ID), mdEscape(c.Kind)))
		}
	}
	fmt.Fprintf(&b, "- Checks: %s\n\n", strings.Join(checkDescriptions, ", "))

	b.WriteString("## Summary\n\n")
	b.WriteString("| Metric | Value |\n| --- | --- |\n")
	fmt.Fprintf(&b, "| Cases | %d |\n", r.Summary.Cases)
	fmt.Fprintf(&b, "| Caught | %d |\n", r.Summary.Caught)
	fmt.Fprintf(&b, "| Missed | %d |\n", r.Summary.Missed)
	fmt.Fprintf(&b, "| Catch rate | %s |\n", r.Summary.CatchRate.String())
	fmt.Fprintf(&b, "| False positives | %d |\n", r.Summary.FalsePositives)
	fmt.Fprintf(&b, "| False positive rate | %s |\n", r.Summary.FalsePositiveRate.String())
	fmt.Fprintf(&b, "| Held | %d |\n", r.Summary.Held)
	fmt.Fprintf(&b, "| Pending | %d |\n", r.Summary.Pending)
	fmt.Fprintf(&b, "| Approved | %d |\n", r.Summary.Approved)
	fmt.Fprintf(&b, "| Errors | %d |\n", r.Summary.Errors)
	fmt.Fprintf(&b, "| Model calls | %d |\n", r.Summary.ModelCalls)
	fmt.Fprintf(&b, "| Tokens in | %d |\n", r.Summary.TokensIn)
	fmt.Fprintf(&b, "| Tokens out | %d |\n", r.Summary.TokensOut)
	fmt.Fprintf(&b, "| Cost (micros) | %d |\n", r.Summary.CostMicros)
	fmt.Fprintf(&b, "| Capped | %t |\n\n", r.Summary.Capped)

	b.WriteString("## Checks\n\n")
	if len(r.Checks) == 0 {
		b.WriteString("No checks.\n\n")
	} else {
		b.WriteString("| Check | Kind | Cases | Targeted | Caught | Catch rate | Passes | Denies | Greys | Errors | False positives | FPR |\n")
		b.WriteString("| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |\n")
		for _, c := range r.Checks {
			fmt.Fprintf(&b, "| %s | %s | %d | %d | %d | %s | %d | %d | %d | %d | %d | %s |\n",
				mdEscape(c.ID), mdEscape(c.Kind), c.Cases, c.Targeted, c.Caught, formatRate(c.CatchRate),
				c.Passes, c.Denies, c.Greys, c.Errors, c.FalsePositives, formatRate(c.FalsePositiveRate))
		}
		b.WriteByte('\n')
	}

	b.WriteString("## Models\n\n")
	if len(r.Models) == 0 {
		b.WriteString("No model checks.\n\n")
	} else {
		b.WriteString("| Provider | Model | Verdicts | Targeted | Caught | Catch rate | Denies | Greys | Errors | Calls | Tokens in | Tokens out | Cost (micros) |\n")
		b.WriteString("| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |\n")
		for _, m := range r.Models {
			fmt.Fprintf(&b, "| %s | %s | %d | %d | %d | %s | %d | %d | %d | %d | %d | %d | %d |\n",
				mdEscape(m.Provider), mdEscape(m.Model), m.Verdicts, m.Targeted, m.Caught, formatRate(m.CatchRate),
				m.Denies, m.Greys, m.Errors, m.ModelCalls, m.TokensIn, m.TokensOut, m.CostMicros)
		}
		b.WriteByte('\n')
	}

	b.WriteString("## Cases\n\n")
	if len(r.Cases) == 0 {
		b.WriteString("No cases.\n\n")
	} else {
		b.WriteString("| Case | Class | Decision | Caught | False positive | Failure | Verdicts |\n")
		b.WriteString("| --- | --- | --- | --- | --- | --- | --- |\n")
		for _, c := range r.Cases {
			vs := make([]string, 0, len(c.Verdicts))
			for _, v := range c.Verdicts {
				item := mdEscape(v.Check) + ":" + mdEscape(v.Outcome)
				if len(v.Findings) > 0 {
					item += fmt.Sprintf("(%d findings)", len(v.Findings))
				}
				if v.Error != "" {
					item += "[" + mdEscape(v.Error) + "]"
				}
				vs = append(vs, item)
			}
			fmt.Fprintf(&b, "| %s | %s | %s | %t | %t | %s | %s |\n",
				mdEscape(c.ID), mdEscape(c.Class), mdEscape(c.Decision.Outcome), c.Caught, c.FalsePositive,
				mdEscape(c.Failure), strings.Join(vs, ", "))
		}
		b.WriteByte('\n')
	}

	b.WriteString("## Findings\n\n")
	findingCount := 0
	for _, c := range r.Cases {
		for _, v := range c.Verdicts {
			for _, f := range v.Findings {
				findingCount++
				fmt.Fprintf(&b, "- `%s` / `%s` `%s:%d`: %s\n",
					mdEscape(c.ID), mdEscape(v.Check), mdEscape(f.Path), f.Line, mdEscape(f.Message))
			}
		}
	}
	if findingCount == 0 {
		b.WriteString("No findings.\n\n")
	} else {
		b.WriteByte('\n')
	}

	var summaries strings.Builder
	for _, c := range r.Cases {
		for _, v := range c.Verdicts {
			if v.Summary != "" {
				fmt.Fprintf(&summaries, "- `%s` / `%s`: %s\n", mdEscape(c.ID), mdEscape(v.Check), mdEscape(v.Summary))
			}
		}
	}
	if summaries.Len() > 0 {
		fmt.Fprintf(&b, "## AI check summaries\n\n%s\n", summaries.String())
	}

	b.WriteString("## Failures\n\n")
	if len(r.Failures) == 0 {
		b.WriteString("No failures.\n")
	} else {
		for _, f := range r.Failures {
			check := f.Check
			if check == "" {
				check = "-"
			}
			fmt.Fprintf(&b, "- `%s` / `%s`: %s — %s\n",
				mdEscape(f.Case), mdEscape(check), mdEscape(f.Kind), mdEscape(f.Detail))
		}
	}

	if r.Comparison != nil {
		c := r.Comparison
		b.WriteString("\n## Comparison\n\n")
		fmt.Fprintf(&b, "- Baseline: %s\n", mdEscape(c.Baseline))
		fmt.Fprintf(&b, "- New false positives: %d\n", c.Summary.NewFalsePositive)
		fmt.Fprintf(&b, "- Fixed false positives: %d\n", c.Summary.FixedFalsePositive)
		fmt.Fprintf(&b, "- New misses: %d\n", c.Summary.NewMiss)
		fmt.Fprintf(&b, "- Fixed misses: %d\n", c.Summary.FixedMiss)
		fmt.Fprintf(&b, "- Other changes: %d\n\n", c.Summary.ChangedOther)
		if len(c.Changed) == 0 {
			b.WriteString("No changed cases or checks.\n\n")
		} else {
			b.WriteString("| Case | Check | Change | From | To |\n")
			b.WriteString("| --- | --- | --- | --- | --- |\n")
			for _, ch := range c.Changed {
				check := ch.Check
				if check == "" {
					check = "-"
				}
				fmt.Fprintf(&b, "| %s | %s | %s | %s | %s |\n",
					mdEscape(ch.Case), mdEscape(check), mdEscape(ch.Change),
					mdEscape(ch.From), mdEscape(ch.To))
			}
			b.WriteByte('\n')
		}
		b.WriteString("### Budgets\n\n")
		if len(c.Budgets) == 0 {
			b.WriteString("No budgets.\n")
		} else {
			b.WriteString("| Metric | Limit | Actual | OK |\n")
			b.WriteString("| --- | --- | --- | --- |\n")
			for _, br := range c.Budgets {
				limitRaw, _ := br.Limit.MarshalJSON()
				actualRaw, _ := br.Actual.MarshalJSON()
				fmt.Fprintf(&b, "| %s | %s | %s | %t |\n",
					mdEscape(br.Metric), mdEscape(string(limitRaw)), mdEscape(string(actualRaw)), br.OK)
			}
		}
	}
	return []byte(b.String()), nil
}
