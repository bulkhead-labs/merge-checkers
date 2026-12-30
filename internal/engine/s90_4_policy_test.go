package engine_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/bulkhead-labs/merge-checkers/internal/checks"
	"github.com/bulkhead-labs/merge-checkers/internal/checks/firstcheck"
	"github.com/bulkhead-labs/merge-checkers/internal/checks/pathrule"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
)

func testEndpoint() engine.ModelEndpoint {
	return engine.ModelEndpoint{
		Provider: engine.ProviderOpenAICompatible,
		Model:    "open-weight-v1",
		BaseURL:  "https://api.example.com/v1",
		KeyName:  "model_api_key",
		Price:    engine.TokenPrice{InputMicrosPerMTok: 1000, OutputMicrosPerMTok: 2000},
		Limits:   engine.ModelLimits{ContextTokens: 128000, MaxOutputTokens: 4096},
		Capability: engine.CapabilityProfile{
			V: 1, StructuredOutputTier: 1, Refusals: "error",
		},
	}
}

func validLLMPolicy() engine.Policy {
	p := firstcheck.FirstCheckPolicy("m", []string{"alice"}, []string{"acme/app"})
	p.Models = map[string]engine.ModelEndpoint{"m": testEndpoint()}
	return p
}

func TestS_90_4_PolicyValidationAndHashPreservation(t *testing.T) {
	p := validLLMPolicy()
	if err := engine.ValidatePolicy(p); err != nil {
		t.Fatalf("valid LLM policy rejected: %v", err)
	}
	slashModel := validLLMPolicy()
	epSlash := testEndpoint()
	epSlash.Model = "boundless/deepseek-v4.1-flash-1017-abliterated"
	slashModel.Models["m"] = epSlash
	if err := engine.ValidatePolicy(slashModel); err != nil {
		t.Fatalf("valid slash model id rejected: %v", err)
	}
	// Existing rule-only policies keep identical JCS bytes and hashes: no new
	// fields serialize when empty.
	m1 := checks.M1Policy([]string{"alice"}, []string{"acme/app"})
	raw, err := json.Marshal(m1)
	if err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{`"models"`, `"kind"`, `"llm"`} {
		if strings.Contains(string(raw), forbidden) {
			t.Errorf("rule-only policy JSON contains %s: %s", forbidden, raw)
		}
	}
	emptyModels := m1
	emptyModels.Models = map[string]engine.ModelEndpoint{}
	if engine.HashPolicy(emptyModels) != engine.HashPolicy(m1) {
		t.Error("empty Models map changed an existing policy hash")
	}
	if got := engine.HashPolicy(p); got == "" || got == engine.HashPolicy(m1) {
		t.Error("LLM policy hash missing or equal to rule-only hash")
	}
	changed := validLLMPolicy()
	ep := testEndpoint()
	ep.Capability.StructuredOutputTier = 2
	changed.Models["m"] = ep
	if engine.HashPolicy(changed) == engine.HashPolicy(p) {
		t.Error("capability profile change did not change the policy hash")
	}
	// JSON round-trip preserves models and LLM fields.
	b, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	var back engine.Policy
	if err := json.Unmarshal(b, &back); err != nil {
		t.Fatalf("unmarshal LLM policy: %v", err)
	}
	if engine.HashPolicy(back) != engine.HashPolicy(p) {
		t.Error("LLM policy JSON round-trip changed hash")
	}

	cases := map[string]func(*engine.Policy){
		"bad kind":              func(q *engine.Policy) { q.Checks[1].Kind = "bogus" },
		"kind llm missing llm":  func(q *engine.Policy) { q.Checks[1].LLM = nil },
		"rule with llm config":  func(q *engine.Policy) { q.Checks[0].LLM = firstcheck.FirstCheck("m").LLM },
		"unknown model ref":     func(q *engine.Policy) { q.Checks[1].LLM.Model = "missing" },
		"missing models":        func(q *engine.Policy) { q.Models = nil },
		"empty prompt":          func(q *engine.Policy) { q.Checks[1].LLM.Prompt = "" },
		"nul prompt":            func(q *engine.Policy) { q.Checks[1].LLM.Prompt = "a\x00b" },
		"invalid utf8 prompt":   func(q *engine.Policy) { q.Checks[1].LLM.Prompt = "a\xffb" },
		"oversized prompt":      func(q *engine.Policy) { q.Checks[1].LLM.Prompt = strings.Repeat("a", 16<<10+1) },
		"max input zero":        func(q *engine.Policy) { q.Checks[1].LLM.MaxInputBytes = 0 },
		"max input over":        func(q *engine.Policy) { q.Checks[1].LLM.MaxInputBytes = 4<<20 + 1 },
		"max output zero":       func(q *engine.Policy) { q.Checks[1].LLM.MaxOutputTokens = 0 },
		"max output over model": func(q *engine.Policy) { q.Checks[1].LLM.MaxOutputTokens = 4097 },
		"max cost zero":         func(q *engine.Policy) { q.Checks[1].LLM.MaxCostMicros = 0 },
		"max cost over":         func(q *engine.Policy) { q.Checks[1].LLM.MaxCostMicros = 1_000_000_001 },
		"timeout zero":          func(q *engine.Policy) { q.Checks[1].LLM.TimeoutSeconds = 0 },
		"timeout over":          func(q *engine.Policy) { q.Checks[1].LLM.TimeoutSeconds = 121 },
		"rate runs zero":        func(q *engine.Policy) { q.Checks[1].LLM.RateLimit.Runs = 0 },
		"rate runs over":        func(q *engine.Policy) { q.Checks[1].LLM.RateLimit.Runs = 1001 },
		"rate window zero":      func(q *engine.Policy) { q.Checks[1].LLM.RateLimit.WindowSeconds = 0 },
		"rate window over":      func(q *engine.Policy) { q.Checks[1].LLM.RateLimit.WindowSeconds = 604801 },
		"spend cap zero":        func(q *engine.Policy) { q.Checks[1].LLM.SpendCap.Micros = 0 },
		"spend cap over":        func(q *engine.Policy) { q.Checks[1].LLM.SpendCap.Micros = 1_000_000_000_001 },
		"spend window zero":     func(q *engine.Policy) { q.Checks[1].LLM.SpendCap.WindowSeconds = 0 },
		"spend window over":     func(q *engine.Policy) { q.Checks[1].LLM.SpendCap.WindowSeconds = 2592001 },
		"fallback openai":       func(q *engine.Policy) { q.Checks[1].LLM.Fallback = true },
		"bad provider":          func(q *engine.Policy) { e := q.Models["m"]; e.Provider = "other"; q.Models["m"] = e },
		"bad model id":          func(q *engine.Policy) { e := q.Models["m"]; e.Model = "-bad"; q.Models["m"] = e },
		"slash leading model id": func(q *engine.Policy) {
			e := q.Models["m"]
			e.Model = "/bad"
			q.Models["m"] = e
		},
		"slash trailing model id": func(q *engine.Policy) {
			e := q.Models["m"]
			e.Model = "bad/"
			q.Models["m"] = e
		},
		"slash empty segment model id": func(q *engine.Policy) {
			e := q.Models["m"]
			e.Model = "a//b"
			q.Models["m"] = e
		},
		"space model id":   func(q *engine.Policy) { e := q.Models["m"]; e.Model = "bad model"; q.Models["m"] = e },
		"newline model id": func(q *engine.Policy) { e := q.Models["m"]; e.Model = "bad\nid"; q.Models["m"] = e },
		"overlong model id": func(q *engine.Policy) {
			e := q.Models["m"]
			e.Model = strings.Repeat("a", 129)
			q.Models["m"] = e
		},
		"bad key name":    func(q *engine.Policy) { e := q.Models["m"]; e.KeyName = "Bad-Key"; q.Models["m"] = e },
		"http remote url": func(q *engine.Policy) { e := q.Models["m"]; e.BaseURL = "http://api.example.com/v1"; q.Models["m"] = e },
		"url userinfo": func(q *engine.Policy) {
			e := q.Models["m"]
			e.BaseURL = "https://u:p@api.example.com/v1"
			q.Models["m"] = e
		},
		"url query": func(q *engine.Policy) {
			e := q.Models["m"]
			e.BaseURL = "https://api.example.com/v1?x=1"
			q.Models["m"] = e
		},
		"url fragment": func(q *engine.Policy) {
			e := q.Models["m"]
			e.BaseURL = "https://api.example.com/v1#x"
			q.Models["m"] = e
		},
		"url metadata": func(q *engine.Policy) {
			e := q.Models["m"]
			e.BaseURL = "https://metadata.google.internal/v1"
			q.Models["m"] = e
		},
		"url link local": func(q *engine.Policy) {
			e := q.Models["m"]
			e.BaseURL = "https://169.254.169.254/v1"
			q.Models["m"] = e
		},
		"url unspecified": func(q *engine.Policy) { e := q.Models["m"]; e.BaseURL = "https://0.0.0.0/v1"; q.Models["m"] = e },
		"url ipv6 mapped link": func(q *engine.Policy) {
			e := q.Models["m"]
			e.BaseURL = "https://[::ffff:169.254.1.1]/v1"
			q.Models["m"] = e
		},
		"url too long": func(q *engine.Policy) {
			e := q.Models["m"]
			e.BaseURL = "https://api.example.com/" + strings.Repeat("a", 1024)
			q.Models["m"] = e
		},
		"price negative": func(q *engine.Policy) { e := q.Models["m"]; e.Price.InputMicrosPerMTok = -1; q.Models["m"] = e },
		"price over": func(q *engine.Policy) {
			e := q.Models["m"]
			e.Price.OutputMicrosPerMTok = 1_000_000_001
			q.Models["m"] = e
		},
		"limits context zero": func(q *engine.Policy) { e := q.Models["m"]; e.Limits.ContextTokens = 0; q.Models["m"] = e },
		"limits output over":  func(q *engine.Policy) { e := q.Models["m"]; e.Limits.MaxOutputTokens = 1_000_001; q.Models["m"] = e },
		"capability version":  func(q *engine.Policy) { e := q.Models["m"]; e.Capability.V = 2; q.Models["m"] = e },
		"capability tier":     func(q *engine.Policy) { e := q.Models["m"]; e.Capability.StructuredOutputTier = 4; q.Models["m"] = e },
		"capability refusals": func(q *engine.Policy) { e := q.Models["m"]; e.Capability.Refusals = "pass"; q.Models["m"] = e },
	}
	for name, mutate := range cases {
		q := validLLMPolicy()
		// Deep copy Models and checks before mutation.
		q.Models = map[string]engine.ModelEndpoint{"m": testEndpoint()}
		q.Checks = append([]engine.Check(nil), q.Checks...)
		llm := *q.Checks[1].LLM
		q.Checks[1].LLM = &llm
		mutate(&q)
		if err := engine.ValidatePolicy(q); err == nil {
			t.Errorf("%s: ValidatePolicy accepted invalid policy", name)
		}
	}

	// Anthropic fallback is allowed; loopback HTTP is allowed; total prompt
	// cap applies across checks.
	ant := validLLMPolicy()
	ep = testEndpoint()
	ep.Provider = engine.ProviderAnthropic
	ep.BaseURL = "http://127.0.0.1:11434/v1"
	ant.Models["m"] = ep
	ant.Checks[1].LLM.Fallback = true
	if err := engine.ValidatePolicy(ant); err != nil {
		t.Errorf("valid Anthropic loopback policy rejected: %v", err)
	}
	many := validLLMPolicy()
	many.Checks = many.Checks[:1]
	for i := 0; i < 17; i++ {
		c := firstcheck.FirstCheck("m")
		c.ID = "llm-" + string(rune('a'+i))
		c.LLM.Prompt = strings.Repeat("p", 16<<10)
		many.Checks = append(many.Checks, c)
	}
	many.Thresholds = map[engine.ChangeClass]engine.Thresholds{
		engine.ClassOrdinary: {Hold: 1, Pass: 18}, engine.ClassSensitive: {Hold: 1, Pass: 18}, engine.ClassPrivileged: {Hold: 1, Pass: 18},
	}
	if err := engine.ValidatePolicy(many); err == nil {
		t.Error("total prompt bytes over 256 KiB accepted")
	}
}

func TestS_90_4_WeightsThresholdsAdvisoryAndErrors(t *testing.T) {
	base := validLLMPolicy()
	// Both checks required weight 1: hold=1, pass=2.
	key := engine.Key{Org: "acme", Repo: "app", Head: strings.Repeat("1", 40), Base: strings.Repeat("2", 40), BaseRef: "main", PolicyHash: engine.HashPolicy(base)}
	subject := engine.Subject{Key: key, PR: 1, Class: engine.ClassOrdinary, Initiators: []int64{1}, InitiatorsComplete: true, DeniesKnown: true}
	verdict := func(check string, kind engine.VerdictKind) engine.Verdict {
		return engine.Verdict{Check: check, Decision: engine.DecisionID(key), Kind: kind, At: 1, Run: "run-" + check}
	}
	// Strong deny holds alone; deny beats a passing rule.
	d := engine.Decide(base, []engine.Verdict{verdict(firstcheck.CheckID, engine.VerdictDeny), verdict(pathrule.CheckName, engine.VerdictPass)}, nil, subject)
	if d.Outcome != engine.OutcomeHeld || d.Passes() {
		t.Errorf("deny + pass outcome = %v passes=%v, want held/false", d.Outcome, d.Passes())
	}
	// Pass + rule pass approves.
	d = engine.Decide(base, []engine.Verdict{verdict(firstcheck.CheckID, engine.VerdictPass), verdict(pathrule.CheckName, engine.VerdictPass)}, nil, subject)
	if d.Outcome != engine.OutcomeApproved || !d.Passes() {
		t.Errorf("pass + rule pass outcome = %v passes=%v, want approved/true", d.Outcome, d.Passes())
	}
	// Grey adds no weight: needs a person (pending) even with permissive thresholds.
	grey := validLLMPolicy()
	grey.Thresholds = map[engine.ChangeClass]engine.Thresholds{
		engine.ClassOrdinary: {Hold: 1, Pass: 2}, engine.ClassSensitive: {Hold: 1, Pass: 2}, engine.ClassPrivileged: {Hold: 1, Pass: 2},
	}
	keyG := key
	keyG.PolicyHash = engine.HashPolicy(grey)
	subG := subject
	subG.Key = keyG
	vGrey := engine.Verdict{Check: firstcheck.CheckID, Decision: engine.DecisionID(keyG), Kind: engine.VerdictGrey, At: 1, Run: "r"}
	vRule := engine.Verdict{Check: pathrule.CheckName, Decision: engine.DecisionID(keyG), Kind: engine.VerdictPass, At: 1, Run: "r2"}
	d = engine.Decide(grey, []engine.Verdict{vGrey, vRule}, nil, subG)
	if d.Outcome != engine.OutcomePending || d.Passes() {
		t.Errorf("grey + pass with pass=1 outcome = %v passes=%v, want pending/false", d.Outcome, d.Passes())
	}
	// Error never passes, even when the other required check passes and pass
	// threshold is permissive (1).
	perm := validLLMPolicy()
	perm.Thresholds = map[engine.ChangeClass]engine.Thresholds{
		engine.ClassOrdinary: {Hold: 1, Pass: 1}, engine.ClassSensitive: {Hold: 1, Pass: 1}, engine.ClassPrivileged: {Hold: 1, Pass: 1},
	}
	keyP := key
	keyP.PolicyHash = engine.HashPolicy(perm)
	subP := subject
	subP.Key = keyP
	vErr := engine.Verdict{Check: firstcheck.CheckID, Decision: engine.DecisionID(keyP), Kind: engine.VerdictError, At: 1, Run: "re"}
	vRuleP := engine.Verdict{Check: pathrule.CheckName, Decision: engine.DecisionID(keyP), Kind: engine.VerdictPass, At: 1, Run: "rp"}
	d = engine.Decide(perm, []engine.Verdict{vErr, vRuleP}, nil, subP)
	if d.Outcome != engine.OutcomeHeld || d.Passes() {
		t.Errorf("error + pass outcome = %v passes=%v, want held/false", d.Outcome, d.Passes())
	}
	// Advisory check carries no weight, but its error still holds.
	adv := validLLMPolicy()
	adv.Checks[1].Mode = engine.ModeAdvisory
	adv.Thresholds = map[engine.ChangeClass]engine.Thresholds{
		engine.ClassOrdinary: {Hold: 1, Pass: 1}, engine.ClassSensitive: {Hold: 1, Pass: 1}, engine.ClassPrivileged: {Hold: 1, Pass: 1},
	}
	keyA := key
	keyA.PolicyHash = engine.HashPolicy(adv)
	subA := subject
	subA.Key = keyA
	vAdvDeny := engine.Verdict{Check: firstcheck.CheckID, Decision: engine.DecisionID(keyA), Kind: engine.VerdictDeny, At: 1, Run: "ad"}
	vRuleA := engine.Verdict{Check: pathrule.CheckName, Decision: engine.DecisionID(keyA), Kind: engine.VerdictPass, At: 1, Run: "ar"}
	if d := engine.Decide(adv, []engine.Verdict{vAdvDeny, vRuleA}, nil, subA); d.Outcome != engine.OutcomeApproved || !d.Passes() {
		t.Errorf("advisory deny outcome = %v passes=%v, want approved/true", d.Outcome, d.Passes())
	}
	vAdvErr := engine.Verdict{Check: firstcheck.CheckID, Decision: engine.DecisionID(keyA), Kind: engine.VerdictError, At: 1, Run: "ae"}
	if d := engine.Decide(adv, []engine.Verdict{vAdvErr, vRuleA}, nil, subA); d.Outcome != engine.OutcomeHeld || d.Passes() {
		t.Errorf("advisory error outcome = %v passes=%v, want held/false", d.Outcome, d.Passes())
	}
	// Class weights and thresholds: a denied LLM check with class weight 2
	// reaches hold=2 while a passing rule of weight 1 does not pass.
	cw := validLLMPolicy()
	cw.Checks[1].ClassWeights = map[engine.ChangeClass]int{engine.ClassPrivileged: 2}
	cw.Thresholds = map[engine.ChangeClass]engine.Thresholds{
		engine.ClassOrdinary: {Hold: 1, Pass: 2}, engine.ClassSensitive: {Hold: 1, Pass: 2}, engine.ClassPrivileged: {Hold: 2, Pass: 3},
	}
	if err := engine.ValidatePolicy(cw); err != nil {
		t.Fatalf("class weight policy invalid: %v", err)
	}
	keyC := key
	keyC.PolicyHash = engine.HashPolicy(cw)
	subC := subject
	subC.Key = keyC
	subC.Class = engine.ClassPrivileged
	vDenyC := engine.Verdict{Check: firstcheck.CheckID, Decision: engine.DecisionID(keyC), Kind: engine.VerdictDeny, At: 1, Run: "c1"}
	vPassC := engine.Verdict{Check: pathrule.CheckName, Decision: engine.DecisionID(keyC), Kind: engine.VerdictPass, At: 1, Run: "c2"}
	d = engine.Decide(cw, []engine.Verdict{vDenyC, vPassC}, nil, subC)
	if d.Outcome != engine.OutcomeHeld || d.DenyWeight != 2 || d.Thresholds.Hold != 2 {
		t.Errorf("class weight decision = outcome %v deny=%d hold=%d, want held/2/2", d.Outcome, d.DenyWeight, d.Thresholds.Hold)
	}
	// Same verdicts in ordinary class: deny weight 1 >= hold 1 still holds.
	subO := subC
	subO.Class = engine.ClassOrdinary
	if d := engine.Decide(cw, []engine.Verdict{vDenyC, vPassC}, nil, subO); d.Outcome != engine.OutcomeHeld || d.DenyWeight != 1 {
		t.Errorf("ordinary class decision = %v deny=%d", d.Outcome, d.DenyWeight)
	}
}
