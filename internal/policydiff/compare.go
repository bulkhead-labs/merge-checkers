package policydiff

import (
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/bulkhead-labs/merge-checkers/internal/engine"
)

func changeClasses() []engine.ChangeClass {
	return []engine.ChangeClass{
		engine.ClassOrdinary,
		engine.ClassSensitive,
		engine.ClassPrivileged,
	}
}

func validClass(c engine.ChangeClass) bool {
	return c == engine.ClassOrdinary || c == engine.ClassSensitive || c == engine.ClassPrivileged
}

func classRank(c engine.ChangeClass) int {
	switch c {
	case engine.ClassPrivileged:
		return 2
	case engine.ClassSensitive:
		return 1
	default:
		return 0
	}
}

func checkMap(p engine.Policy) map[string]engine.Check {
	out := make(map[string]engine.Check, len(p.Checks))
	for _, c := range p.Checks {
		out[c.ID] = c
	}
	return out
}

func classEffects(base, next engine.Policy) map[engine.ChangeClass]Effect {
	out := make(map[engine.ChangeClass]Effect, len(changeClasses()))
	for _, c := range changeClasses() {
		out[c] = classOutcome(base, c, next, c)
	}
	return out
}

func worstClassEffect(ce map[engine.ChangeClass]Effect) Effect {
	eff := EffectNeutral
	for _, c := range changeClasses() {
		eff = worstEffect(eff, ce[c])
	}
	return eff
}

func modeLabel(m engine.CheckMode) string {
	switch m {
	case engine.ModeRequired:
		return "required"
	case engine.ModeAdvisory:
		return "advisory"
	default:
		return fmt.Sprintf("mode(%d)", m)
	}
}

func kindNormalized(k engine.CheckKind) string {
	switch string(k) {
	case "", string(engine.CheckKindRule):
		return "rule"
	case string(engine.CheckKindLLM):
		return "llm"
	default:
		return string(k)
	}
}

func kindRawLabel(k engine.CheckKind) string {
	if string(k) == "" {
		return "(empty: rule)"
	}
	return string(k)
}

func checkSummary(c engine.Check) string {
	return fmt.Sprintf("mode=%s kind=%s weight=%d", modeLabel(c.Mode), kindNormalized(c.Kind), c.Weight)
}

// endpointDest is the destination tuple that must not widen quietly: provider,
// base URL and worker key name.
type endpointDest struct {
	Provider string
	BaseURL  string
	KeyName  string
}

func destOfEndpoint(e engine.ModelEndpoint) endpointDest {
	return endpointDest{Provider: e.Provider, BaseURL: e.BaseURL, KeyName: e.KeyName}
}

func checkDest(p engine.Policy, c engine.Check) (endpointDest, bool) {
	if kindNormalized(c.Kind) != "llm" || c.LLM == nil {
		return endpointDest{}, false
	}
	ep, ok := p.Models[c.LLM.Model]
	if !ok {
		return endpointDest{}, false
	}
	return destOfEndpoint(ep), true
}

func usedDestinations(p engine.Policy) map[endpointDest]bool {
	out := map[endpointDest]bool{}
	for _, c := range p.Checks {
		if d, ok := checkDest(p, c); ok {
			out[d] = true
		}
	}
	return out
}

func newDestinations(base, next engine.Policy) map[endpointDest]bool {
	baseUsed := usedDestinations(base)
	nextUsed := usedDestinations(next)
	out := map[endpointDest]bool{}
	for d := range nextUsed {
		if !baseUsed[d] {
			out[d] = true
		}
	}
	return out
}

func checkRefUsed(p engine.Policy, ref string) bool {
	for _, c := range p.Checks {
		if kindNormalized(c.Kind) == "llm" && c.LLM != nil && c.LLM.Model == ref {
			return true
		}
	}
	return false
}

func requiredCheckRefUsedBase(p engine.Policy, ref string) bool {
	for _, c := range p.Checks {
		if c.Mode == engine.ModeRequired && kindNormalized(c.Kind) == "llm" && c.LLM != nil && c.LLM.Model == ref {
			return true
		}
	}
	return false
}

func compareChecks(base, next engine.Policy) []Change {
	var out []Change
	ce := classEffects(base, next)
	newDest := newDestinations(base, next)
	bmap, nmap := checkMap(base), checkMap(next)
	ids := make([]string, 0, len(bmap)+len(nmap))
	seen := map[string]bool{}
	for id := range bmap {
		if !seen[id] {
			seen[id] = true
			ids = append(ids, id)
		}
	}
	for id := range nmap {
		if !seen[id] {
			seen[id] = true
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)

	// Pure reordering is neutral and has no per-field records.
	if len(base.Checks) == len(next.Checks) {
		sameSet := true
		for id := range bmap {
			if _, ok := nmap[id]; !ok {
				sameSet = false
				break
			}
		}
		bOrder := make([]string, 0, len(base.Checks))
		for _, c := range base.Checks {
			bOrder = append(bOrder, c.ID)
		}
		nOrder := make([]string, 0, len(next.Checks))
		for _, c := range next.Checks {
			nOrder = append(nOrder, c.ID)
		}
		if sameSet && !slices.Equal(bOrder, nOrder) {
			out = append(out, change("checks", "checks", "reorder checks",
				listStr(bOrder), listStr(nOrder), EffectNeutral, false))
		}
	}

	for _, id := range ids {
		bc, okB := bmap[id]
		nc, okN := nmap[id]
		path := "checks." + id
		switch {
		case okB && !okN:
			out = append(out, change(path, "checks",
				fmt.Sprintf("remove check %s", quoteStr(id)),
				checkSummary(bc), "", EffectLoosening, false))
			// Never hide configuration behind a compact add/remove record: an
			// added or removed prompt, LLM setting or rule must be visible to
			// approvers and API/MCP readers in full.
			out = append(out, removedCheckFields(id, bc, EffectLoosening)...)
		case !okB && okN:
			eff := worstClassEffect(ce)
			egress := false
			if d, ok := checkDest(next, nc); ok && newDest[d] {
				eff = EffectLoosening
				egress = true
			}
			out = append(out, change(path, "checks",
				fmt.Sprintf("add check %s", quoteStr(id)),
				"", checkSummary(nc), eff, egress))
			out = append(out, addedCheckFields(id, nc, eff)...)
		case okB && okN:
			out = append(out, compareOneCheck(base, next, id, bc, nc, ce, newDest)...)
		}
	}
	return out
}

func addedCheckFields(id string, c engine.Check, eff Effect) []Change {
	var out []Change
	out = append(out, addedCheckClassWeights(id, c, eff)...)
	if c.LLM != nil {
		out = append(out, addedLLMChanges(id, c.LLM, eff)...)
	}
	if c.Rule != nil {
		rv := ruleViewOf(c)
		path := "checks." + id + ".rule"
		out = append(out,
			change(path+".type", "checks",
				fmt.Sprintf("set rule type of check %s", quoteStr(id)),
				"", quoteStr(rv.typeVal), eff, false),
			change(path+".classes", "checks",
				fmt.Sprintf("set rule classes of check %s", quoteStr(id)),
				"", listStr(rv.classes), eff, false))
	}
	return out
}

func removedCheckFields(id string, c engine.Check, eff Effect) []Change {
	var out []Change
	out = append(out, removedCheckClassWeights(id, c, eff)...)
	if c.LLM != nil {
		out = append(out, removedLLMChanges(id, c.LLM, eff)...)
	}
	if c.Rule != nil {
		rv := ruleViewOf(c)
		path := "checks." + id + ".rule"
		out = append(out,
			change(path+".type", "checks",
				fmt.Sprintf("remove rule type of check %s", quoteStr(id)),
				quoteStr(rv.typeVal), "", eff, false),
			change(path+".classes", "checks",
				fmt.Sprintf("remove rule classes of check %s", quoteStr(id)),
				listStr(rv.classes), "", eff, false))
	}
	return out
}

// addedCheckClassWeights and removedCheckClassWeights expose every per-class
// weight on a newly added or removed check: the engine counts a check's class
// weight for that class, not only its base Weight, so hiding it could hide a
// privileged check behind a summary that only says weight=1.
func addedCheckClassWeights(id string, c engine.Check, eff Effect) []Change {
	return checkClassWeightChanges(id, c, true, eff)
}

func removedCheckClassWeights(id string, c engine.Check, eff Effect) []Change {
	return checkClassWeightChanges(id, c, false, eff)
}

func checkClassWeightChanges(id string, c engine.Check, add bool, eff Effect) []Change {
	if len(c.ClassWeights) == 0 {
		return nil
	}
	var out []Change
	emit := func(class engine.ChangeClass, weight int, effect Effect, unknown bool) {
		path := "checks." + id + ".class_weights." + string(class)
		label := fmt.Sprintf("%s class weight", class)
		if unknown {
			label = fmt.Sprintf("unknown class weight %s", quoteStr(string(class)))
		}
		before, after := "", intStr(int64(weight))
		summary := fmt.Sprintf("set %s of check %s", label, quoteStr(id))
		if !add {
			summary = fmt.Sprintf("remove %s of check %s", label, quoteStr(id))
			before, after = intStr(int64(weight)), ""
		}
		out = append(out, change(path, "checks", summary, before, after, effect, false))
	}
	for _, class := range changeClasses() {
		if weight, ok := c.ClassWeights[class]; ok {
			emit(class, weight, eff, false)
		}
	}
	var extra []engine.ChangeClass
	for class := range c.ClassWeights {
		if !validClass(class) {
			extra = append(extra, class)
		}
	}
	sort.Slice(extra, func(i, j int) bool { return string(extra[i]) < string(extra[j]) })
	for _, class := range extra {
		weight, ok := c.ClassWeights[class]
		if !ok {
			continue
		}
		// Unknown class keys fail closed regardless of the check's effect.
		emit(class, weight, EffectLoosening, true)
	}
	return out
}

func addedLLMChanges(id string, l *engine.LLMCheck, eff Effect) []Change {
	path := "checks." + id + ".llm"
	var out []Change
	add := func(field, label, after string) {
		out = append(out, change(path+"."+field, "checks",
			fmt.Sprintf("set %s of check %s", label, quoteStr(id)),
			"", after, eff, false))
	}
	add("prompt", "prompt", quoteStr(l.Prompt))
	add("model", "model ref", quoteStr(l.Model))
	add("max_input_bytes", "max input bytes", intStr(l.MaxInputBytes))
	add("max_output_tokens", "max output tokens", intStr(int64(l.MaxOutputTokens)))
	add("max_cost_micros", "max cost micros", intStr(l.MaxCostMicros))
	add("timeout_seconds", "timeout seconds", intStr(int64(l.TimeoutSeconds)))
	add("rate_limit.runs", "rate limit runs", intStr(int64(l.RateLimit.Runs)))
	add("rate_limit.window_seconds", "rate limit window", intStr(int64(l.RateLimit.WindowSeconds)))
	add("spend_cap.micros", "spend cap micros", intStr(l.SpendCap.Micros))
	add("spend_cap.window_seconds", "spend cap window", intStr(int64(l.SpendCap.WindowSeconds)))
	add("fallback", "fallback", boolStr(l.Fallback))
	return out
}

func removedLLMChanges(id string, l *engine.LLMCheck, eff Effect) []Change {
	path := "checks." + id + ".llm"
	var out []Change
	rem := func(field, label, before string) {
		out = append(out, change(path+"."+field, "checks",
			fmt.Sprintf("remove %s of check %s", label, quoteStr(id)),
			before, "", eff, false))
	}
	rem("prompt", "prompt", quoteStr(l.Prompt))
	rem("model", "model ref", quoteStr(l.Model))
	rem("max_input_bytes", "max input bytes", intStr(l.MaxInputBytes))
	rem("max_output_tokens", "max output tokens", intStr(int64(l.MaxOutputTokens)))
	rem("max_cost_micros", "max cost micros", intStr(l.MaxCostMicros))
	rem("timeout_seconds", "timeout seconds", intStr(int64(l.TimeoutSeconds)))
	rem("rate_limit.runs", "rate limit runs", intStr(int64(l.RateLimit.Runs)))
	rem("rate_limit.window_seconds", "rate limit window", intStr(int64(l.RateLimit.WindowSeconds)))
	rem("spend_cap.micros", "spend cap micros", intStr(l.SpendCap.Micros))
	rem("spend_cap.window_seconds", "spend cap window", intStr(int64(l.SpendCap.WindowSeconds)))
	rem("fallback", "fallback", boolStr(l.Fallback))
	return out
}

func compareOneCheck(base, next engine.Policy, id string, bc, nc engine.Check, ce map[engine.ChangeClass]Effect, newDest map[endpointDest]bool) []Change {
	var out []Change
	path := "checks." + id

	if bc.Mode != nc.Mode {
		out = append(out, change(path+".mode", "checks",
			fmt.Sprintf("change mode of check %s", quoteStr(id)),
			modeLabel(bc.Mode), modeLabel(nc.Mode), worstClassEffect(ce), false))
	} else if modeLabel(bc.Mode) != modeLabel(nc.Mode) {
		out = append(out, change(path+".mode", "checks",
			fmt.Sprintf("set mode of check %s", quoteStr(id)),
			modeLabel(bc.Mode), modeLabel(nc.Mode), EffectNeutral, false))
	}

	if bc.Weight != nc.Weight {
		eff := EffectNeutral
		for _, c := range changeClasses() {
			if engine.EffectiveWeight(bc, c) != engine.EffectiveWeight(nc, c) {
				eff = worstEffect(eff, ce[c])
			}
		}
		out = append(out, change(path+".weight", "checks",
			fmt.Sprintf("change weight of check %s", quoteStr(id)),
			intStr(int64(bc.Weight)), intStr(int64(nc.Weight)), eff, false))
	}

	// Class weights: compare raw presence and effective weight per class.
	rawCwChanged := false
	for _, class := range changeClasses() {
		vB, okB := bc.ClassWeights[class]
		vN, okN := nc.ClassWeights[class]
		if okB == okN && (!okB || vB == vN) {
			continue
		}
		rawCwChanged = true
		eff := EffectNeutral
		if engine.EffectiveWeight(bc, class) != engine.EffectiveWeight(nc, class) {
			eff = ce[class]
		}
		before := fmt.Sprintf("(absent: uses weight %d)", bc.Weight)
		if okB {
			before = intStr(int64(vB))
		}
		after := fmt.Sprintf("(absent: uses weight %d)", nc.Weight)
		if okN {
			after = intStr(int64(vN))
		}
		out = append(out, change(path+".class_weights."+string(class), "checks",
			fmt.Sprintf("change %s class weight of check %s", class, quoteStr(id)),
			before, after, eff, false))
	}
	// Report class_weights keys outside the three valid classes conservatively.
	extraCw := map[engine.ChangeClass]bool{}
	for k := range bc.ClassWeights {
		if !validClass(k) {
			extraCw[k] = true
		}
	}
	for k := range nc.ClassWeights {
		if !validClass(k) {
			extraCw[k] = true
		}
	}
	for k := range extraCw {
		vB, okB := bc.ClassWeights[k]
		vN, okN := nc.ClassWeights[k]
		if okB == okN && (!okB || vB == vN) {
			continue
		}
		out = append(out, change(path+".class_weights."+string(k), "checks",
			fmt.Sprintf("change unknown class weight %s of check %s", quoteStr(string(k)), quoteStr(id)),
			fmt.Sprintf("%t:%d", okB, vB), fmt.Sprintf("%t:%d", okN, vN), EffectLoosening, false))
	}
	if (bc.ClassWeights == nil) != (nc.ClassWeights == nil) && len(bc.ClassWeights) == 0 && len(nc.ClassWeights) == 0 && !rawCwChanged {
		out = append(out, change(path+".class_weights", "checks",
			fmt.Sprintf("set empty class_weights on check %s", quoteStr(id)),
			mapState(bc.ClassWeights == nil), mapState(nc.ClassWeights == nil), EffectNeutral, false))
	}

	kb, kn := kindNormalized(bc.Kind), kindNormalized(nc.Kind)
	if kb != kn {
		egress := false
		if kn == "llm" {
			if d, ok := checkDest(next, nc); ok && newDest[d] {
				egress = true
			}
		}
		out = append(out, change(path+".kind", "checks",
			fmt.Sprintf("change kind of check %s", quoteStr(id)),
			kb, kn, EffectLoosening, egress))
	} else if string(bc.Kind) != string(nc.Kind) {
		out = append(out, change(path+".kind", "checks",
			fmt.Sprintf("rewrite kind alias of check %s", quoteStr(id)),
			kindRawLabel(bc.Kind), kindRawLabel(nc.Kind), EffectNeutral, false))
	}

	out = append(out, compareCheckLLM(next, id, bc, nc, newDest)...)
	return out
}

func mapState(nilMap bool) string {
	if nilMap {
		return "null"
	}
	return "{}"
}

func compareCheckLLM(next engine.Policy, id string, bc, nc engine.Check, newDest map[endpointDest]bool) []Change {
	path := "checks." + id + ".llm"
	if bc.LLM == nil && nc.LLM == nil {
		return nil
	}
	if (bc.LLM == nil) != (nc.LLM == nil) {
		before, after := "null", "present"
		var out []Change
		if bc.LLM != nil {
			before, after = "present", "null"
		}
		out = append(out, change(path, "checks",
			fmt.Sprintf("change llm config of check %s", quoteStr(id)),
			before, after, EffectLoosening, false))
		if nc.LLM != nil {
			out = append(out, addedLLMChanges(id, nc.LLM, EffectLoosening)...)
		} else {
			out = append(out, removedLLMChanges(id, bc.LLM, EffectLoosening)...)
		}
		return out
	}
	b, n := bc.LLM, nc.LLM
	var out []Change
	add := func(field, summary, before, after string, eff Effect, egress bool) {
		out = append(out, change(path+"."+field, "checks",
			fmt.Sprintf("%s of check %s", summary, quoteStr(id)), before, after, eff, egress))
	}
	baseRequired := bc.Mode == engine.ModeRequired
	nextAdvisory := nc.Mode == engine.ModeAdvisory

	// Prompt edits on a check that stays advisory are neutral; model and
	// endpoint changes stay conservatively loosening even on advisory checks,
	// stricter than the #195 plan required.
	if b.Prompt != n.Prompt {
		eff := EffectLoosening
		if !baseRequired && nextAdvisory {
			// A prompt edit on a check that stays advisory is neutral.
			eff = EffectNeutral
		}
		add("prompt", "change prompt", quoteStr(b.Prompt), quoteStr(n.Prompt), eff, false)
	}
	if b.Model != n.Model {
		egress := false
		if d, ok := checkDest(next, nc); ok && newDest[d] {
			egress = true
		}
		add("model", "change model ref", quoteStr(b.Model), quoteStr(n.Model), EffectLoosening, egress)
	}

	// Limits that can change retry or fallback behaviour.
	if b.RateLimit.Runs != n.RateLimit.Runs {
		eff := effectOfInt(int64(b.RateLimit.Runs), int64(n.RateLimit.Runs), true)
		add("rate_limit.runs", "change rate limit runs",
			intStr(int64(b.RateLimit.Runs)), intStr(int64(n.RateLimit.Runs)), eff, false)
	}
	if b.RateLimit.WindowSeconds != n.RateLimit.WindowSeconds {
		// A shorter window allows more retries in the same time.
		eff := effectOfInt(b.RateLimit.WindowSeconds, n.RateLimit.WindowSeconds, false)
		add("rate_limit.window_seconds", "change rate limit window",
			intStr(b.RateLimit.WindowSeconds), intStr(n.RateLimit.WindowSeconds), eff, false)
	}
	if b.Fallback != n.Fallback {
		eff := EffectTightening
		if n.Fallback {
			eff = EffectLoosening
		}
		add("fallback", "change fallback",
			boolStr(b.Fallback), boolStr(n.Fallback), eff, false)
	}

	// Caps and timeouts already hold the PR when exceeded; changing them is
	// neutral for pass outcomes.
	neutralInt := func(field, label string, ob, nb int64) {
		if ob != nb {
			add(field, "change "+label, intStr(ob), intStr(nb), EffectNeutral, false)
		}
	}
	neutralInt("max_input_bytes", "max input bytes", b.MaxInputBytes, n.MaxInputBytes)
	neutralInt("max_output_tokens", "max output tokens", int64(b.MaxOutputTokens), int64(n.MaxOutputTokens))
	neutralInt("max_cost_micros", "max cost micros", b.MaxCostMicros, n.MaxCostMicros)
	neutralInt("timeout_seconds", "timeout seconds", int64(b.TimeoutSeconds), int64(n.TimeoutSeconds))
	neutralInt("spend_cap.micros", "spend cap micros", b.SpendCap.Micros, n.SpendCap.Micros)
	neutralInt("spend_cap.window_seconds", "spend cap window", b.SpendCap.WindowSeconds, n.SpendCap.WindowSeconds)

	return out
}

func compareThresholds(base, next engine.Policy) []Change {
	var out []Change
	ce := classEffects(base, next)
	seen := map[engine.ChangeClass]bool{}
	for _, class := range changeClasses() {
		seen[class] = true
		thB, okB := base.Thresholds[class]
		thN, okN := next.Thresholds[class]
		if !okB || !okN {
			if okB != okN {
				before, after := "(present)", "(missing)"
				if !okB {
					before, after = "(missing)", "(present)"
				}
				out = append(out, change("thresholds."+string(class), "weights",
					"change "+string(class)+" thresholds presence",
					before, after, EffectLoosening, false))
				continue
			}
		}
		if !okB && !okN {
			continue
		}
		eff := ce[class]
		if thB.Hold != thN.Hold {
			out = append(out, change("thresholds."+string(class)+".hold", "weights",
				fmt.Sprintf("change %s hold threshold", class),
				intStr(int64(thB.Hold)), intStr(int64(thN.Hold)), eff, false))
		}
		if thB.Pass != thN.Pass {
			out = append(out, change("thresholds."+string(class)+".pass", "weights",
				fmt.Sprintf("change %s pass threshold", class),
				intStr(int64(thB.Pass)), intStr(int64(thN.Pass)), eff, false))
		}
	}
	extra := map[engine.ChangeClass]bool{}
	for k := range base.Thresholds {
		if !seen[k] {
			extra[k] = true
		}
	}
	for k := range next.Thresholds {
		if !seen[k] {
			extra[k] = true
		}
	}
	for k := range extra {
		thB, okB := base.Thresholds[k]
		thN, okN := next.Thresholds[k]
		if okB == okN && (!okB || thB == thN) {
			continue
		}
		out = append(out, change("thresholds."+string(k), "weights",
			fmt.Sprintf("change unknown %s thresholds", quoteStr(string(k))),
			fmt.Sprintf("%t:%d/%d", okB, thB.Hold, thB.Pass),
			fmt.Sprintf("%t:%d/%d", okN, thN.Hold, thN.Pass),
			EffectLoosening, false))
	}
	return out
}

func endpointSummary(e engine.ModelEndpoint) string {
	return fmt.Sprintf("provider=%s model=%s base_url=%s key_name=%s",
		quoteStr(e.Provider), quoteStr(e.Model), quoteStr(e.BaseURL), quoteStr(e.KeyName))
}

func compareModels(base, next engine.Policy) []Change {
	var out []Change
	newDest := newDestinations(base, next)
	refs := map[string]bool{}
	for r := range base.Models {
		refs[r] = true
	}
	for r := range next.Models {
		refs[r] = true
	}
	sortedRefs := make([]string, 0, len(refs))
	for r := range refs {
		sortedRefs = append(sortedRefs, r)
	}
	sort.Strings(sortedRefs)

	for _, ref := range sortedRefs {
		bep, okB := base.Models[ref]
		nep, okN := next.Models[ref]
		path := "models." + ref
		switch {
		case okB && !okN:
			eff := EffectNeutral
			if checkRefUsed(base, ref) {
				eff = EffectLoosening
			}
			out = append(out, change(path, "models",
				fmt.Sprintf("remove model endpoint %s", quoteStr(ref)),
				endpointSummary(bep), "", eff, false))
		case !okB && okN:
			eff := EffectNeutral
			egress := false
			if checkRefUsed(next, ref) {
				d := destOfEndpoint(nep)
				if newDest[d] {
					eff = EffectLoosening
					egress = true
				}
			}
			out = append(out, change(path, "models",
				fmt.Sprintf("add model endpoint %s", quoteStr(ref)),
				"", endpointSummary(nep), eff, egress))
		case okB && okN:
			usedBase := checkRefUsed(base, ref)
			usedNext := checkRefUsed(next, ref)
			reqBase := requiredCheckRefUsedBase(base, ref)
			destNew := usedNext && newDest[destOfEndpoint(nep)]
			addField := func(field, summary, before, after string, eff Effect, egress bool) {
				out = append(out, change(path+"."+field, "models",
					fmt.Sprintf("%s of model endpoint %s", summary, quoteStr(ref)),
					before, after, eff, egress))
			}
			destField := func(field, label, before, after string) {
				if before == after {
					return
				}
				eff := EffectNeutral
				egress := false
				if destNew {
					eff = EffectLoosening
					egress = true
				} else if usedNext || reqBase {
					eff = EffectLoosening
				}
				addField(field, "change "+label, quoteStr(before), quoteStr(after), eff, egress)
			}
			destField("provider", "provider", bep.Provider, nep.Provider)
			destField("base_url", "base URL", bep.BaseURL, nep.BaseURL)
			destField("key_name", "key name", bep.KeyName, nep.KeyName)

			modelEff := EffectNeutral
			if usedNext || reqBase {
				modelEff = EffectLoosening
			}
			if bep.Model != nep.Model {
				addField("model", "change model id", quoteStr(bep.Model), quoteStr(nep.Model), modelEff, false)
			}
			// Prices and endpoint token limits are neutral: exceeding them
			// already fails or holds the check.
			neutral := func(field, label, before, after string) {
				if before == after {
					return
				}
				addField(field, "change "+label, before, after, EffectNeutral, false)
			}
			neutral("price.input_micros_per_mtok", "input price",
				intStr(bep.Price.InputMicrosPerMTok), intStr(nep.Price.InputMicrosPerMTok))
			neutral("price.output_micros_per_mtok", "output price",
				intStr(bep.Price.OutputMicrosPerMTok), intStr(nep.Price.OutputMicrosPerMTok))
			neutral("limits.context_tokens", "context token limit",
				intStr(bep.Limits.ContextTokens), intStr(nep.Limits.ContextTokens))
			neutral("limits.max_output_tokens", "output token limit",
				intStr(bep.Limits.MaxOutputTokens), intStr(nep.Limits.MaxOutputTokens))

			capEff := EffectNeutral
			if usedNext || usedBase || reqBase {
				capEff = EffectLoosening
			}
			capChanged := func(field, label, before, after string) {
				if before == after {
					return
				}
				addField(field, "change capability "+label, before, after, capEff, false)
			}
			capChanged("capability.v", "version",
				intStr(int64(bep.Capability.V)), intStr(int64(nep.Capability.V)))
			capChanged("capability.structured_output_tier", "structured output tier",
				intStr(int64(bep.Capability.StructuredOutputTier)), intStr(int64(nep.Capability.StructuredOutputTier)))
			capChanged("capability.reasoning_output.think_tags", "think tags",
				boolStr(bep.Capability.ReasoningOutput.ThinkTags), boolStr(nep.Capability.ReasoningOutput.ThinkTags))
			capChanged("capability.reasoning_output.reasoning_content", "reasoning content",
				boolStr(bep.Capability.ReasoningOutput.ReasoningContent), boolStr(nep.Capability.ReasoningOutput.ReasoningContent))
			capChanged("capability.refusals", "refusals",
				quoteStr(bep.Capability.Refusals), quoteStr(nep.Capability.Refusals))
		}
	}
	return out
}

func signerEffect(a0 []string, q0 int, a1 []string, q1 int) Effect {
	set0, set1 := map[string]bool{}, map[string]bool{}
	for _, a := range a0 {
		set0[a] = true
	}
	for _, a := range a1 {
		set1[a] = true
	}
	added, removed := 0, 0
	for p := range set1 {
		if !set0[p] {
			added++
		}
	}
	for p := range set0 {
		if !set1[p] {
			removed++
		}
	}
	// Fewer old signers can meet the new rule than the old one -> loosening.
	minOldNew := q1 - added
	if minOldNew < 0 {
		minOldNew = 0
	}
	if minOldNew < q0 {
		return EffectLoosening
	}
	// Some group of old approvers no longer satisfies the new rule.
	minNewOld := q0 - removed
	if minNewOld < 0 {
		minNewOld = 0
	}
	if minNewOld < q1 {
		return EffectTightening
	}
	return EffectNeutral
}

func compareRelease(base, next engine.Policy) []Change {
	var out []Change
	b, n := base.Release, next.Release

	if b.AllowInitiators != n.AllowInitiators {
		eff := EffectTightening
		if n.AllowInitiators {
			eff = EffectLoosening
		}
		out = append(out, change("release.allow_initiators", "release",
			"change allow_initiators", boolStr(b.AllowInitiators), boolStr(n.AllowInitiators), eff, false))
	}
	if b.AllowSyncedPasskeys != n.AllowSyncedPasskeys {
		eff := EffectTightening
		if n.AllowSyncedPasskeys {
			eff = EffectLoosening
		}
		out = append(out, change("release.allow_synced_passkeys", "release",
			"change allow_synced_passkeys",
			boolStr(b.AllowSyncedPasskeys), boolStr(n.AllowSyncedPasskeys), eff, false))
	}

	approversChanged := !slices.Equal(b.Approvers, n.Approvers)
	requiredChanged := b.Required != n.Required
	if approversChanged || requiredChanged {
		eff := signerEffect(b.Approvers, b.Required, n.Approvers, n.Required)
		if approversChanged {
			bSet, nSet := map[string]bool{}, map[string]bool{}
			for _, a := range b.Approvers {
				bSet[a] = true
			}
			for _, a := range n.Approvers {
				nSet[a] = true
			}
			sameSet := len(bSet) == len(nSet)
			if sameSet {
				for p := range bSet {
					if !nSet[p] {
						sameSet = false
						break
					}
				}
			}
			if sameSet {
				out = append(out, change("release.approvers", "release",
					"reorder approvers", listStr(b.Approvers), listStr(n.Approvers), EffectNeutral, false))
			} else {
				out = append(out, change("release.approvers", "release",
					"change release approvers", listStr(b.Approvers), listStr(n.Approvers), eff, false))
			}
		}
		if requiredChanged {
			out = append(out, change("release.required", "release",
				"change required release approvers",
				intStr(int64(b.Required)), intStr(int64(n.Required)), eff, false))
		}
	}

	aChanged := !slices.Equal(b.AAGUIDs, n.AAGUIDs)
	if aChanged || (b.AAGUIDs == nil) != (n.AAGUIDs == nil) {
		bSet, nSet := map[string]bool{}, map[string]bool{}
		for _, a := range b.AAGUIDs {
			bSet[a] = true
		}
		for _, a := range n.AAGUIDs {
			nSet[a] = true
		}
		added, removed := false, false
		for a := range nSet {
			if !bSet[a] {
				added = true
			}
		}
		for a := range bSet {
			if !nSet[a] {
				removed = true
			}
		}
		eff := EffectNeutral
		summary := "reorder AAGUID allowlist"
		if len(bSet) == 0 && len(nSet) == 0 {
			summary = "change empty AAGUID allowlist representation"
		}
		switch {
		case len(bSet) == 0 && len(nSet) > 0:
			eff = EffectTightening
			summary = "restrict AAGUID allowlist"
		case len(bSet) > 0 && len(nSet) == 0:
			eff = EffectLoosening
			summary = "clear AAGUID allowlist"
		case added:
			eff = EffectLoosening
			summary = "add AAGUIDs to allowlist"
		case removed:
			eff = EffectTightening
			summary = "remove AAGUIDs from allowlist"
		default:
			// null vs [] or reorder: neutral.
			eff = EffectNeutral
		}
		// ValidatePolicy allows duplicates; membership is unchanged by
		// duplicate-only edits, which are neutral.
		out = append(out, change("release.aaguids", "release", summary,
			listStr(b.AAGUIDs), listStr(n.AAGUIDs), eff, false))
	}

	// Effective TTL uses the 3600 default when omitted or zero. A longer
	// effective TTL gives more time to collect signatures: loosening.
	effOld, effNew := engine.Policy{Release: b}.ReleaseRequestTTL(), engine.Policy{Release: n}.ReleaseRequestTTL()
	ttlEff := EffectNeutral
	if effOld != effNew {
		ttlEff = effectOfInt(effOld, effNew, true)
	}
	if b.RequestTTLSeconds != n.RequestTTLSeconds || effOld != effNew {
		out = append(out, change("release.request_ttl_seconds", "release",
			fmt.Sprintf("change release request TTL (effective %ds to %ds)", effOld, effNew),
			ttlRaw(b.RequestTTLSeconds), ttlRaw(n.RequestTTLSeconds), ttlEff, false))
	}
	// Unset means one person can deny. Needing more people to deny makes
	// stopping a pull request harder: loosening.
	denyOld, denyNew := engine.Policy{Release: b}.DeniesNeeded(), engine.Policy{Release: n}.DeniesNeeded()
	if b.DeniesRequired != n.DeniesRequired {
		out = append(out, change("release.denies_required", "release",
			fmt.Sprintf("change denies needed to stop a pull request (%d to %d)", denyOld, denyNew),
			deniesRaw(b.DeniesRequired), deniesRaw(n.DeniesRequired), effectOfInt(int64(denyOld), int64(denyNew), true), false))
	}
	return out
}

func deniesRaw(n int) string {
	if n == 0 {
		return "omitted (default 1)"
	}
	return intStr(int64(n))
}

func ttlRaw(n int64) string {
	if n == 0 {
		return "0 (omitted/default 3600)"
	}
	return intStr(n)
}

func optIntStr(v *int) string {
	if v == nil {
		return "omitted"
	}
	return intStr(int64(*v))
}

func govAdmins(g *engine.Governance) []string {
	if g == nil {
		return nil
	}
	return g.Admins
}

func effectiveAdminQuorum(g *engine.Governance) int {
	if g == nil {
		return 0
	}
	if g.AdminQuorum != nil && *g.AdminQuorum > 0 {
		return *g.AdminQuorum
	}
	return len(g.Admins)
}

func compareGovernance(base, next engine.Policy) []Change {
	var out []Change
	bg, ng := base.Governance, next.Governance
	if (bg == nil) != (ng == nil) {
		before, after := "omitted", "present"
		if bg != nil {
			before, after = "present", "omitted"
		}
		out = append(out, change("governance", "governance",
			"change governance block presence", before, after, EffectNeutral, false))
	}

	explicitB := bg != nil && len(bg.Admins) > 0
	explicitN := ng != nil && len(ng.Admins) > 0
	adminsB, adminsN := govAdmins(bg), govAdmins(ng)
	q0, q1 := effectiveAdminQuorum(bg), effectiveAdminQuorum(ng)
	adminEff := EffectNeutral
	switch {
	case explicitB && explicitN:
		adminEff = signerEffect(adminsB, q0, adminsN, q1)
	case explicitB != explicitN:
		// The policy alone cannot resolve the role-derived admin set.
		adminEff = EffectLoosening
	}

	if !slices.Equal(adminsB, adminsN) || explicitB != explicitN {
		bSet, nSet := map[string]bool{}, map[string]bool{}
		for _, a := range adminsB {
			bSet[a] = true
		}
		for _, a := range adminsN {
			nSet[a] = true
		}
		sameSet := len(bSet) == len(nSet)
		if sameSet {
			for p := range bSet {
				if !nSet[p] {
					sameSet = false
					break
				}
			}
		}
		if explicitB && explicitN && sameSet {
			out = append(out, change("governance.admins", "governance",
				"reorder governance admins", listStr(adminsB), listStr(adminsN), EffectNeutral, false))
		} else {
			out = append(out, change("governance.admins", "governance",
				"change governance admins", listStr(adminsB), listStr(adminsN), adminEff, false))
		}
	}

	quorumB := "(omitted)"
	quorumN := "(omitted)"
	if bg != nil && bg.AdminQuorum != nil {
		quorumB = intStr(int64(*bg.AdminQuorum))
	}
	if ng != nil && ng.AdminQuorum != nil {
		quorumN = intStr(int64(*ng.AdminQuorum))
	}
	if quorumB != quorumN {
		eff := EffectNeutral
		switch {
		case explicitB && explicitN:
			eff = adminEff
		case explicitB != explicitN:
			eff = EffectLoosening
		default:
			// Both role-derived: nil/0 both mean all admins.
			eff = EffectNeutral
		}
		out = append(out, change("governance.admin_quorum", "governance",
			fmt.Sprintf("change admin quorum (effective %d to %d)", q0, q1),
			optIntStr(func() *int {
				if bg == nil {
					return nil
				}
				return bg.AdminQuorum
			}()), optIntStr(func() *int {
				if ng == nil {
					return nil
				}
				return ng.AdminQuorum
			}()), eff, false))
	}

	enrollOld, enrollNew := base.EnrollmentDelay(), next.EnrollmentDelay()
	enrollRawOld, enrollRawNew := "(omitted)", "(omitted)"
	if bg != nil && bg.EnrollmentDelaySeconds != nil {
		enrollRawOld = intStr(int64(*bg.EnrollmentDelaySeconds))
	}
	if ng != nil && ng.EnrollmentDelaySeconds != nil {
		enrollRawNew = intStr(int64(*ng.EnrollmentDelaySeconds))
	}
	if enrollRawOld != enrollRawNew || enrollOld != enrollNew {
		eff := effectOfInt(enrollOld, enrollNew, false)
		out = append(out, change("governance.enrollment_delay_seconds", "governance",
			fmt.Sprintf("change enrollment delay (effective %ds to %ds)", enrollOld, enrollNew),
			enrollRawOld, enrollRawNew, eff, false))
	}

	changeOld, changeNew := base.ChangeDelay(), next.ChangeDelay()
	changeRawOld, changeRawNew := "(omitted)", "(omitted)"
	if bg != nil && bg.ChangeDelaySeconds != nil {
		changeRawOld = intStr(int64(*bg.ChangeDelaySeconds))
	}
	if ng != nil && ng.ChangeDelaySeconds != nil {
		changeRawNew = intStr(int64(*ng.ChangeDelaySeconds))
	}
	if changeRawOld != changeRawNew || changeOld != changeNew {
		eff := effectOfInt(changeOld, changeNew, false)
		out = append(out, change("governance.change_delay_seconds", "governance",
			fmt.Sprintf("change change delay (effective %ds to %ds)", changeOld, changeNew),
			changeRawOld, changeRawNew, eff, false))
	}

	roundsOld, roundsNew := base.AddRounds(), next.AddRounds()
	roundsRawOld, roundsRawNew := "(omitted)", "(omitted)"
	if bg != nil && bg.PersonAddRounds != nil {
		roundsRawOld = intStr(int64(*bg.PersonAddRounds))
	}
	if ng != nil && ng.PersonAddRounds != nil {
		roundsRawNew = intStr(int64(*ng.PersonAddRounds))
	}
	if roundsRawOld != roundsRawNew || roundsOld != roundsNew {
		eff := EffectNeutral
		switch {
		case roundsNew > roundsOld:
			eff = EffectTightening
		case roundsNew < roundsOld:
			eff = EffectLoosening
		}
		out = append(out, change("governance.person_add_rounds", "governance",
			fmt.Sprintf("change approval rounds to add someone (effective %d to %d)", roundsOld, roundsNew),
			roundsRawOld, roundsRawNew, eff, false))
	}
	return out
}

func compareRepos(base, next engine.Policy) []Change {
	var out []Change
	if slices.Equal(base.Repos, next.Repos) {
		return nil
	}
	bMap, nMap := map[string]string{}, map[string]string{}
	for _, r := range base.Repos {
		bMap[strings.ToLower(r)] = r
	}
	for _, r := range next.Repos {
		nMap[strings.ToLower(r)] = r
	}
	keys := map[string]bool{}
	for k := range bMap {
		keys[k] = true
	}
	for k := range nMap {
		keys[k] = true
	}
	sorted := make([]string, 0, len(keys))
	for k := range keys {
		sorted = append(sorted, k)
	}
	sort.Strings(sorted)
	membershipChanged := false
	caseChanged := false
	for _, k := range sorted {
		bo, okB := bMap[k]
		no, okN := nMap[k]
		switch {
		case okB && !okN:
			membershipChanged = true
			out = append(out, change("repos", "repos",
				fmt.Sprintf("remove gated repo %s", quoteStr(bo)),
				quoteStr(bo), "", EffectLoosening, false))
		case !okB && okN:
			membershipChanged = true
			out = append(out, change("repos", "repos",
				fmt.Sprintf("add gated repo %s", quoteStr(no)),
				"", quoteStr(no), EffectTightening, false))
		case okB && okN && bo != no:
			caseChanged = true
			out = append(out, change("repos", "repos",
				fmt.Sprintf("change repo letter case %s", quoteStr(bo)),
				quoteStr(bo), quoteStr(no), EffectNeutral, false))
		}
	}
	if !membershipChanged && !caseChanged {
		out = append(out, change("repos", "repos", "reorder gated repos",
			listStr(base.Repos), listStr(next.Repos), EffectNeutral, false))
	}
	return out
}

type classPair struct {
	c0 engine.ChangeClass
	c1 engine.ChangeClass
}

func maxClass(a, b engine.ChangeClass) engine.ChangeClass {
	if classRank(a) >= classRank(b) {
		return a
	}
	return b
}

func classPairEffect(base, next engine.Policy, c0, c1 engine.ChangeClass) Effect {
	if c0 == c1 {
		return EffectNeutral
	}
	if classRank(c1) < classRank(c0) {
		return EffectLoosening
	}
	if looserThan(base, c0, next, c1, anyCheckMissing(base, next)) != triFalse {
		return EffectLoosening
	}
	return EffectTightening
}

func compareClassPaths(base, next engine.Policy) []Change {
	var out []Change
	analysis := analyzeClassPaths(base, next)
	baseListed := listedClassPaths(base)
	nextListed := listedClassPaths(next)
	prefixes := map[string]bool{}
	for prefix := range baseListed {
		prefixes[prefix] = true
	}
	for prefix := range nextListed {
		prefixes[prefix] = true
	}
	sortedPrefixes := make([]string, 0, len(prefixes))
	for p := range prefixes {
		sortedPrefixes = append(sortedPrefixes, p)
	}
	sort.Strings(sortedPrefixes)

	represented := map[classPair]bool{}
	for _, prefix := range sortedPrefixes {
		c0, c1 := analysis.prefixClasses(prefix)
		if c0 == c1 {
			listedB := baseListed[prefix]
			listedN := nextListed[prefix]
			if listedB != listedN {
				summary := fmt.Sprintf("remove %s from class_paths (still %s)", quoteStr(prefix), c1)
				if listedN {
					summary = fmt.Sprintf("add %s to class_paths (already %s)", quoteStr(prefix), c1)
				}
				out = append(out, change("class_paths", "class_paths", summary,
					string(c0), string(c1), EffectNeutral, false))
			}
			continue
		}
		represented[classPair{c0: c0, c1: c1}] = true
		out = append(out, change("class_paths", "class_paths",
			fmt.Sprintf("move %s from %s to %s", quoteStr(prefix), c0, c1),
			string(c0), string(c1), classPairEffect(base, next, c0, c1), false))
	}
	// Multi-file PRs (and generic descendants of listed prefixes) can take
	// class transitions no single listed prefix shows. Report each unrepresented
	// transition so a looser combined class is never missed.
	for _, pair := range analysis.transitions() {
		if pair.c0 == pair.c1 || represented[pair] {
			continue
		}
		out = append(out, change("class_paths", "class_paths",
			fmt.Sprintf("class transition from %s to %s", pair.c0, pair.c1),
			string(pair.c0), string(pair.c1),
			classPairEffect(base, next, pair.c0, pair.c1), false))
	}

	// Report order-only or unknown-class differences.
	classKeys := map[engine.ChangeClass]bool{
		engine.ClassSensitive:  true,
		engine.ClassPrivileged: true,
	}
	extraKeys := map[engine.ChangeClass]bool{}
	for c := range base.ClassPaths {
		if !classKeys[c] {
			extraKeys[c] = true
		}
	}
	for c := range next.ClassPaths {
		if !classKeys[c] {
			extraKeys[c] = true
		}
	}
	for _, class := range []engine.ChangeClass{engine.ClassSensitive, engine.ClassPrivileged} {
		bList, nList := base.ClassPaths[class], next.ClassPaths[class]
		if slices.Equal(bList, nList) {
			continue
		}
		bSet, nSet := map[string]bool{}, map[string]bool{}
		for _, p := range bList {
			bSet[p] = true
		}
		for _, p := range nList {
			nSet[p] = true
		}
		if len(bSet) == len(nSet) {
			same := true
			for p := range bSet {
				if !nSet[p] {
					same = false
					break
				}
			}
			if same {
				out = append(out, change("class_paths."+string(class), "class_paths",
					fmt.Sprintf("reorder %s class paths", class),
					listStr(bList), listStr(nList), EffectNeutral, false))
			}
		}
	}
	for class := range extraKeys {
		bList, nList := base.ClassPaths[class], next.ClassPaths[class]
		if slices.Equal(bList, nList) {
			continue
		}
		out = append(out, change("class_paths."+string(class), "class_paths",
			fmt.Sprintf("change unknown class_paths %s", quoteStr(string(class))),
			listStr(bList), listStr(nList), EffectLoosening, false))
	}
	return out
}
