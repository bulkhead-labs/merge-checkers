package policydiff

import (
	"reflect"
	"sort"
	"strconv"
	"strings"

	"github.com/bulkhead-labs/merge-checkers/internal/engine"
)

// knownTemplateSet is the set of leaf field templates Compare has an explicit
// rule for. Any other field difference is unexplained and fails closed as a
// loosening record. A reflection test keeps this set in sync with
// engine.Policy. It is a function, not package state, so the package stays
// pure and deterministic.
func knownTemplateSet() map[string]bool {
	return map[string]bool{
		"checks.*.id":                                            true,
		"checks.*.mode":                                          true,
		"checks.*.weight":                                        true,
		"checks.*.class_weights":                                 true,
		"checks.*.kind":                                          true,
		"checks.*.rule":                                          true,
		"checks.*.rule.type":                                     true,
		"checks.*.rule.classes":                                  true,
		"checks.*.llm":                                           true,
		"checks.*.llm.prompt":                                    true,
		"checks.*.llm.model":                                     true,
		"checks.*.llm.max_input_bytes":                           true,
		"checks.*.llm.max_output_tokens":                         true,
		"checks.*.llm.max_cost_micros":                           true,
		"checks.*.llm.timeout_seconds":                           true,
		"checks.*.llm.rate_limit.runs":                           true,
		"checks.*.llm.rate_limit.window_seconds":                 true,
		"checks.*.llm.spend_cap.micros":                          true,
		"checks.*.llm.spend_cap.window_seconds":                  true,
		"checks.*.llm.fallback":                                  true,
		"thresholds.*.hold":                                      true,
		"thresholds.*.pass":                                      true,
		"release.required":                                       true,
		"release.approvers":                                      true,
		"release.allow_initiators":                               true,
		"release.allow_synced_passkeys":                          true,
		"release.aaguids":                                        true,
		"release.denies_required":                                true,
		"release.request_ttl_seconds":                            true,
		"class_paths":                                            true,
		"repos":                                                  true,
		"governance":                                             true,
		"governance.admins":                                      true,
		"governance.admin_quorum":                                true,
		"governance.enrollment_delay_seconds":                    true,
		"governance.change_delay_seconds":                        true,
		"governance.person_add_rounds":                           true,
		"models.*.provider":                                      true,
		"models.*.model":                                         true,
		"models.*.base_url":                                      true,
		"models.*.key_name":                                      true,
		"models.*.price.input_micros_per_mtok":                   true,
		"models.*.price.output_micros_per_mtok":                  true,
		"models.*.limits.context_tokens":                         true,
		"models.*.limits.max_output_tokens":                      true,
		"models.*.capability.v":                                  true,
		"models.*.capability.structured_output_tier":             true,
		"models.*.capability.reasoning_output.think_tags":        true,
		"models.*.capability.reasoning_output.reasoning_content": true,
		"models.*.capability.refusals":                           true,
	}
}

func registeredTemplateSet() map[string]bool {
	return knownTemplateSet()
}

type rawLeaf struct {
	path     string
	template string
	raw      string
}

func jsonFieldName(f reflect.StructField) (string, bool) {
	tag := f.Tag.Get("json")
	if tag == "-" {
		return "", false
	}
	name, _, _ := strings.Cut(tag, ",")
	if name == "" {
		name = f.Name
	}
	if f.PkgPath != "" {
		return "", false
	}
	return name, true
}

func joinPath(prefix, name string) string {
	if prefix == "" {
		return name
	}
	return prefix + "." + name
}

func joinTpl(prefix, name string) string {
	if prefix == "" {
		return name
	}
	return prefix + "." + name
}

// policyTemplates returns every leaf field template of engine.Policy.
func policyTemplates() []string {
	return templatesForType(reflect.TypeOf(engine.Policy{}), "")
}

// templatesForType returns every leaf field template for a policy-shaped type
// (or a planned shape used by tests). rootTpl is the template prefix for the
// root value; it is empty for engine.Policy and "checks.*" for one check.
func templatesForType(root reflect.Type, rootTpl string) []string {
	seen := map[string]bool{}
	var walkType func(t reflect.Type, tpl string)
	walkType = func(t reflect.Type, tpl string) {
		for t.Kind() == reflect.Pointer {
			seen[tpl] = true
			t = t.Elem()
		}
		switch t.Kind() {
		case reflect.Struct:
			for i := 0; i < t.NumField(); i++ {
				f := t.Field(i)
				name, ok := jsonFieldName(f)
				if !ok {
					continue
				}
				walkType(f.Type, joinTpl(tpl, name))
			}
		case reflect.Slice, reflect.Array:
			elem := t.Elem()
			for elem.Kind() == reflect.Pointer {
				elem = elem.Elem()
			}
			if elem.Kind() == reflect.Struct {
				walkType(t.Elem(), tpl+".*")
			} else {
				seen[tpl] = true
			}
		case reflect.Map:
			elem := t.Elem()
			for elem.Kind() == reflect.Pointer {
				elem = elem.Elem()
			}
			if elem.Kind() == reflect.Struct {
				walkType(t.Elem(), tpl+".*")
			} else {
				seen[tpl] = true
			}
		default:
			seen[tpl] = true
		}
	}
	walkType(root, rootTpl)
	out := make([]string, 0, len(seen))
	for t := range seen {
		out = append(out, t)
	}
	sort.Strings(out)
	return out
}

func structStringField(v reflect.Value, jsonName string) (string, bool) {
	for v.Kind() == reflect.Pointer || v.Kind() == reflect.Interface {
		if v.IsNil() {
			return "", false
		}
		v = v.Elem()
	}
	if v.Kind() != reflect.Struct {
		return "", false
	}
	t := v.Type()
	for i := 0; i < t.NumField(); i++ {
		f := t.Field(i)
		name, ok := jsonFieldName(f)
		if !ok {
			continue
		}
		if name != jsonName && f.Name != jsonName {
			continue
		}
		fv := v.Field(i)
		if fv.Kind() == reflect.String {
			return fv.String(), true
		}
	}
	return "", false
}

// walkLeaves flattens a policy into raw leaf values keyed by concrete path and
// field template. It is used only to catch differences in fields that have no
// explicit rule.
func walkLeaves(p engine.Policy) map[string]rawLeaf {
	out := map[string]rawLeaf{}
	var walk func(v reflect.Value, path, tpl string)
	emit := func(path, tpl, raw string) {
		out[path] = rawLeaf{path: path, template: tpl, raw: raw}
	}
	walk = func(v reflect.Value, path, tpl string) {
		if !v.IsValid() {
			return
		}
		for v.Kind() == reflect.Interface {
			if v.IsNil() {
				emit(path, tpl, "null")
				return
			}
			v = v.Elem()
		}
		for v.Kind() == reflect.Pointer {
			if v.IsNil() {
				emit(path, tpl, "null")
				return
			}
			emit(path, tpl, "set")
			v = v.Elem()
		}
		switch v.Kind() {
		case reflect.Struct:
			t := v.Type()
			for i := 0; i < t.NumField(); i++ {
				f := t.Field(i)
				name, ok := jsonFieldName(f)
				if !ok {
					continue
				}
				walk(v.Field(i), joinPath(path, name), joinTpl(tpl, name))
			}
		case reflect.Slice, reflect.Array:
			elem := v.Type().Elem()
			for elem.Kind() == reflect.Pointer || elem.Kind() == reflect.Interface {
				elem = elem.Elem()
			}
			if elem.Kind() == reflect.Struct {
				if v.IsNil() {
					return
				}
				used := map[string]bool{}
				for i := 0; i < v.Len(); i++ {
					key := strconv.Itoa(i)
					// Slices of identified records (checks) are keyed by id,
					// so swapping values between checks and reordering them
					// is still reported as an unknown-field difference.
					if id, ok := structStringField(v.Index(i), "id"); ok && id != "" {
						candidate := quoteStr(id)
						if !used[candidate] {
							key = candidate
						}
					}
					if used[key] {
						key = key + "[" + strconv.Itoa(i) + "]"
					}
					used[key] = true
					walk(v.Index(i), path+"["+key+"]", tpl+".*")
				}
			} else {
				emit(path, tpl, encodeListValue(v))
			}
		case reflect.Map:
			elem := v.Type().Elem()
			for elem.Kind() == reflect.Pointer || elem.Kind() == reflect.Interface {
				elem = elem.Elem()
			}
			if elem.Kind() == reflect.Struct {
				if v.IsNil() {
					return
				}
				keys := v.MapKeys()
				sort.Slice(keys, func(i, j int) bool {
					return keyString(keys[i]) < keyString(keys[j])
				})
				for _, k := range keys {
					walk(v.MapIndex(k), path+"."+keyString(k), tpl+".*")
				}
			} else {
				emit(path, tpl, encodeMapValue(v))
			}
		default:
			emit(path, tpl, encodeScalarValue(v))
		}
	}
	walk(reflect.ValueOf(p), "", "")
	return out
}

func keyString(k reflect.Value) string {
	if k.Kind() == reflect.String {
		return quoteStr(k.String())
	}
	return k.String()
}

func encodeScalarValue(v reflect.Value) string {
	switch v.Kind() {
	case reflect.String:
		return quoteStr(v.String())
	case reflect.Bool:
		return strconv.FormatBool(v.Bool())
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		return strconv.FormatInt(v.Int(), 10)
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		return strconv.FormatUint(v.Uint(), 10)
	default:
		return v.String()
	}
}

func encodeAnyValue(v reflect.Value) string {
	if !v.IsValid() {
		return "null"
	}
	for v.Kind() == reflect.Interface || v.Kind() == reflect.Pointer {
		if v.IsNil() {
			return "null"
		}
		v = v.Elem()
	}
	switch v.Kind() {
	case reflect.Slice, reflect.Array:
		if v.Kind() == reflect.Slice && v.IsNil() {
			return "null"
		}
		parts := make([]string, 0, v.Len())
		for i := 0; i < v.Len(); i++ {
			parts = append(parts, encodeAnyValue(v.Index(i)))
		}
		return "[" + strings.Join(parts, ",") + "]"
	case reflect.Map:
		if v.IsNil() {
			return "null"
		}
		keys := v.MapKeys()
		sort.Slice(keys, func(i, j int) bool {
			return keyString(keys[i]) < keyString(keys[j])
		})
		parts := make([]string, 0, len(keys))
		for _, k := range keys {
			parts = append(parts, keyString(k)+":"+encodeAnyValue(v.MapIndex(k)))
		}
		return "{" + strings.Join(parts, ",") + "}"
	default:
		return encodeScalarValue(v)
	}
}

func encodeListValue(v reflect.Value) string {
	return encodeAnyValue(v)
}

func encodeMapValue(v reflect.Value) string {
	return encodeAnyValue(v)
}

// compareUnknownFields compares fields without an explicit rule and fails
// closed: any difference becomes a loosening change.
func compareUnknownFields(base, next engine.Policy) []Change {
	return compareUnknownFieldsWith(base, next, registeredTemplateSet())
}

func compareUnknownFieldsWith(base, next engine.Policy, known map[string]bool) []Change {
	bl := walkLeaves(base)
	nl := walkLeaves(next)
	paths := map[string]bool{}
	for p, leaf := range bl {
		if !known[leaf.template] {
			paths[p] = true
		}
	}
	for p, leaf := range nl {
		if !known[leaf.template] {
			paths[p] = true
		}
	}
	sorted := make([]string, 0, len(paths))
	for p := range paths {
		sorted = append(sorted, p)
	}
	sort.Strings(sorted)
	var out []Change
	for _, p := range sorted {
		bLeaf, okB := bl[p]
		nLeaf, okN := nl[p]
		if okB && okN && bLeaf.raw == nLeaf.raw {
			continue
		}
		before, after := "(absent)", "(absent)"
		if okB {
			before = bLeaf.raw
		}
		if okN {
			after = nLeaf.raw
		}
		out = append(out, change(p, "unknown",
			"unrecognised policy field change: "+p,
			before, after, EffectLoosening, false))
	}
	return out
}
