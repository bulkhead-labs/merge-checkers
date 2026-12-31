package api

import (
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// s455StatusSchemas are the six response schemas whose `status` field has to
// describe every one of its enum values.
var s455StatusSchemas = []string{
	"DecisionSummary", "Decision", "ReleaseRequest", "Proposal", "ProposalSummary", "CredentialSummary",
}

// s455AllowedStatusFilters are the only operations that may carry a status
// query-parameter enum, one each: the two existing list filters. They filter
// lists and are not one of the six status fields.
var s455AllowedStatusFilters = map[string]bool{
	"paths./prs.get":       true,
	"paths./proposals.get": true,
}

// s455Bullet matches one description item: a list line that starts with a
// backticked value, a colon and non-empty text. Mentions in prose or inside
// another word never match.
var s455Bullet = regexp.MustCompile("^\\s*-\\s+`([A-Za-z0-9_]+)`:\\s+(\\S.*)$")

type s455StatusField struct {
	name        string
	path        string
	enum        []string
	description string
}

func s455StringList(v any) ([]string, bool) {
	list, ok := v.([]any)
	if !ok {
		return nil, false
	}
	out := make([]string, 0, len(list))
	for _, item := range list {
		s, ok := item.(string)
		if !ok {
			return nil, false
		}
		out = append(out, s)
	}
	return out, true
}

func s455ParseBullets(desc string) (map[string]string, []string) {
	bullets := map[string]string{}
	var errs []string
	current := ""
	for _, raw := range strings.Split(desc, "\n") {
		line := strings.TrimSuffix(raw, "\r")
		if m := s455Bullet.FindStringSubmatch(line); m != nil {
			value := m[1]
			text := strings.TrimSpace(m[2])
			if text == "" {
				current = ""
				continue
			}
			if _, dup := bullets[value]; dup {
				errs = append(errs, fmt.Sprintf("description lists %q more than once", value))
				current = ""
				continue
			}
			bullets[value] = text
			current = value
			continue
		}
		if current == "" {
			continue
		}
		if strings.TrimSpace(line) == "" || !strings.HasPrefix(line, " ") {
			current = ""
			continue
		}
		bullets[current] += " " + strings.TrimSpace(line)
	}
	return bullets, errs
}

// s455SchemaEnums is every enum and description a schema can reach through
// local $ref, allOf, oneOf and anyOf.
type s455SchemaEnums struct {
	values  []string
	seen    map[string]bool
	descs   []string
	hasEnum bool
}

// s455ResolveRef resolves a local JSON Pointer $ref. External refs and refs
// that do not resolve are errors, so the check fails closed.
func s455ResolveRef(doc map[string]any, ref string) (map[string]any, error) {
	if !strings.HasPrefix(ref, "#/") {
		return nil, fmt.Errorf("$ref %q is not a local JSON Pointer", ref)
	}
	var cur any = doc
	for _, raw := range strings.Split(strings.TrimPrefix(ref, "#/"), "/") {
		tok := strings.ReplaceAll(strings.ReplaceAll(raw, "~1", "/"), "~0", "~")
		switch node := cur.(type) {
		case map[string]any:
			next, ok := node[tok]
			if !ok {
				return nil, fmt.Errorf("$ref %q does not resolve (missing %q)", ref, tok)
			}
			cur = next
		case []any:
			i, err := strconv.Atoi(tok)
			if err != nil || i < 0 || i >= len(node) {
				return nil, fmt.Errorf("$ref %q does not resolve (bad index %q)", ref, tok)
			}
			cur = node[i]
		default:
			return nil, fmt.Errorf("$ref %q does not resolve", ref)
		}
	}
	schema, ok := cur.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("$ref %q does not point to a schema object", ref)
	}
	return schema, nil
}

// s455CollectSchema collects every enum value and description a schema node
// exposes, following local $ref and merging allOf, oneOf and anyOf. A broken
// ref, a bad combinator or a non-string enum is an error.
func s455CollectSchema(doc map[string]any, node map[string]any, stack map[string]bool, out *s455SchemaEnums) []string {
	var errs []string
	if rawRef, has := node["$ref"]; has {
		ref, ok := rawRef.(string)
		switch {
		case !ok || ref == "":
			errs = append(errs, "$ref is not a non-empty string")
		case stack[ref]:
			errs = append(errs, fmt.Sprintf("cyclic $ref %q", ref))
		default:
			target, err := s455ResolveRef(doc, ref)
			if err != nil {
				errs = append(errs, err.Error())
			} else {
				stack[ref] = true
				errs = append(errs, s455CollectSchema(doc, target, stack, out)...)
				delete(stack, ref)
			}
		}
	}
	if desc, ok := node["description"].(string); ok && strings.TrimSpace(desc) != "" {
		out.descs = append(out.descs, desc)
	}
	if enumRaw, has := node["enum"]; has {
		vals, ok := s455StringList(enumRaw)
		if !ok || len(vals) == 0 {
			errs = append(errs, "enum is not a non-empty list of strings")
		} else {
			out.hasEnum = true
			for _, v := range vals {
				if !out.seen[v] {
					out.seen[v] = true
					out.values = append(out.values, v)
				}
			}
		}
	}
	for _, key := range []string{"allOf", "oneOf", "anyOf"} {
		raw, has := node[key]
		if !has {
			continue
		}
		list, ok := raw.([]any)
		if !ok || len(list) == 0 {
			errs = append(errs, fmt.Sprintf("%s is not a non-empty list of schemas", key))
			continue
		}
		for i, item := range list {
			member, ok := item.(map[string]any)
			if !ok {
				errs = append(errs, fmt.Sprintf("%s[%d] is not a schema object", key, i))
				continue
			}
			errs = append(errs, s455CollectSchema(doc, member, stack, out)...)
		}
	}
	return errs
}

// s455CollectStatusFields walks the whole document, not only components.schemas:
// every object property named status with an enum anywhere (components, inline
// schemas under paths, parameters or responses), including enums reached through
// $ref, allOf, oneOf or anyOf, is a status field, and every status query
// parameter enum outside the two allowed list filters is reported. A status
// enum that cannot be resolved fails closed.
func s455FieldName(path string) string {
	fpath := path + ".status"
	if strings.HasPrefix(path, "components.schemas.") && strings.HasSuffix(path, ".properties") {
		rest := strings.TrimSuffix(strings.TrimPrefix(path, "components.schemas."), ".properties")
		if rest != "" && !strings.Contains(rest, ".") {
			return rest + ".status"
		}
	}
	return fpath
}

func s455CollectStatusFields(doc map[string]any) (map[string]s455StatusField, []string) {
	fields := map[string]s455StatusField{}
	var errs []string
	seenStatusFilter := map[string]bool{}
	var walk func(path string, node any)
	walk = func(path string, node any) {
		switch n := node.(type) {
		case map[string]any:
			if raw, ok := n["status"]; ok {
				if field, ok := raw.(map[string]any); ok {
					fpath := path + ".status"
					name := s455FieldName(path)
					info := &s455SchemaEnums{seen: map[string]bool{}}
					for _, e := range s455CollectSchema(doc, field, map[string]bool{}, info) {
						errs = append(errs, fmt.Sprintf("%s: %s", name, e))
					}
					if info.hasEnum {
						fields[name] = s455StatusField{name: name, path: fpath, enum: info.values, description: strings.Join(info.descs, "\n")}
					}
				}
			}
			if name, _ := n["name"].(string); name == "status" {
				op := path
				if i := strings.LastIndex(path, ".parameters["); i >= 0 {
					op = path[:i]
				}
				allowed := s455AllowedStatusFilters[op] && !seenStatusFilter[op]
				if s455AllowedStatusFilters[op] {
					seenStatusFilter[op] = true
				}
				checkParamSchema := func(where string, raw any) {
					schema, ok := raw.(map[string]any)
					if !ok {
						errs = append(errs, fmt.Sprintf("%s: status parameter schema is not an object", where))
						return
					}
					info := &s455SchemaEnums{seen: map[string]bool{}}
					for _, e := range s455CollectSchema(doc, schema, map[string]bool{}, info) {
						errs = append(errs, fmt.Sprintf("%s: %s", where, e))
					}
					if info.hasEnum && !allowed {
						errs = append(errs, fmt.Sprintf("unlisted status query parameter enum at %s (values: %s)", path, strings.Join(info.values, ", ")))
					}
				}
				if schema, has := n["schema"]; has {
					checkParamSchema(path+".schema", schema)
				}
				if content, ok := n["content"].(map[string]any); ok {
					media := make([]string, 0, len(content))
					for k := range content {
						media = append(media, k)
					}
					sort.Strings(media)
					for _, mt := range media {
						mediaObj, ok := content[mt].(map[string]any)
						if !ok {
							errs = append(errs, fmt.Sprintf("%s.content.%s: media type is not an object", path, mt))
							continue
						}
						if schema, has := mediaObj["schema"]; has {
							checkParamSchema(path+".content."+mt+".schema", schema)
						}
					}
				}
			}
			keys := make([]string, 0, len(n))
			for k := range n {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				child := k
				if path != "" {
					child = path + "." + k
				}
				walk(child, n[k])
			}
		case []any:
			for i, item := range n {
				walk(fmt.Sprintf("%s[%d]", path, i), item)
			}
		}
	}
	walk("", doc)
	return fields, errs
}

// s455CheckStatusDescriptions returns every reason the document fails the
// status-description rule. An empty result means all six fields exist and every
// enum value of each is named by its own description item, and no other status
// enum field or filter parameter exists anywhere in the document.
func s455CheckStatusDescriptions(doc map[string]any) []string {
	fields, errs := s455CollectStatusFields(doc)
	known := map[string]bool{}
	for _, schema := range s455StatusSchemas {
		known[schema+".status"] = true
	}
	names := make([]string, 0, len(fields))
	for name := range fields {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		f := fields[name]
		if !known[name] {
			errs = append(errs, fmt.Sprintf("unlisted status enum field %s (values: %s)", name, strings.Join(f.enum, ", ")))
			continue
		}
		bullets, berrs := s455ParseBullets(f.description)
		for _, e := range berrs {
			errs = append(errs, fmt.Sprintf("%s: %s", name, e))
		}
		inEnum := map[string]bool{}
		for _, v := range f.enum {
			inEnum[v] = true
			if _, ok := bullets[v]; !ok {
				errs = append(errs, fmt.Sprintf("%s: enum value %q has no %q description item", name, v, "- `"+v+"`: ..."))
			}
		}
		extra := make([]string, 0, len(bullets))
		for v := range bullets {
			extra = append(extra, v)
		}
		sort.Strings(extra)
		for _, v := range extra {
			if !inEnum[v] {
				errs = append(errs, fmt.Sprintf("%s: description names value %q which is not in the enum", name, v))
			}
		}
	}
	for _, schema := range s455StatusSchemas {
		if _, ok := fields[schema+".status"]; !ok {
			errs = append(errs, fmt.Sprintf("components.schemas.%s.properties.status: status field with an enum is missing", schema))
		}
	}
	sort.Strings(errs)
	return errs
}

func s455Doc(t *testing.T) map[string]any {
	t.Helper()
	root, ok := normalizeYAML(loadYAMLValue(t, "openapi.yaml")).(map[string]any)
	if !ok {
		t.Fatal("api/openapi.yaml is not an object")
	}
	return root
}

func s455Clone(t *testing.T, doc map[string]any) map[string]any {
	t.Helper()
	b, err := json.Marshal(doc)
	if err != nil {
		t.Fatalf("marshal document copy: %v", err)
	}
	var out map[string]any
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatalf("unmarshal document copy: %v", err)
	}
	return out
}

func s455StatusProp(t *testing.T, doc map[string]any, schema string) map[string]any {
	t.Helper()
	root := doc["components"].(map[string]any)["schemas"].(map[string]any)[schema].(map[string]any)
	return root["properties"].(map[string]any)["status"].(map[string]any)
}

func s455DropBullet(desc, value string) string {
	lines := strings.Split(desc, "\n")
	out := make([]string, 0, len(lines))
	skipping := false
	for _, line := range lines {
		m := s455Bullet.FindStringSubmatch(line)
		if m != nil {
			skipping = m[1] == value
			if skipping {
				continue
			}
		} else if skipping && (strings.TrimSpace(line) == "" || !strings.HasPrefix(line, " ")) {
			skipping = false
		}
		if !skipping {
			out = append(out, line)
		}
	}
	return strings.Join(out, "\n")
}

func s455HasError(errs []string, parts ...string) bool {
	for _, e := range errs {
		ok := true
		for _, p := range parts {
			if !strings.Contains(e, p) {
				ok = false
				break
			}
		}
		if ok {
			return true
		}
	}
	return false
}

// TestS_455_1_StatusDescriptionCheckFailsOnUnnamedValue proves scenario 1: a
// status value the description does not name makes the check fail, naming the
// schema and the value, and prose or a longer word never counts as a name.
func TestS_455_1_StatusDescriptionCheckFailsOnUnnamedValue(t *testing.T) {
	base := s455Doc(t)
	if errs := s455CheckStatusDescriptions(base); len(errs) != 0 {
		t.Fatalf("the real api/openapi.yaml fails its own check: %v", errs)
	}

	t.Run("missing bullet", func(t *testing.T) {
		doc := s455Clone(t, base)
		prop := s455StatusProp(t, doc, "DecisionSummary")
		prop["description"] = s455DropBullet(prop["description"].(string), "approved")
		errs := s455CheckStatusDescriptions(doc)
		if !s455HasError(errs, "DecisionSummary.status", `"approved"`) {
			t.Errorf("errors = %v, want one naming DecisionSummary.status and approved", errs)
		}
	})

	t.Run("prose and substring do not count", func(t *testing.T) {
		doc := s455Clone(t, base)
		prop := s455StatusProp(t, doc, "DecisionSummary")
		desc := s455DropBullet(prop["description"].(string), "approved")
		prop["description"] = desc + "\nA decision is approved when enough checks pass. unapproved is not a value.\n"
		errs := s455CheckStatusDescriptions(doc)
		if !s455HasError(errs, "DecisionSummary.status", `"approved"`) {
			t.Errorf("prose or unapproved satisfied the check: %v", errs)
		}

		doc = s455Clone(t, base)
		prop = s455StatusProp(t, doc, "DecisionSummary")
		prop["description"] = s455DropBullet(prop["description"].(string), "approved") + "\n            - `unapproved`: not an enum value.\n"
		errs = s455CheckStatusDescriptions(doc)
		if !s455HasError(errs, "DecisionSummary.status", `"approved"`) || !s455HasError(errs, "DecisionSummary.status", `"unapproved"`) {
			t.Errorf("errors = %v, want approved missing and unapproved rejected", errs)
		}
	})

	t.Run("new enum value", func(t *testing.T) {
		doc := s455Clone(t, base)
		prop := s455StatusProp(t, doc, "DecisionSummary")
		prop["enum"] = append(prop["enum"].([]any), "maybe")
		errs := s455CheckStatusDescriptions(doc)
		if !s455HasError(errs, "DecisionSummary.status", `"maybe"`) {
			t.Errorf("errors = %v, want one naming DecisionSummary.status and maybe", errs)
		}
	})

	t.Run("unlisted schema", func(t *testing.T) {
		doc := s455Clone(t, base)
		schemas := doc["components"].(map[string]any)["schemas"].(map[string]any)
		schemas["Fake"] = map[string]any{
			"type": "object",
			"properties": map[string]any{
				"status": map[string]any{
					"type":        "string",
					"enum":        []any{"on", "off"},
					"description": "- `on`: on.\n            - `off`: off.\n",
				},
			},
		}
		errs := s455CheckStatusDescriptions(doc)
		if !s455HasError(errs, "unlisted status enum field Fake.status", "on, off") {
			t.Errorf("errors = %v, want an unlisted Fake.status error naming its values", errs)
		}
	})

	t.Run("inline response schema", func(t *testing.T) {
		doc := s455Clone(t, base)
		paths := doc["paths"].(map[string]any)
		paths["/v1/s455"] = map[string]any{
			"get": map[string]any{
				"responses": map[string]any{
					"200": map[string]any{
						"description": "ok",
						"content": map[string]any{
							"application/json": map[string]any{
								"schema": map[string]any{
									"type": "object",
									"properties": map[string]any{
										"status": map[string]any{
											"type": "string",
											"enum": []any{"odd"},
										},
									},
								},
							},
						},
					},
				},
			},
		}
		errs := s455CheckStatusDescriptions(doc)
		if !s455HasError(errs, "unlisted status enum field", "paths./v1/s455.get.responses.200.content.application/json.schema.properties.status", "odd") {
			t.Errorf("errors = %v, want an unlisted inline response status enum", errs)
		}
	})

	t.Run("inline parameter object schema", func(t *testing.T) {
		doc := s455Clone(t, base)
		paths := doc["paths"].(map[string]any)
		paths["/v1/s455param"] = map[string]any{
			"get": map[string]any{
				"parameters": []any{
					map[string]any{
						"name": "filter",
						"in":   "query",
						"schema": map[string]any{
							"type": "object",
							"properties": map[string]any{
								"status": map[string]any{
									"type": "string",
									"enum": []any{"z"},
								},
							},
						},
					},
				},
			},
		}
		errs := s455CheckStatusDescriptions(doc)
		if !s455HasError(errs, "unlisted status enum field", "paths./v1/s455param.get.parameters[0].schema.properties.status", "z") {
			t.Errorf("errors = %v, want an unlisted inline parameter status enum", errs)
		}
	})

	t.Run("new status query filter", func(t *testing.T) {
		doc := s455Clone(t, base)
		paths := doc["paths"].(map[string]any)
		paths["/v1/s455filter"] = map[string]any{
			"get": map[string]any{
				"parameters": []any{
					map[string]any{
						"name": "status",
						"in":   "query",
						"schema": map[string]any{
							"type": "string",
							"enum": []any{"x"},
						},
					},
				},
			},
		}
		errs := s455CheckStatusDescriptions(doc)
		if !s455HasError(errs, "unlisted status query parameter enum", "paths./v1/s455filter.get.parameters[0]", "x") {
			t.Errorf("errors = %v, want an unlisted status query parameter error", errs)
		}
	})

	t.Run("second status parameter on an allowed list filter", func(t *testing.T) {
		doc := s455Clone(t, base)
		paths := doc["paths"].(map[string]any)
		get := paths["/prs"].(map[string]any)["get"].(map[string]any)
		params := get["parameters"].([]any)
		get["parameters"] = append(params, map[string]any{
			"name": "status",
			"in":   "query",
			"schema": map[string]any{
				"type": "string",
				"enum": []any{"extra"},
			},
		})
		errs := s455CheckStatusDescriptions(doc)
		if !s455HasError(errs, "unlisted status query parameter enum", fmt.Sprintf("paths./prs.get.parameters[%d]", len(params)), "extra") {
			t.Errorf("errors = %v, want the second status parameter on /prs.get rejected", errs)
		}
	})

	t.Run("missing known schema", func(t *testing.T) {
		doc := s455Clone(t, base)
		delete(doc["components"].(map[string]any)["schemas"].(map[string]any), "CredentialSummary")
		errs := s455CheckStatusDescriptions(doc)
		if !s455HasError(errs, "components.schemas.CredentialSummary.properties.status") {
			t.Errorf("errors = %v, want a missing CredentialSummary.status error", errs)
		}
	})

	t.Run("status enum behind $ref", func(t *testing.T) {
		doc := s455Clone(t, base)
		schemas := doc["components"].(map[string]any)["schemas"].(map[string]any)
		schemas["StatusEnum"] = map[string]any{"type": "string", "enum": []any{"on", "off"}}
		schemas["Fake"] = map[string]any{
			"type": "object",
			"properties": map[string]any{
				"status": map[string]any{"$ref": "#/components/schemas/StatusEnum"},
			},
		}
		errs := s455CheckStatusDescriptions(doc)
		if !s455HasError(errs, "unlisted status enum field Fake.status", "on, off") {
			t.Errorf("errors = %v, want an unlisted Fake.status error naming the ref enum values", errs)
		}
	})

	t.Run("known status enum and values behind $ref", func(t *testing.T) {
		doc := s455Clone(t, base)
		prop := s455StatusProp(t, doc, "DecisionSummary")
		vals := append([]any(nil), prop["enum"].([]any)...)
		delete(prop, "enum")
		delete(prop, "description")
		prop["$ref"] = "#/components/schemas/DecisionStatusEnum"
		schemas := doc["components"].(map[string]any)["schemas"].(map[string]any)
		schemas["DecisionStatusEnum"] = map[string]any{
			"type":  "string",
			"enum":  append(vals, "maybe"),
			"allOf": []any{map[string]any{"enum": []any{"maybe"}}},
		}
		errs := s455CheckStatusDescriptions(doc)
		if !s455HasError(errs, "DecisionSummary.status", `"maybe"`) {
			t.Errorf("errors = %v, want an error naming DecisionSummary.status and maybe", errs)
		}
	})

	t.Run("allOf enum with new value", func(t *testing.T) {
		doc := s455Clone(t, base)
		prop := s455StatusProp(t, doc, "DecisionSummary")
		vals := append([]any(nil), prop["enum"].([]any)...)
		delete(prop, "enum")
		prop["allOf"] = []any{map[string]any{"enum": append(vals, "maybe")}}
		errs := s455CheckStatusDescriptions(doc)
		if !s455HasError(errs, "DecisionSummary.status", `"maybe"`) {
			t.Errorf("errors = %v, want allOf value maybe named", errs)
		}
	})

	t.Run("only allOf enum with unnamed value", func(t *testing.T) {
		doc := s455Clone(t, base)
		prop := s455StatusProp(t, doc, "DecisionSummary")
		delete(prop, "enum")
		prop["allOf"] = []any{map[string]any{"enum": []any{"maybe"}}}
		errs := s455CheckStatusDescriptions(doc)
		if !s455HasError(errs, "DecisionSummary.status", `"maybe"`) {
			t.Errorf("errors = %v, want allOf-only maybe named", errs)
		}
	})

	t.Run("oneOf enum with new value", func(t *testing.T) {
		doc := s455Clone(t, base)
		prop := s455StatusProp(t, doc, "DecisionSummary")
		vals := append([]any(nil), prop["enum"].([]any)...)
		delete(prop, "enum")
		prop["oneOf"] = []any{map[string]any{"enum": vals}, map[string]any{"enum": []any{"maybe"}}}
		errs := s455CheckStatusDescriptions(doc)
		if !s455HasError(errs, "DecisionSummary.status", `"maybe"`) {
			t.Errorf("errors = %v, want oneOf value maybe named", errs)
		}
	})

	t.Run("anyOf enum behind $ref", func(t *testing.T) {
		doc := s455Clone(t, base)
		schemas := doc["components"].(map[string]any)["schemas"].(map[string]any)
		schemas["HalfEnum"] = map[string]any{"enum": []any{"maybe"}}
		schemas["Fake"] = map[string]any{
			"type": "object",
			"properties": map[string]any{
				"status": map[string]any{"anyOf": []any{map[string]any{"$ref": "#/components/schemas/HalfEnum"}}},
			},
		}
		errs := s455CheckStatusDescriptions(doc)
		if !s455HasError(errs, "unlisted status enum field Fake.status", "maybe") {
			t.Errorf("errors = %v, want anyOf ref value maybe named", errs)
		}
	})

	t.Run("unresolved local ref fails closed", func(t *testing.T) {
		doc := s455Clone(t, base)
		prop := s455StatusProp(t, doc, "DecisionSummary")
		delete(prop, "enum")
		delete(prop, "description")
		prop["$ref"] = "#/components/schemas/DoesNotExist"
		errs := s455CheckStatusDescriptions(doc)
		if !s455HasError(errs, "DecisionSummary.status", "DoesNotExist") {
			t.Errorf("errors = %v, want an unresolved $ref error naming DecisionSummary.status", errs)
		}
	})

	t.Run("external ref fails closed", func(t *testing.T) {
		doc := s455Clone(t, base)
		prop := s455StatusProp(t, doc, "DecisionSummary")
		delete(prop, "enum")
		delete(prop, "description")
		prop["$ref"] = "other.yaml#/Status"
		errs := s455CheckStatusDescriptions(doc)
		if !s455HasError(errs, "DecisionSummary.status", "other.yaml#/Status") {
			t.Errorf("errors = %v, want an external $ref error naming DecisionSummary.status", errs)
		}
	})

	t.Run("status query parameter behind $ref and allOf", func(t *testing.T) {
		doc := s455Clone(t, base)
		schemas := doc["components"].(map[string]any)["schemas"].(map[string]any)
		schemas["StatusFilter"] = map[string]any{"type": "string", "enum": []any{"x"}}
		paths := doc["paths"].(map[string]any)
		paths["/v1/s455filter"] = map[string]any{
			"get": map[string]any{
				"parameters": []any{
					map[string]any{
						"name":   "status",
						"in":     "query",
						"schema": map[string]any{"$ref": "#/components/schemas/StatusFilter"},
					},
					map[string]any{
						"name": "status",
						"in":   "query",
						"schema": map[string]any{
							"allOf": []any{map[string]any{"enum": []any{"y"}}},
						},
					},
				},
			},
		}
		errs := s455CheckStatusDescriptions(doc)
		if !s455HasError(errs, "unlisted status query parameter enum", "paths./v1/s455filter.get.parameters[0]", "x") {
			t.Errorf("errors = %v, want the $ref status filter named", errs)
		}
		if !s455HasError(errs, "unlisted status query parameter enum", "paths./v1/s455filter.get.parameters[1]", "y") {
			t.Errorf("errors = %v, want the allOf status filter named", errs)
		}
	})
}

// TestS_455_4_AllSixStatusFieldsDescribed proves scenario 4 on the real
// document and guards the wording scenarios 2 and 3 depend on.
func TestS_455_4_AllSixStatusFieldsDescribed(t *testing.T) {
	doc := s455Doc(t)
	if errs := s455CheckStatusDescriptions(doc); len(errs) != 0 {
		t.Fatalf("status descriptions fail the check: %v", errs)
	}
	fields, cerrs := s455CollectStatusFields(doc)
	if len(cerrs) != 0 {
		t.Fatalf("collect status fields: %v", cerrs)
	}
	want := map[string]int{
		"DecisionSummary": 4, "Decision": 4, "ReleaseRequest": 4,
		"Proposal": 6, "ProposalSummary": 6, "CredentialSummary": 2,
	}
	total := 0
	for schema, n := range want {
		f, ok := fields[schema+".status"]
		if !ok {
			t.Errorf("missing status field %s", schema)
			continue
		}
		if len(f.enum) != n {
			t.Errorf("%s.status enum has %d values, want %d", schema, len(f.enum), n)
		}
		bullets, berrs := s455ParseBullets(f.description)
		if len(berrs) != 0 {
			t.Errorf("%s.status description errors: %v", schema, berrs)
		}
		for _, v := range f.enum {
			if text := bullets[v]; strings.TrimSpace(text) == "" {
				t.Errorf("%s.status: %q has no description item", schema, v)
			}
		}
		total += len(f.enum)
	}
	if total != 26 {
		t.Errorf("described enum values = %d, want 26", total)
	}

	// Scenario 2 wording: an approved decision does not mean every check
	// passed; an advisory check may have objected.
	for _, schema := range []string{"DecisionSummary", "Decision"} {
		bullets, _ := s455ParseBullets(fields[schema+".status"].description)
		text := strings.ToLower(bullets["approved"])
		if !strings.Contains(text, "advisory") || !strings.Contains(text, "object") {
			t.Errorf("%s.status approved description = %q, want it to say an advisory check may have objected", schema, bullets["approved"])
		}
	}

	// Scenario 3 wording: a superseded request can read open again, and a
	// counted release wins over expiry.
	bullets, _ := s455ParseBullets(fields["ReleaseRequest.status"].description)
	sup := bullets["superseded"]
	if !strings.Contains(sup, "`open` again") || !strings.Contains(sup, "`expired`") || !strings.Contains(sup, "if a release for it still counts") {
		t.Errorf("ReleaseRequest.status superseded description = %q, want it to say when the request reads open, expired or released again", sup)
	}
}

// TestS455_StatusPromisesNoAct keeps permission out of the status
// descriptions. Whether someone can reject, approve or sign depends on refusals
// that only the operation's own description lists (TestS455_NobodyMayBeAbleToReject,
// TestS455_NobodyMayBeAbleToRelease), so a status may say what can't happen, but
// not that a person can do something or that every other status is reachable.
func TestS455_StatusPromisesNoAct(t *testing.T) {
	fields, errs := s455CollectStatusFields(s455Doc(t))
	if len(errs) != 0 {
		t.Fatalf("collect status fields: %v", errs)
	}
	promise := regexp.MustCompile(`(?i)\b(admin|person|people|someone|anyone|signer)s?\s+can\b|\bcan be (rejected|approved|signed|released|applied)\b|\bany of the others\b`)
	for _, schema := range s455StatusSchemas {
		text := strings.Join(strings.Fields(fields[schema+".status"].description), " ")
		if m := promise.FindString(text); m != "" {
			t.Errorf("%s.status description promises an act the server may refuse: %q", schema, m)
		}
	}
	for _, claim := range []string{"an admin can reject it until it is applied", "It can become any of the others.", "It can be signed"} {
		if !promise.MatchString(claim) {
			t.Errorf("the check misses %q", claim)
		}
	}
}
