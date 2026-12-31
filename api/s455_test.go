package api

import (
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// s455StatusSchemas are the six response schemas whose `status` field has to
// describe every one of its enum values.
var s455StatusSchemas = []string{
	"DecisionSummary", "Decision", "ReleaseRequest", "Proposal", "ProposalSummary", "CredentialSummary",
}

// s455AllowedStatusFilters are the only status query-parameter enums in the
// document. They filter lists and are not one of the six status fields.
var s455AllowedStatusFilters = []string{
	"paths./prs.get.parameters[",
	"paths./proposals.get.parameters[",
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

// s455CollectStatusFields walks the whole document, not only components.schemas:
// every object property named status with an enum anywhere (components, inline
// schemas under paths, parameters or responses) is a status field, and every
// status query parameter enum outside the two allowed list filters is reported.
func s455CollectStatusFields(doc map[string]any) (map[string]s455StatusField, []string) {
	fields := map[string]s455StatusField{}
	var errs []string
	var walk func(path string, node any)
	walk = func(path string, node any) {
		switch n := node.(type) {
		case map[string]any:
			if raw, ok := n["status"]; ok {
				if field, ok := raw.(map[string]any); ok {
					if enumRaw, has := field["enum"]; has {
						fpath := path + ".status"
						vals, ok := s455StringList(enumRaw)
						if !ok || len(vals) == 0 {
							errs = append(errs, fmt.Sprintf("%s: status enum is not a non-empty list of strings", fpath))
						} else {
							name := fpath
							if strings.HasPrefix(path, "components.schemas.") && strings.HasSuffix(path, ".properties") {
								rest := strings.TrimSuffix(strings.TrimPrefix(path, "components.schemas."), ".properties")
								if rest != "" && !strings.Contains(rest, ".") {
									name = rest + ".status"
								}
							}
							desc, _ := field["description"].(string)
							fields[name] = s455StatusField{name: name, path: fpath, enum: vals, description: desc}
						}
					}
				}
			}
			if name, _ := n["name"].(string); name == "status" {
				if schema, ok := n["schema"].(map[string]any); ok {
					if enumRaw, has := schema["enum"]; has {
						allowed := false
						for _, prefix := range s455AllowedStatusFilters {
							if strings.HasPrefix(path, prefix) {
								allowed = true
							}
						}
						if !allowed {
							vals, _ := s455StringList(enumRaw)
							errs = append(errs, fmt.Sprintf("unlisted status query parameter enum at %s (values: %s)", path, strings.Join(vals, ", ")))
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

	t.Run("missing known schema", func(t *testing.T) {
		doc := s455Clone(t, base)
		delete(doc["components"].(map[string]any)["schemas"].(map[string]any), "CredentialSummary")
		errs := s455CheckStatusDescriptions(doc)
		if !s455HasError(errs, "components.schemas.CredentialSummary.properties.status") {
			t.Errorf("errors = %v, want a missing CredentialSummary.status error", errs)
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

	// Scenario 3 wording: a superseded request can read open again.
	bullets, _ := s455ParseBullets(fields["ReleaseRequest.status"].description)
	sup := bullets["superseded"]
	if !strings.Contains(sup, "`open` again") || !strings.Contains(sup, "`expired`") {
		t.Errorf("ReleaseRequest.status superseded description = %q, want it to say when the request reads open again", sup)
	}
}
