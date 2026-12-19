package api

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"
	"go.yaml.in/yaml/v3"
)

const oasSchemaID = "https://spec.openapis.org/oas/3.1/schema/2022-10-07"

func loadYAMLValue(t *testing.T, path string) any {
	t.Helper()

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	var raw any
	if err := yaml.Unmarshal(data, &raw); err != nil {
		t.Fatalf("parse %s as YAML: %v", path, err)
	}
	encoded, err := json.Marshal(normalizeYAML(raw))
	if err != nil {
		t.Fatalf("convert %s to JSON: %v", path, err)
	}
	value, err := jsonschema.UnmarshalJSON(bytes.NewReader(encoded))
	if err != nil {
		t.Fatalf("decode %s as JSON value: %v", path, err)
	}
	return value
}

func normalizeYAML(v any) any {
	switch value := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(value))
		for k, item := range value {
			out[k] = normalizeYAML(item)
		}
		return out
	case map[any]any:
		out := make(map[string]any, len(value))
		for k, item := range value {
			key, ok := k.(string)
			if ok {
				out[key] = normalizeYAML(item)
			}
		}
		return out
	case []any:
		out := make([]any, len(value))
		for i, item := range value {
			out[i] = normalizeYAML(item)
		}
		return out
	default:
		return v
	}
}

func compileOAS31Schema(t *testing.T) *jsonschema.Schema {
	t.Helper()

	data, err := os.ReadFile(filepath.Join("testdata", "oas-3.1", "schema.json"))
	if err != nil {
		t.Fatalf("read vendored OpenAPI 3.1 schema: %v", err)
	}
	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(data))
	if err != nil {
		t.Fatalf("decode vendored OpenAPI 3.1 schema: %v", err)
	}
	compiler := jsonschema.NewCompiler()
	if err := compiler.AddResource(oasSchemaID, doc); err != nil {
		t.Fatalf("add OpenAPI 3.1 schema: %v", err)
	}
	schema, err := compiler.Compile(oasSchemaID)
	if err != nil {
		t.Fatalf("compile OpenAPI 3.1 schema: %v", err)
	}
	return schema
}

func TestS_9_3_OpenAPIDocumentValidates(t *testing.T) {
	schema := compileOAS31Schema(t)
	doc := loadYAMLValue(t, "openapi.yaml")
	if err := schema.Validate(doc); err != nil {
		t.Fatalf("api/openapi.yaml does not validate against the OpenAPI 3.1 schema: %v", err)
	}

	root, ok := normalizeYAML(doc).(map[string]any)
	if !ok {
		t.Fatalf("api/openapi.yaml is not an object")
	}
	version, ok := root["openapi"].(string)
	if !ok {
		t.Fatalf("openapi field is missing or not a string")
	}
	valid := regexp.MustCompile(`^3\.1\.\d+(-.+)?$`)
	if !valid.MatchString(version) {
		t.Errorf("openapi = %q, want a 3.1.x version", version)
	}
}

func TestS_9_3_ValidatorRejectsInvalidDocuments(t *testing.T) {
	schema := compileOAS31Schema(t)
	files, err := filepath.Glob(filepath.Join("testdata", "invalid", "*.yaml"))
	if err != nil {
		t.Fatalf("list invalid OpenAPI fixtures: %v", err)
	}
	if len(files) == 0 {
		t.Fatal("no invalid OpenAPI fixtures found")
	}

	for _, file := range files {
		t.Run(filepath.Base(file), func(t *testing.T) {
			doc := loadYAMLValue(t, file)
			if err := schema.Validate(doc); err == nil {
				t.Fatalf("%s validated, want it rejected", file)
			}
		})
	}
}
