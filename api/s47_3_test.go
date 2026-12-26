package api

import (
	"testing"
)

func TestS_47_3_ContractCoversEveryOperationAndRoute(t *testing.T) {
	schema := compileOAS31Schema(t)
	doc := loadYAMLValue(t, "openapi.yaml")
	if err := schema.Validate(doc); err != nil {
		t.Fatalf("api/openapi.yaml does not validate against the OpenAPI 3.1 schema: %v", err)
	}
	ops := specOperations(t)
	if len(ops) != 27 {
		t.Fatalf("spec has %d operations, want 27", len(ops))
	}
	root, _ := normalizeYAML(doc).(map[string]any)
	paths, _ := root["paths"].(map[string]any)

	// Every declared operation appears exactly once at its method/path, has a
	// security declaration, an x-mc-error-codes list and a default problem
	// response, and every path exposes at least one operation.
	seenMethodPath := map[string]string{}
	seenIDs := map[string]bool{}
	pathMethodCount := map[string]int{}
	for path, rawItem := range paths {
		item, ok := rawItem.(map[string]any)
		if !ok {
			t.Fatalf("path %s is not an object", path)
		}
		for method, rawOp := range item {
			if method != "get" && method != "post" && method != "put" && method != "patch" && method != "delete" {
				continue
			}
			pathMethodCount[path]++
			op, _ := rawOp.(map[string]any)
			id, _ := op["operationId"].(string)
			if id == "" {
				t.Errorf("%s %s has no operationId", method, path)
				continue
			}
			if seenIDs[id] {
				t.Errorf("duplicate operationId %s", id)
			}
			seenIDs[id] = true
			key := method + " " + path
			if prev, dup := seenMethodPath[key]; dup {
				t.Errorf("%s %s duplicates operation %s", method, path, prev)
			}
			seenMethodPath[key] = id
			if _, ok := op["security"]; !ok {
				t.Errorf("%s has no security declaration", id)
			}
			if _, ok := op["x-mc-error-codes"]; !ok {
				t.Errorf("%s has no x-mc-error-codes", id)
			}
			responses, _ := op["responses"].(map[string]any)
			def, _ := responses["default"].(map[string]any)
			content, _ := def["content"].(map[string]any)
			problemMedia, _ := content["application/problem+json"].(map[string]any)
			schemaRef, _ := problemMedia["schema"].(map[string]any)
			if ref, _ := schemaRef["$ref"].(string); ref != "#/components/schemas/Problem" {
				t.Errorf("%s default response is not Problem problem+json", id)
			}
		}
	}
	for path, n := range pathMethodCount {
		if n == 0 {
			t.Errorf("path %s has no operations", path)
		}
	}
	if len(seenIDs) != 27 {
		t.Errorf("unique operationIds = %d, want 27", len(seenIDs))
	}
	if len(ops) != len(s471Expected) {
		t.Errorf("specOps helper sees %d operations, want %d", len(ops), len(s471Expected))
	}
}
