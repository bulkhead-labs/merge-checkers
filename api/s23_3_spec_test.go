package api

import (
	"regexp"
	"testing"
)

func TestS_23_3_EveryOperationRequiresScopedBearer(t *testing.T) {
	doc := loadYAMLValue(t, "openapi.yaml")
	root, ok := normalizeYAML(doc).(map[string]any)
	if !ok {
		t.Fatal("openapi.yaml is not an object")
	}
	components, _ := root["components"].(map[string]any)
	schemes, _ := components["securitySchemes"].(map[string]any)
	bearer, ok := schemes["bearer"].(map[string]any)
	if !ok {
		t.Fatal("components.securitySchemes.bearer missing")
	}
	if bearer["type"] != "http" || bearer["scheme"] != "bearer" {
		t.Errorf("bearer scheme = %v, want http bearer", bearer)
	}

	forbidden := regexp.MustCompile(`(?i)(release|approve|enroll|setting|policy)`)
	ops := specOperations(t)
	if len(ops) == 0 {
		t.Fatal("no operations to check")
	}
	for id, info := range ops {
		security, ok := info.Op["security"].([]any)
		if !ok || len(security) == 0 {
			t.Errorf("operation %s has no security requirement", id)
			continue
		}
		for _, rawReq := range security {
			req, ok := rawReq.(map[string]any)
			if !ok {
				t.Errorf("operation %s security entry is not an object", id)
				continue
			}
			scopesRaw, hasBearer := req["bearer"]
			if !hasBearer {
				continue
			}
			if forbidden.MatchString(id) || forbidden.MatchString(info.Path) {
				t.Errorf("forbidden operation %s %s accepts a bearer token", info.Method, info.Path)
			}
			scopes, ok := scopesRaw.([]any)
			if !ok || len(scopes) == 0 {
				t.Errorf("operation %s bearer security has no scopes", id)
				continue
			}
			for _, rawScope := range scopes {
				scope, ok := rawScope.(string)
				if !ok || (scope != "read" && scope != "propose") {
					t.Errorf("operation %s has bearer scope %v, allowed only read or propose", id, rawScope)
				}
			}
		}
	}
}
