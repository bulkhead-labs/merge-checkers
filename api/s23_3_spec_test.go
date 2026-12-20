package api

import (
	"testing"
)

func TestS_23_3_EveryOperationDeclaresCredentials(t *testing.T) {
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
	session, ok := schemes["session"].(map[string]any)
	if !ok {
		t.Fatal("components.securitySchemes.session missing")
	}
	if session["type"] != "apiKey" || session["in"] != "cookie" || session["name"] != "__Host-mc_session" {
		t.Errorf("session scheme = %v, want apiKey cookie __Host-mc_session", session)
	}

	ops := specOperations(t)
	if len(ops) == 0 {
		t.Fatal("no operations to check")
	}
	for id, info := range ops {
		_ = info
		security, ok := info.Op["security"].([]any)
		if !ok {
			t.Errorf("operation %s has no security declaration (use [] for public)", id)
			continue
		}
		for _, rawReq := range security {
			req, ok := rawReq.(map[string]any)
			if !ok {
				t.Errorf("operation %s security entry is not an object", id)
				continue
			}
			if len(req) != 1 {
				t.Errorf("operation %s security entry has %d schemes, want exactly one", id, len(req))
			}
			for scheme, scopesRaw := range req {
				scopes, ok := scopesRaw.([]any)
				if !ok {
					t.Errorf("operation %s security %s scopes is not an array", id, scheme)
					continue
				}
				switch scheme {
				case "bearer":
					if len(scopes) == 0 {
						t.Errorf("operation %s bearer security has no scopes", id)
					}
					for _, rawScope := range scopes {
						scope, ok := rawScope.(string)
						if !ok || (scope != "read" && scope != "propose") {
							t.Errorf("operation %s has bearer scope %v, allowed only read or propose", id, rawScope)
						}
					}
				case "session":
					if len(scopes) != 0 {
						t.Errorf("operation %s session security scopes = %v, want []", id, scopes)
					}
				default:
					t.Errorf("operation %s declares unknown security scheme %q", id, scheme)
				}
			}
		}
	}
}
