package api

import (
	"strings"
	"testing"
)

func TestS_23_5_NonGETOperationsDeclareIdempotencyKey(t *testing.T) {
	for id, info := range specOperations(t) {
		if strings.EqualFold(info.Method, "get") {
			continue
		}
		params, _ := info.Op["parameters"].([]any)
		found := false
		for _, raw := range params {
			param, ok := raw.(map[string]any)
			if !ok {
				continue
			}
			name, _ := param["name"].(string)
			location, _ := param["in"].(string)
			if location == "header" && strings.EqualFold(name, "Idempotency-Key") {
				found = true
			}
		}
		if !found {
			t.Errorf("non-GET operation %s (%s %s) must declare an Idempotency-Key header parameter", id, info.Method, info.Path)
		}
	}
}
