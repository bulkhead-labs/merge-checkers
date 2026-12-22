package strictjson

import "testing"

func TestStrictJSONExactFieldsAndCaseVariants(t *testing.T) {
	type nested struct {
		V         int  `json:"v"`
		ThinkTags bool `json:"think_tags"`
	}
	type doc struct {
		V      int      `json:"v"`
		Nested nested   `json:"nested"`
		Items  []nested `json:"items"`
	}

	valid := []string{
		`{"v":1,"nested":{"v":1,"think_tags":false},"items":[]}`,
		`{"v":1,"nested":{"v":2,"think_tags":true},"items":[{"v":3,"think_tags":false}]}`,
	}
	for _, raw := range valid {
		var d doc
		if err := Unmarshal([]byte(raw), &d); err != nil {
			t.Errorf("valid document %s rejected: %v", raw, err)
		}
	}

	bad := []string{
		`{"V":1,"nested":{"v":1},"items":[]}`,
		`{"v":1,"Nested":{"v":1},"items":[]}`,
		`{"v":1,"nested":{"V":1},"items":[]}`,
		`{"v":1,"nested":{"v":1},"items":[{"ThinkTags":false}]}`,
		`{"v":1,"v":2,"nested":{"v":1},"items":[]}`,
		`{"v":1,"V":2,"nested":{"v":1},"items":[]}`,
		`{"v":1,"nested":{"v":1,"V":2},"items":[]}`,
		`{"v":1,"nested":{"v":1},"items":[{"v":1,"v":2}]}`,
		`{"v":1,"nested":{"think_tags":false,"THINK_TAGS":true},"items":[]}`,
	}
	for _, raw := range bad {
		var d doc
		if err := Unmarshal([]byte(raw), &d); err == nil {
			t.Errorf("invalid document accepted: %s", raw)
		}
	}

	for _, raw := range []string{
		`{"v":1,"V":2}`,
		`{"ok":1,"OK":2}`,
		`{"nested":{"think_tags":false,"Think_Tags":true}}`,
		`{"k":1,"\u212a":2}`,
	} {
		if err := CheckDuplicateKeys([]byte(raw)); err == nil {
			t.Errorf("CheckDuplicateKeys accepted case-variant duplicate: %s", raw)
		}
	}
}
