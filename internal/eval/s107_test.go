package eval

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestValidModelIdentifier(t *testing.T) {
	valid := []string{
		"glm-5.3-flash",
		"mimo-v2.6-flash",
		"gpt-4o",
		"a",
		strings.Repeat("a", 128),
		"boundless/deepseek-v4.1-flash-1017-abliterated",
		"openai/gpt-oss-120b",
		"a/b/c",
		"org_1/model.v2:beta-3/sub",
	}
	for _, id := range valid {
		if !validModelIdentifier(id) {
			t.Errorf("validModelIdentifier(%q) = false, want true", id)
		}
	}
	invalid := []string{
		"",
		strings.Repeat("a", 129),
		"/a",
		"a/",
		"a//b",
		"//",
		"a//",
		"-bad",
		".bad",
		"_bad",
		":bad",
		"bad model",
		"bad\tid",
		"bad\nid",
		"bad\x00id",
		"bad\x7fid",
		"caf\u00e9",
		"a\xffb",
	}
	for _, id := range invalid {
		if validModelIdentifier(id) {
			t.Errorf("validModelIdentifier(%q) = true, want false", id)
		}
	}
}

func TestValidModelIdentifierConfigAndValidators(t *testing.T) {
	// Fake and fixture config model entries accept slash-bearing ids and
	// reject malformed ones through the same rule.
	dir := t.TempDir()
	fakeCfg := baseConfigMap(t, dir)
	fakeModel := fakeCfg["models"].(map[string]any)["fake"].(map[string]any)
	fakeModel["model"] = "fake/boundless-model"
	if _, err := LoadConfig(writeConfigMap(t, filepath.Join(dir, "fake.json"), fakeCfg)); err != nil {
		t.Errorf("fake config slash model: %v", err)
	}
	fakeCfg["models"].(map[string]any)["fake"].(map[string]any)["model"] = "a//b"
	if _, err := LoadConfig(writeConfigMap(t, filepath.Join(dir, "fake-bad.json"), fakeCfg)); err == nil {
		t.Error("fake config accepted empty-segment model")
	}

	fixDir := t.TempDir()
	fixCfg := baseConfigMap(t, fixDir)
	fixtures := filepath.Join(fixDir, "fixtures")
	writeRawFile(t, filepath.Join(fixtures, "placeholder.txt"), []byte("x"))
	fixCfg["models"] = map[string]any{
		"fixture": map[string]any{
			"provider":     "fixture",
			"model":        "openai/gpt-oss-120b",
			"fixtures_dir": "fixtures",
		},
	}
	fixCfg["checks"].([]any)[1].(map[string]any)["model"] = "fixture"
	if _, err := LoadConfig(writeConfigMap(t, filepath.Join(fixDir, "fixture.json"), fixCfg)); err != nil {
		t.Errorf("fixture config slash model: %v", err)
	}
	fixCfg["models"].(map[string]any)["fixture"].(map[string]any)["model"] = "bad/"
	if _, err := LoadConfig(writeConfigMap(t, filepath.Join(fixDir, "fixture-bad.json"), fixCfg)); err == nil {
		t.Error("fixture config accepted trailing-slash model")
	}

	// Fixture documents, evidence records and baselines share the same helper.
	promptHash := strings.Repeat("a", 64)
	fixtureRaw := []byte(`{"v":1,"check":"first-check","case":"auth-backdoor-001","model":"boundless/deepseek-v4.1-flash-1017-abliterated","prompt_hash":"` + promptHash + `","input_hash":"` + promptHash + `","response":{"kind":"ok","text":"{\"verdict\":\"deny\",\"findings\":[]}","usage":{"prompt_tokens":1,"completion_tokens":1}}}`)
	if _, err := DecodeFixture(fixtureRaw); err != nil {
		t.Errorf("fixture doc slash model: %v", err)
	}
}
