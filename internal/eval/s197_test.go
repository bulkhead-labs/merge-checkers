package eval

import (
	"path/filepath"
	"reflect"
	"testing"

	"github.com/bulkhead-labs/merge-checkers/internal/engine"
)

func TestS_197_2_EvalConfigRuleByTypeAndPrefixes(t *testing.T) {
	dir := t.TempDir()
	cfgMap := baseConfigMap(t, dir)
	p := testPolicy()
	p.Checks[0] = engine.Check{
		ID:     "deploy-paths",
		Mode:   engine.ModeRequired,
		Weight: 1,
		Rule: &engine.RuleCheck{
			Type:    engine.RuleTypeProtectedPaths,
			Classes: []engine.ChangeClass{engine.ClassPrivileged},
		},
	}
	p.ClassPaths = map[engine.ChangeClass][]string{
		engine.ClassPrivileged: {"deploy"},
	}
	cfgMap["policy"] = p
	checksList := cfgMap["checks"].([]any)
	checksList[0] = map[string]any{"id": "deploy-paths", "kind": "rule"}
	path := writeConfigMap(t, filepath.Join(dir, "config.json"), cfgMap)
	cfg, err := LoadConfig(path)
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if got, want := protectedPrefixes(cfg.Policy), []string{"deploy"}; !reflect.DeepEqual(got, want) {
		t.Errorf("protectedPrefixes = %v, want %v", got, want)
	}
}
