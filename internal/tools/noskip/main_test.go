package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestS_10_6_NoskipFailsOnSkippedTest(t *testing.T) {
	t.Run("pass exits 0", func(t *testing.T) {
		input := strings.Join([]string{
			`{"Action":"run","Package":"p","Test":"TestA"}`,
			`{"Action":"output","Package":"p","Test":"TestA","Output":"hello from test\n"}`,
			`{"Action":"pass","Package":"p","Test":"TestA"}`,
		}, "\n") + "\n"
		var out bytes.Buffer
		code := run(strings.NewReader(input), &out)
		if code != 0 {
			t.Errorf("exit code = %d, want 0", code)
		}
		if !strings.Contains(out.String(), `"Output":"hello from test\n"`) {
			t.Errorf("output was not passed through: %q", out.String())
		}
		if !strings.Contains(out.String(), "tests: 1 passed, 0 skipped") {
			t.Errorf("summary missing: %q", out.String())
		}
	})

	t.Run("skip exits 1", func(t *testing.T) {
		input := strings.Join([]string{
			`{"Action":"run","Package":"p","Test":"TestPass"}`,
			`{"Action":"pass","Package":"p","Test":"TestPass"}`,
			`{"Action":"run","Package":"p","Test":"TestSkipped"}`,
			`{"Action":"output","Package":"p","Test":"TestSkipped","Output":"skipped\n"}`,
			`{"Action":"skip","Package":"p","Test":"TestSkipped"}`,
		}, "\n") + "\n"
		var out bytes.Buffer
		code := run(strings.NewReader(input), &out)
		if code != 1 {
			t.Errorf("exit code = %d, want 1", code)
		}
		if !strings.Contains(out.String(), "tests: 1 passed, 1 skipped") {
			t.Errorf("summary missing: %q", out.String())
		}
		if !strings.Contains(out.String(), "skipped\n") {
			t.Errorf("output was not passed through: %q", out.String())
		}
	})

	t.Run("no test files is ignored", func(t *testing.T) {
		input := strings.Join([]string{
			`{"Action":"start","Package":"p"}`,
			`{"Action":"output","Package":"p","Output":"?   \tp\t[no test files]\n"}`,
			`{"Action":"skip","Package":"p"}`,
		}, "\n") + "\n"
		var out bytes.Buffer
		code := run(strings.NewReader(input), &out)
		if code != 0 {
			t.Errorf("exit code = %d, want 0", code)
		}
		if !strings.Contains(out.String(), "tests: 0 passed, 0 skipped") {
			t.Errorf("summary missing: %q", out.String())
		}
		if !strings.Contains(out.String(), "[no test files]") {
			t.Errorf("output was not passed through: %q", out.String())
		}
	})
}
