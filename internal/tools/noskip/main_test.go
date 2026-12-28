package main

import (
	"bytes"
	"encoding/json"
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
		var out, errOut bytes.Buffer
		code := run(strings.NewReader(input), &out, &errOut, 0)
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
		var out, errOut bytes.Buffer
		code := run(strings.NewReader(input), &out, &errOut, 0)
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
		var out, errOut bytes.Buffer
		code := run(strings.NewReader(input), &out, &errOut, 0)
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

type nsTestEvent struct {
	Action  string   `json:"Action"`
	Package string   `json:"Package"`
	Test    string   `json:"Test,omitempty"`
	Elapsed *float64 `json:"Elapsed,omitempty"`
}

func nsSec(v float64) *float64 { return &v }

func nsStream(t *testing.T, events ...nsTestEvent) string {
	t.Helper()
	var b strings.Builder
	for _, ev := range events {
		data, err := json.Marshal(ev)
		if err != nil {
			t.Fatalf("marshal event: %v", err)
		}
		b.Write(data)
		b.WriteByte('\n')
	}
	return b.String()
}

func nsRun(t *testing.T, args []string, input string) (code int, stdout, stderr string) {
	t.Helper()
	var out, errOut bytes.Buffer
	code = runMain(args, strings.NewReader(input), &out, &errOut)
	return code, out.String(), errOut.String()
}

func nsSlowestSection(t *testing.T, out string) string {
	t.Helper()
	i := strings.Index(out, "\nslowest top-level tests:")
	if i < 0 {
		t.Fatalf("stdout has no slowest list: %q", out)
	}
	return out[i+1:]
}

func TestS_317_1_NoskipFailsAndNamesTestOverLimit(t *testing.T) {
	const pkgA = "github.com/bulkhead-labs/merge-checkers/internal/example"
	const pkgB = "github.com/bulkhead-labs/merge-checkers/internal/other"
	limit := []string{"-max-test-time", "120s"}

	t.Run("over limit names test, package and time", func(t *testing.T) {
		input := nsStream(t,
			nsTestEvent{Action: "pass", Package: pkgA, Test: "TestSlow", Elapsed: nsSec(130.5)},
		)
		code, out, errOut := nsRun(t, limit, input)
		if code != 1 {
			t.Errorf("exit code = %d, want 1; stderr %q", code, errOut)
		}
		for _, want := range []string{pkgA, "TestSlow", "130.50s", "120s limit"} {
			if !strings.Contains(errOut, want) {
				t.Errorf("stderr %q missing %q", errOut, want)
			}
		}
		if !strings.Contains(out, "  130.50s  "+pkgA+" TestSlow\n") {
			t.Errorf("stdout slowest list missing the test: %q", out)
		}
		if strings.Contains(errOut, "skipped") {
			t.Errorf("stderr reported a skip that did not happen: %q", errOut)
		}
	})

	t.Run("exactly at limit passes", func(t *testing.T) {
		input := nsStream(t,
			nsTestEvent{Action: "pass", Package: pkgA, Test: "TestAtLimit", Elapsed: nsSec(120)},
		)
		code, out, errOut := nsRun(t, limit, input)
		if code != 0 {
			t.Errorf("exit code = %d, want 0; stderr %q", code, errOut)
		}
		if errOut != "" {
			t.Errorf("stderr = %q, want empty", errOut)
		}
		if !strings.Contains(out, "  120.00s  "+pkgA+" TestAtLimit\n") {
			t.Errorf("stdout slowest list missing the test: %q", out)
		}
	})

	t.Run("slow parallel subtest fails and names the parent", func(t *testing.T) {
		input := nsStream(t,
			nsTestEvent{Action: "pass", Package: pkgA, Test: "TestParent/TestSlowChild", Elapsed: nsSec(130)},
			nsTestEvent{Action: "pass", Package: pkgA, Test: "TestParent", Elapsed: nsSec(0.05)},
		)
		code, out, errOut := nsRun(t, limit, input)
		if code != 1 {
			t.Errorf("exit code = %d, want 1; stderr %q", code, errOut)
		}
		if !strings.Contains(errOut, "noskip: "+pkgA+" TestParent took 130.00s, over the 120s limit") {
			t.Errorf("stderr = %q, want the parent named with the subtest's time", errOut)
		}
		if strings.Contains(errOut, "TestSlowChild") {
			t.Errorf("stderr named the subtest instead of the parent: %q", errOut)
		}
		section := nsSlowestSection(t, out)
		if section != "slowest top-level tests:\n  130.00s  "+pkgA+" TestParent\n" {
			t.Errorf("slowest list = %q, want only the parent with the subtest's time", section)
		}
	})

	t.Run("same test name in another package only names the slow one", func(t *testing.T) {
		input := nsStream(t,
			nsTestEvent{Action: "pass", Package: pkgA, Test: "TestSame", Elapsed: nsSec(130)},
			nsTestEvent{Action: "pass", Package: pkgB, Test: "TestSame", Elapsed: nsSec(1)},
		)
		code, _, errOut := nsRun(t, limit, input)
		if code != 1 {
			t.Errorf("exit code = %d, want 1; stderr %q", code, errOut)
		}
		if !strings.Contains(errOut, pkgA+" TestSame") {
			t.Errorf("stderr = %q, missing the slow package", errOut)
		}
		if strings.Contains(errOut, pkgB) {
			t.Errorf("stderr = %q, named the fast package too", errOut)
		}
	})

	t.Run("failed over-limit test is still named", func(t *testing.T) {
		input := nsStream(t,
			nsTestEvent{Action: "fail", Package: pkgA, Test: "TestFailedAndSlow", Elapsed: nsSec(150)},
		)
		code, _, errOut := nsRun(t, limit, input)
		if code != 1 {
			t.Errorf("exit code = %d, want 1; stderr %q", code, errOut)
		}
		if !strings.Contains(errOut, "noskip: "+pkgA+" TestFailedAndSlow took 150.00s, over the 120s limit") {
			t.Errorf("stderr = %q, missing the failed slow test", errOut)
		}
	})

	t.Run("invalid max-test-time values are rejected", func(t *testing.T) {
		input := nsStream(t,
			nsTestEvent{Action: "pass", Package: pkgA, Test: "TestHuge", Elapsed: nsSec(500)},
		)
		for _, args := range [][]string{
			{"-max-test-time", "0"},
			{"-max-test-time", "0s"},
			{"-max-test-time", "-1s"},
			{"-max-test-time", "abc"},
			{"-max-test-time", "1"},
			{"-max-test-time"},
			{"-unknown-flag"},
		} {
			code, out, errOut := nsRun(t, args, input)
			if code == 0 {
				t.Errorf("args %v: exit code = 0, want non-zero", args)
			}
			if strings.TrimSpace(errOut) == "" {
				t.Errorf("args %v: stderr empty, want an error message", args)
			}
			if strings.Contains(out, "tests:") || strings.Contains(out, "slowest") {
				t.Errorf("args %v: ran with the limit off; stdout %q", args, out)
			}
		}
		for _, bad := range []string{"0", "0s", "-1s", "abc"} {
			_, _, errOut := nsRun(t, []string{"-max-test-time", bad}, input)
			if !strings.Contains(errOut, `invalid -max-test-time "`+bad+`": must be a positive duration, like 120s`) {
				t.Errorf("bad value %q: stderr = %q, want the invalid limit message", bad, errOut)
			}
		}
	})
}

func TestS_317_2_UnderLimitPassesAndPrintsFiveSlowest(t *testing.T) {
	const pkgA = "github.com/bulkhead-labs/merge-checkers/internal/a"
	const pkgB = "github.com/bulkhead-labs/merge-checkers/internal/b"
	const pkgC = "github.com/bulkhead-labs/merge-checkers/internal/c"
	input := nsStream(t,
		nsTestEvent{Action: "start", Package: pkgA},
		nsTestEvent{Action: "pass", Package: pkgA, Test: "TestA", Elapsed: nsSec(10)},
		nsTestEvent{Action: "pass", Package: pkgA, Test: "TestB", Elapsed: nsSec(50)},
		nsTestEvent{Action: "pass", Package: pkgB, Test: "TestA", Elapsed: nsSec(50)},
		nsTestEvent{Action: "pass", Package: pkgB, Test: "TestC", Elapsed: nsSec(30)},
		nsTestEvent{Action: "pass", Package: pkgC, Test: "TestA", Elapsed: nsSec(90)},
		nsTestEvent{Action: "pass", Package: pkgC, Test: "TestB", Elapsed: nsSec(5)},
		nsTestEvent{Action: "pass", Package: pkgC, Test: "TestC", Elapsed: nsSec(1)},
		// A package-level result with a large elapsed time is not a test.
		nsTestEvent{Action: "pass", Package: pkgC, Elapsed: nsSec(999)},
	)
	code, out, errOut := nsRun(t, []string{"-max-test-time", "120s"}, input)
	if code != 0 {
		t.Errorf("exit code = %d, want 0; stderr %q", code, errOut)
	}
	if errOut != "" {
		t.Errorf("stderr = %q, want empty", errOut)
	}
	if !strings.Contains(out, "\ntests: 7 passed, 0 skipped\n") {
		t.Errorf("summary line missing or changed: %q", out)
	}
	if !strings.HasSuffix(out, "\nslowest top-level tests:\n"+
		"  90.00s  "+pkgC+" TestA\n"+
		"  50.00s  "+pkgA+" TestB\n"+
		"  50.00s  "+pkgB+" TestA\n"+
		"  30.00s  "+pkgB+" TestC\n"+
		"  10.00s  "+pkgA+" TestA\n") {
		t.Errorf("slowest list = %q, want the five slowest in descending order with ties by package then test", out)
	}
}

func TestS_317_3_NoLimitWhenFlagAbsent(t *testing.T) {
	const pkg = "github.com/bulkhead-labs/merge-checkers/internal/example"
	input := nsStream(t,
		nsTestEvent{Action: "pass", Package: pkg, Test: "TestVerySlow", Elapsed: nsSec(500)},
	)
	code, out, errOut := nsRun(t, nil, input)
	if code != 0 {
		t.Errorf("exit code = %d, want 0; stderr %q", code, errOut)
	}
	if errOut != "" {
		t.Errorf("stderr = %q, want empty when no limit is set", errOut)
	}
	if !strings.Contains(out, "slowest top-level tests:\n  500.00s  "+pkg+" TestVerySlow\n") {
		t.Errorf("stdout = %q, want the slow test in the slowest list", out)
	}

	// An explicitly empty value means no limit too.
	code, _, errOut = nsRun(t, []string{"-max-test-time", ""}, input)
	if code != 0 {
		t.Errorf("empty flag value: exit code = %d, want 0; stderr %q", code, errOut)
	}
	if errOut != "" {
		t.Errorf("empty flag value: stderr = %q, want empty", errOut)
	}
}

func TestS_317_4_SkippedTestStillFailsWithLimitSet(t *testing.T) {
	const pkg = "github.com/bulkhead-labs/merge-checkers/internal/example"
	input := nsStream(t,
		nsTestEvent{Action: "pass", Package: pkg, Test: "TestPass", Elapsed: nsSec(1)},
		nsTestEvent{Action: "skip", Package: pkg, Test: "TestSkipped", Elapsed: nsSec(0.5)},
	)
	code, out, errOut := nsRun(t, []string{"-max-test-time", "120s"}, input)
	if code != 1 {
		t.Errorf("exit code = %d, want 1", code)
	}
	if !strings.Contains(errOut, "noskip: 1 skipped test(s); skipped tests are not allowed") {
		t.Errorf("stderr = %q, missing the skipped-test message", errOut)
	}
	if strings.Contains(errOut, "over the") {
		t.Errorf("stderr = %q, reported a limit breach that did not happen", errOut)
	}
	if !strings.Contains(out, "\ntests: 1 passed, 1 skipped\n") {
		t.Errorf("summary line missing or changed: %q", out)
	}
	if !strings.Contains(out, "slowest top-level tests:\n"+
		"  1.00s  "+pkg+" TestPass\n"+
		"  0.50s  "+pkg+" TestSkipped\n") {
		t.Errorf("slowest list missing: %q", out)
	}
}
