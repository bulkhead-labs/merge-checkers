package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestS_45_3_DemoFlags(t *testing.T) {
	cases := []struct {
		name string
		args []string
	}{
		{"unknown flag", []string{"--bogus"}},
		{"extra argument", []string{"extra"}},
		{"bad name", []string{"--name", "Bad_Name"}},
		{"test prefix", []string{"--name", "test-demo"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := run(append([]string{"demo"}, tc.args...), &stdout, &stderr)
			if code != 2 {
				t.Errorf("exit code = %d, want 2; stderr=%q", code, stderr.String())
			}
			if stdout.Len() != 0 {
				t.Errorf("stdout = %q, want empty", stdout.String())
			}
			if !strings.Contains(stderr.String(), "usage: mc demo") {
				t.Errorf("stderr = %q, want demo usage", stderr.String())
			}
		})
	}
}
