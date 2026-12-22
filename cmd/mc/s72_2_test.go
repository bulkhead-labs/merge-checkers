package main

import (
	"context"
	"strings"
	"syscall"
	"testing"

	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/s3/s3fake"
)

// S-72-2: mc mirror process failure sanitization, gate unaffected and clean signal stop.

func TestS_72_2_MirrorProcessFailureSanitizedAndCleanStop(t *testing.T) {
	bin := buildMC(t)
	fx := newCmdMirrorFixture(t, "", false)
	ctx := context.Background()
	fx.appendEvents(t, ctx, "acme", 2)
	// Every PutObject fails 403 so the exporter records a sanitized failure and
	// keeps backing off; appends continue meanwhile and SIGTERM stops cleanly.
	for i := 0; i < 8; i++ {
		fx.fake.Inject("PutObject", s3fake.Failure{Status: 403, Code: "AccessDenied"})
	}
	proc := startMirrorProcess(t, bin, fx.env)
	waitCmd(t, "sanitized 403 failure recorded", func() bool {
		_, failures := mirrorStateSeq(t, fx, "acme")
		return failures >= 1
	})
	seq, _, _, _, lastErr, failures := fx.state(t, ctx, "acme")
	if seq != 0 || failures < 1 || !strings.Contains(lastErr, "AccessDenied") || !strings.Contains(lastErr, "status=403") {
		t.Errorf("failure state seq=%d failures=%d err=%q", seq, failures, lastErr)
	}
	if strings.Contains(lastErr, cmdMirrorSecret) || strings.Contains(lastErr, cmdMirrorKey) || strings.Contains(lastErr, "cmd-event-body-CANARY") {
		t.Errorf("last_error leaked secret/body: %q", lastErr)
	}
	// Gate appends/verification are unaffected during the S3 outage.
	more := fx.appendEvents(t, ctx, "acme", 1)
	if len(more) != 1 || more[0].Seq != 3 {
		t.Fatalf("append during outage = %+v", more)
	}
	reports, err := events.Verify(ctx, fx.app, "acme")
	if err != nil || len(reports) != 1 || !reports[0].OK() || reports[0].Events != 3 {
		t.Errorf("verify during mirror failure = %+v %v", reports, err)
	}
	code, _ := proc.stop(t, syscall.SIGTERM)
	if code != 0 {
		t.Errorf("mirror exit code after SIGTERM = %d, want 0; stderr=%s", code, proc.stderr.String())
	}
	stderrAll := proc.stderr.String()
	if strings.Contains(stderrAll, cmdMirrorSecret) || strings.Contains(stderrAll, cmdMirrorKey) || strings.Contains(stderrAll, cmdMirrorToken) ||
		strings.Contains(stderrAll, "cmd-event-body-CANARY") || strings.Contains(stderrAll, "Authorization") {
		t.Errorf("failure logs leaked secret/body: %s", stderrAll)
	}
	if !strings.Contains(stderrAll, "mirror failure") || !strings.Contains(stderrAll, "mirror retry") {
		t.Errorf("logs missing sanitized failure/retry lines: %s", stderrAll)
	}
}
