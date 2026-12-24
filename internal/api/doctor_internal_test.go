package api

import (
	"errors"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/bulkhead-labs/merge-checkers/internal/doctor"
)

func validDoctorReportFinding() doctor.ReportFinding {
	return doctor.ReportFinding{
		ID:       "MC-D-002",
		Scope:    "repo",
		Target:   "acme/app@main",
		Severity: "high",
		Status:   "finding",
		Evidence: "required status check merge-checkers is not configured",
		Expected: "the required status check context merge-checkers is configured",
		Fix:      "run mc enforce for this repository/branch and apply the generated gh api commands",
	}
}

func TestDoctorReportToAPICapsFieldsAndRejectsOversizedReports(t *testing.T) {
	t.Run("normal report accepted", func(t *testing.T) {
		out, err := doctorReportToAPI(doctor.Report{
			Schema:   doctor.ReportSchema,
			Findings: []doctor.ReportFinding{validDoctorReportFinding()},
		})
		if err != nil {
			t.Fatalf("doctorReportToAPI normal: %v", err)
		}
		if out.Schema != "mc-doctor-report-v1" || len(out.Findings) != 1 {
			t.Fatalf("out = %+v", out)
		}
		if out.Findings[0].Evidence != "required status check merge-checkers is not configured" {
			t.Errorf("evidence = %q", out.Findings[0].Evidence)
		}
	})

	t.Run("long fields are sanitized and capped per field", func(t *testing.T) {
		f := validDoctorReportFinding()
		f.Target = strings.Repeat("é", MaxDoctorFieldBytes)
		f.Evidence = strings.Repeat("x", MaxDoctorFieldBytes*4)
		f.Expected = strings.Repeat("\x01", MaxDoctorFieldBytes*4)
		f.Fix = "ok\xff" + strings.Repeat("y", MaxDoctorFieldBytes)
		out, err := doctorReportToAPI(doctor.Report{Schema: doctor.ReportSchema, Findings: []doctor.ReportFinding{f}})
		if err != nil {
			t.Fatalf("doctorReportToAPI capped: %v", err)
		}
		got := out.Findings[0]
		for name, value := range map[string]string{
			"target": got.Target, "evidence": got.Evidence, "expected": got.Expected, "fix": got.Fix,
		} {
			if len(value) > MaxDoctorFieldBytes {
				t.Errorf("%s length = %d, want <= %d", name, len(value), MaxDoctorFieldBytes)
			}
			if !utf8.ValidString(value) {
				t.Errorf("%s is invalid UTF-8", name)
			}
		}
	})

	t.Run("too many findings fails closed", func(t *testing.T) {
		findings := make([]doctor.ReportFinding, 0, MaxDoctorFindings+1)
		for i := 0; i <= MaxDoctorFindings; i++ {
			findings = append(findings, validDoctorReportFinding())
		}
		if _, err := doctorReportToAPI(doctor.Report{Schema: doctor.ReportSchema, Findings: findings}); !errors.Is(err, ErrInternal) {
			t.Errorf("over-count err = %v, want ErrInternal", err)
		}
	})

	t.Run("oversized serialized report fails closed", func(t *testing.T) {
		// Control characters expand to six-byte JSON escapes after the field
		// cap, so the capped 253-finding report still exceeds 1 MiB.
		f := validDoctorReportFinding()
		f.Target = strings.Repeat("\x01", MaxDoctorFieldBytes)
		f.Evidence = strings.Repeat("\x01", MaxDoctorFieldBytes)
		f.Expected = strings.Repeat("\x01", MaxDoctorFieldBytes)
		f.Fix = strings.Repeat("\x01", MaxDoctorFieldBytes)
		findings := make([]doctor.ReportFinding, 0, MaxDoctorFindings)
		for i := 0; i < MaxDoctorFindings; i++ {
			findings = append(findings, f)
		}
		if _, err := doctorReportToAPI(doctor.Report{Schema: doctor.ReportSchema, Findings: findings}); !errors.Is(err, ErrInternal) {
			t.Errorf("oversized report err = %v, want ErrInternal", err)
		}
	})
}
