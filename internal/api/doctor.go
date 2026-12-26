package api

import (
	"context"
	"encoding/json"
	"strings"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
	"github.com/bulkhead-labs/merge-checkers/internal/authz"
	"github.com/bulkhead-labs/merge-checkers/internal/doctor"
)

// doctorRunTimeout bounds one runDoctor request, including every signer and
// GitHub read it makes. Read gaps within the bound report unknown, never ok.
const doctorRunTimeout = 30 * time.Second

// Doctor report bounds. Each branch costs two GitHub reads and up to five
// findings, so a hard branch cap bounds GitHub rate-limit amplification, CPU
// and memory for every runDoctor caller (HTTP, session and MCP).
const (
	// MaxDoctorBranches is the largest number of branches one RunDoctor call
	// may diagnose.
	MaxDoctorBranches = 50
	// MaxDoctorFindings is the closed probe ceiling for a report: seven branch
	// probes per branch (001, 002, 003, 004, 005, 013, 014) plus MC-D-010,
	// MC-D-011 and MC-D-012.
	MaxDoctorFindings = MaxDoctorBranches*7 + 3
	// MaxDoctorFieldBytes bounds each untrusted text field in a DoctorReport.
	MaxDoctorFieldBytes = 512
	// MaxDoctorReportBytes bounds the serialized DoctorReport body. A report
	// that would exceed it fails closed with ErrInternal instead of returning
	// an unbounded response.
	MaxDoctorReportBytes = 1 << 20
)

// RunDoctorParams are the validated inputs to RunDoctor.
type RunDoctorParams struct {
	Repo     string
	Branches []string
}

// RunDoctor runs the org/repo doctor report for the caller's organization
// using the existing signer doctor-purpose read token per repository. The
// repo owner must equal the principal's org, branches must be valid, unique
// and at most MaxDoctorBranches, and malformed input is ErrInvalidParameter.
// Missing GitHub or signer dependencies fail closed with ErrInternal. The
// returned report is bounded in field size, finding count and serialized
// bytes; an oversized report fails closed with ErrInternal. Read-only: no
// report caching, events or writes.
func (s *Service) RunDoctor(ctx context.Context, p Principal, params RunDoctorParams) (apigen.DoctorReport, error) {
	if err := authorize(p, authz.PermissionGateRead); err != nil {
		return apigen.DoctorReport{}, err
	}
	if len(params.Branches) > MaxDoctorBranches {
		return apigen.DoctorReport{}, ErrInvalidParameter
	}
	if params.Repo != "" {
		if !doctor.ValidRepo(params.Repo) {
			return apigen.DoctorReport{}, ErrInvalidParameter
		}
		owner, _, _ := strings.Cut(params.Repo, "/")
		if !strings.EqualFold(owner, p.Org) {
			return apigen.DoctorReport{}, ErrInvalidParameter
		}
	}
	seenBranches := make(map[string]bool, len(params.Branches))
	for _, branch := range params.Branches {
		if !doctor.ValidBranch(branch) || seenBranches[branch] {
			return apigen.DoctorReport{}, ErrInvalidParameter
		}
		seenBranches[branch] = true
	}
	if err := s.RequirePermission(ctx, p, authz.PermissionGateRead); err != nil {
		return apigen.DoctorReport{}, err
	}
	if s.doctorClient == nil || s.doctorTokens == nil {
		return apigen.DoctorReport{}, ErrInternal
	}
	runCtx, cancel := context.WithTimeout(ctx, doctorRunTimeout)
	defer cancel()
	report, err := doctor.Run(runCtx, doctor.Request{
		Org:      p.Org,
		Repo:     params.Repo,
		Branches: params.Branches,
		AppID:    s.doctorAppID,
		Client:   s.doctorClient,
		Tokens:   s.doctorTokens,
	})
	if err != nil {
		return apigen.DoctorReport{}, ErrInternal
	}
	return doctorReportToAPI(report)
}

func doctorReportToAPI(report doctor.Report) (apigen.DoctorReport, error) {
	if report.Schema != doctor.ReportSchema || len(report.Findings) > MaxDoctorFindings {
		return apigen.DoctorReport{}, ErrInternal
	}
	findings := make([]apigen.DoctorFinding, 0, len(report.Findings))
	for _, f := range report.Findings {
		switch f.Scope {
		case "org", "repo":
		default:
			return apigen.DoctorReport{}, ErrInternal
		}
		switch f.Severity {
		case "high", "medium", "low":
		default:
			return apigen.DoctorReport{}, ErrInternal
		}
		switch f.Status {
		case "ok", "finding", "unknown":
		default:
			return apigen.DoctorReport{}, ErrInternal
		}
		target, _ := sanitizeAndCapUTF8(f.Target, MaxDoctorFieldBytes)
		evidence, _ := sanitizeAndCapUTF8(f.Evidence, MaxDoctorFieldBytes)
		expected, _ := sanitizeAndCapUTF8(f.Expected, MaxDoctorFieldBytes)
		fix, _ := sanitizeAndCapUTF8(f.Fix, MaxDoctorFieldBytes)
		findings = append(findings, apigen.DoctorFinding{
			Id:         f.ID,
			Scope:      f.Scope,
			Target:     target,
			Severity:   f.Severity,
			Status:     f.Status,
			Evidence:   evidence,
			Expected:   expected,
			Fix:        fix,
			PersonOnly: f.PersonOnly,
		})
	}
	out := apigen.DoctorReport{Schema: apigen.McDoctorReportV1, Findings: findings}
	data, err := json.Marshal(out)
	if err != nil || len(data) > MaxDoctorReportBytes {
		return apigen.DoctorReport{}, ErrInternal
	}
	return out, nil
}
