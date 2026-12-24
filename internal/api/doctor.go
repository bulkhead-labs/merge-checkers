package api

import (
	"context"
	"strings"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
	"github.com/bulkhead-labs/merge-checkers/internal/doctor"
)

// doctorRunTimeout bounds one runDoctor request, including every signer and
// GitHub read it makes. Read gaps within the bound report unknown, never ok.
const doctorRunTimeout = 30 * time.Second

// RunDoctorParams are the validated inputs to RunDoctor.
type RunDoctorParams struct {
	Repo     string
	Branches []string
}

// RunDoctor runs the org/repo doctor report for the caller's organization
// using the existing signer doctor-purpose read token per repository. The
// repo owner must equal the principal's org, branches must be valid and
// unique, and malformed input is ErrInvalidParameter. Missing GitHub or
// signer dependencies fail closed with ErrInternal. Read-only: no report
// caching, events or writes.
func (s *Service) RunDoctor(ctx context.Context, p Principal, params RunDoctorParams) (apigen.DoctorReport, error) {
	if err := authorize(p, ScopeRead); err != nil {
		return apigen.DoctorReport{}, err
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
	if err := s.CheckScope(ctx, p, ScopeRead); err != nil {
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
	if report.Schema != doctor.ReportSchema {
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
		findings = append(findings, apigen.DoctorFinding{
			Id:         f.ID,
			Scope:      f.Scope,
			Target:     f.Target,
			Severity:   f.Severity,
			Status:     f.Status,
			Evidence:   f.Evidence,
			Expected:   f.Expected,
			Fix:        f.Fix,
			PersonOnly: f.PersonOnly,
		})
	}
	return apigen.DoctorReport{Schema: apigen.McDoctorReportV1, Findings: findings}, nil
}
