package httpapi

import (
	"net/http"
	"regexp"

	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
)

// M2 API stubs. Every operation declared in api/openapi.yaml has a handler;
// the 18 operations not backed yet return 501 problem+json not_implemented
// after the credential gate (Server.Auth) and the parameter checks below.
// Request bodies are deliberately not decoded: no business logic, state or
// key operation exists until #54-#59 back each operation.

var (
	releaseRequestID  = regexp.MustCompile(`^rrq_[0-9a-f]{32}$`)
	proposalIDPattern = regexp.MustCompile(`^prp_[0-9a-f]{32}$`)
)

// validCredentialID checks the spec pattern ^[A-Za-z0-9_-]{1,1365}$ without
// a compiled regexp (Go's regexp caps repeat counts at 1000).
func validCredentialID(s string) bool {
	if len(s) < 1 || len(s) > 1365 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '-' {
			continue
		}
		return false
	}
	return true
}

func writeNotImplemented(w http.ResponseWriter) {
	writeProblem(w, http.StatusNotImplemented, apigen.ProblemCodeNotImplemented, "operation is not implemented")
}

func invalidParameter(w http.ResponseWriter) {
	writeProblem(w, http.StatusBadRequest, apigen.ProblemCodeInvalidParameter, "invalid request parameter")
}

// BeginSignIn serves POST /v1/auth/sign-in/begin.
func (s *Server) BeginSignIn(w http.ResponseWriter, r *http.Request, params apigen.BeginSignInParams) {
	writeNotImplemented(w)
}

// FinishSignIn serves POST /v1/auth/sign-in/finish.
func (s *Server) FinishSignIn(w http.ResponseWriter, r *http.Request, params apigen.FinishSignInParams) {
	writeNotImplemented(w)
}

// GetSession serves GET /v1/session.
func (s *Server) GetSession(w http.ResponseWriter, r *http.Request) {
	writeNotImplemented(w)
}

// EndSession serves DELETE /v1/session.
func (s *Server) EndSession(w http.ResponseWriter, r *http.Request, params apigen.EndSessionParams) {
	writeNotImplemented(w)
}

// BeginEnrollGitHubLink serves POST /v1/enroll/github/start.
func (s *Server) BeginEnrollGitHubLink(w http.ResponseWriter, r *http.Request, params apigen.BeginEnrollGitHubLinkParams) {
	writeNotImplemented(w)
}

// FinishEnrollGitHubLink serves POST /v1/enroll/github/finish.
func (s *Server) FinishEnrollGitHubLink(w http.ResponseWriter, r *http.Request, params apigen.FinishEnrollGitHubLinkParams) {
	writeNotImplemented(w)
}

// CreateEnrollInvite serves POST /v1/enroll/invites.
func (s *Server) CreateEnrollInvite(w http.ResponseWriter, r *http.Request, params apigen.CreateEnrollInviteParams) {
	writeNotImplemented(w)
}

// RedeemEnrollInvite serves POST /v1/enroll/redeem.
func (s *Server) RedeemEnrollInvite(w http.ResponseWriter, r *http.Request, params apigen.RedeemEnrollInviteParams) {
	writeNotImplemented(w)
}

// FinishEnroll serves POST /v1/enroll/register.
func (s *Server) FinishEnroll(w http.ResponseWriter, r *http.Request, params apigen.FinishEnrollParams) {
	writeNotImplemented(w)
}

// ListKeys serves GET /v1/keys.
func (s *Server) ListKeys(w http.ResponseWriter, r *http.Request) {
	writeNotImplemented(w)
}

// RevokeKey serves POST /v1/keys/{credential_id}/revoke.
func (s *Server) RevokeKey(w http.ResponseWriter, r *http.Request, credentialID string, params apigen.RevokeKeyParams) {
	if !validCredentialID(credentialID) {
		invalidParameter(w)
		return
	}
	writeNotImplemented(w)
}

// CreateReleaseRequest serves POST /v1/release-requests.
func (s *Server) CreateReleaseRequest(w http.ResponseWriter, r *http.Request, params apigen.CreateReleaseRequestParams) {
	writeNotImplemented(w)
}

// GetReleaseRequest serves GET /v1/release-requests/{request_id}.
func (s *Server) GetReleaseRequest(w http.ResponseWriter, r *http.Request, requestID string) {
	if !releaseRequestID.MatchString(requestID) {
		invalidParameter(w)
		return
	}
	writeNotImplemented(w)
}

// ApproveReleaseRequest serves POST /v1/release-requests/{request_id}/approve.
func (s *Server) ApproveReleaseRequest(w http.ResponseWriter, r *http.Request, requestID string, params apigen.ApproveReleaseRequestParams) {
	if !releaseRequestID.MatchString(requestID) {
		invalidParameter(w)
		return
	}
	writeNotImplemented(w)
}

// CreateProposal serves POST /v1/proposals.
func (s *Server) CreateProposal(w http.ResponseWriter, r *http.Request, params apigen.CreateProposalParams) {
	writeNotImplemented(w)
}

// ListProposals serves GET /v1/proposals.
func (s *Server) ListProposals(w http.ResponseWriter, r *http.Request, params apigen.ListProposalsParams) {
	if params.Limit != nil && (*params.Limit < 1 || *params.Limit > 100) {
		invalidParameter(w)
		return
	}
	if params.Status != nil && !params.Status.Valid() {
		invalidParameter(w)
		return
	}
	writeNotImplemented(w)
}

// GetProposal serves GET /v1/proposals/{proposal_id}.
func (s *Server) GetProposal(w http.ResponseWriter, r *http.Request, proposalID string) {
	if !proposalIDPattern.MatchString(proposalID) {
		invalidParameter(w)
		return
	}
	writeNotImplemented(w)
}

// ApproveProposal serves POST /v1/proposals/{proposal_id}/approve.
func (s *Server) ApproveProposal(w http.ResponseWriter, r *http.Request, proposalID string, params apigen.ApproveProposalParams) {
	if !proposalIDPattern.MatchString(proposalID) {
		invalidParameter(w)
		return
	}
	writeNotImplemented(w)
}
