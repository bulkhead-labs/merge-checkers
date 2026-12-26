package ghfake

import (
	"fmt"
	"net/http"
)

// Refusal messages and statuses live in one place so nightly parity with real
// GitHub (M5) can adjust them without touching auth logic.
var (
	refusalMissingAuth       = newAPIError(http.StatusUnauthorized, "Requires authentication")
	refusalBadCredentials    = newAPIError(http.StatusUnauthorized, "Bad credentials")
	refusalBadJWT            = newAPIError(http.StatusUnauthorized, "A JSON web token could not be decoded")
	refusalNotFound          = notFound()
	refusalNotAccessible     = newAPIError(http.StatusForbidden, "Resource not accessible by integration")
	refusalInstallSuspended  = newAPIError(http.StatusForbidden, "This installation has been suspended.")
	refusalUserCheckRun      = newAPIError(http.StatusForbidden, "You must authenticate via a GitHub App.")
	refusalJWTOntInstalled   = newAPIError(http.StatusForbidden, "Resource not accessible by integration")
	refusalOtherAppCheckRun  = newAPIError(http.StatusForbidden, "Resource not accessible by integration")
	refusalPermissionsDenied = newAPIError(http.StatusUnprocessableEntity, "The permissions requested are not granted to this installation.")
	refusalRepoNotInstalled  = newAPIError(http.StatusUnprocessableEntity, "The permissions requested are not granted to this installation.")
)

func refusalPermission(permission, level string) *apiError {
	e := newAPIError(http.StatusForbidden, "Resource not accessible by integration")
	e.Headers = map[string]string{
		"X-Accepted-GitHub-Permissions": fmt.Sprintf("%s=%s", permission, level),
	}
	return e
}

func refusalValidation(resource, field, code string) *apiError {
	e := validationError("Validation Failed", apiErrorItem{Resource: resource, Field: field, Code: code})
	return e
}

func refusalNoCommit(sha string) *apiError {
	return validationError("No commit found for SHA: " + sha)
}

func refusalBadAccept() *apiError {
	return newAPIError(http.StatusUnsupportedMediaType, "Unsupported media type")
}

func refusalBadAPIVersion() *apiError {
	return newAPIError(http.StatusBadRequest, "Invalid X-GitHub-Api-Version header")
}

func refusalAdminRequired() *apiError {
	e := newAPIError(http.StatusForbidden, "Must have admin rights to Repository.")
	e.Headers = map[string]string{"X-Accepted-GitHub-Permissions": "administration=admin"}
	return e
}

// Rule refusal messages. Push returns them as receive-pack ng reasons; the
// API paths return them in the error body; merge wraps them in a 405.
const (
	ruleReasonDelete       = "Cannot delete this branch"
	ruleReasonDeleteTag    = "Cannot delete this tag"
	ruleReasonNonFastFwd   = "Cannot force-push to this branch"
	ruleReasonPullRequest  = "Changes must be made through a pull request."
	ruleReasonEvaluatorErr = "Repository rules could not be evaluated"
	pushDeclinedReason     = "push declined due to repository rule violations"
)

func ruleReasonMergeMethod(method string) string {
	return fmt.Sprintf("Merge method %q is not allowed.", method)
}

func ruleReasonRequiredCheck(context string) string {
	return fmt.Sprintf("Required status check %q is expected.", context)
}

func refusalMergeRuleViolations(reasons []string) *apiError {
	e := newAPIError(http.StatusMethodNotAllowed, "Repository rule violations found")
	for _, r := range reasons {
		e.Errors = append(e.Errors, apiErrorItem{Message: r, Code: "custom"})
	}
	return e
}

func refusalAPIUpdate(reason string) *apiError {
	e := newAPIError(http.StatusUnprocessableEntity, reason)
	return e
}

// OAuth error codes returned by the authorization picker and token endpoint.
// GitHub sends token errors as HTTP 200 with an error field, not an HTTP error.
const (
	oauthErrorIncorrectClientCredentials = "incorrect_client_credentials"
	oauthErrorRedirectURIMismatch        = "redirect_uri_mismatch"
	oauthErrorBadVerificationCode        = "bad_verification_code"
	oauthErrorAccessDenied               = "access_denied"
	oauthErrorDeviceFlowDisabled         = "device_flow_disabled"
)

func oauthErrorDescription(code string) string {
	switch code {
	case oauthErrorIncorrectClientCredentials:
		return "The client_id and/or client_secret passed are incorrect."
	case oauthErrorRedirectURIMismatch:
		return "The redirect_uri MUST match the registered callback URL for this application."
	case oauthErrorBadVerificationCode:
		return "The code passed is incorrect or expired."
	case oauthErrorAccessDenied:
		return "The user has denied your application access."
	case oauthErrorDeviceFlowDisabled:
		return "Device flow is disabled for this application."
	default:
		return "There was a problem with the request."
	}
}

func oauthErrorURI(code string) string {
	switch code {
	case oauthErrorIncorrectClientCredentials:
		return "https://docs.github.com/apps/managing-oauth-apps/troubleshooting-oauth-app-access-token-request-errors/#incorrect-client-credentials"
	case oauthErrorRedirectURIMismatch:
		return "https://docs.github.com/apps/managing-oauth-apps/troubleshooting-oauth-app-access-token-request-errors/#redirect-uri-mismatch"
	case oauthErrorBadVerificationCode:
		return "https://docs.github.com/apps/managing-oauth-apps/troubleshooting-oauth-app-access-token-request-errors/#bad-verification-code"
	case oauthErrorDeviceFlowDisabled:
		return "https://docs.github.com/apps/oauth-apps/building-oauth-apps/authorizing-oauth-apps/#device-flow"
	default:
		return ""
	}
}
