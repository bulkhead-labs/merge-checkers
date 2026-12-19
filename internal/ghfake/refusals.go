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
