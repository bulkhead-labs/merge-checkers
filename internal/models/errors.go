package models

import (
	"errors"
)

// Stable model error codes. They never contain response bodies, request
// headers or API keys.
//
// The codes prefixed as legacy were introduced by #71 PR 3 and are preserved
// for mc eval real-mode compatibility. The M3 model-check codes are the
// closed set documented in docs/spec/model-checks.md; missing/null usage is
// usage_missing (legacy missing_usage), while present malformed/negative/
// overflow usage is invalid_usage in both Complete and legacy Generate.
const (
	// #71 transport/eval codes (preserved).
	CodeMissingUsage     = "missing_usage"
	CodeInvalidUsage     = "invalid_usage"
	CodeResponseTooLarge = "response_too_large"
	CodeInvalidRequest   = "invalid_request"
	CodeInvalidBaseURL   = "invalid_base_url"
	CodeInvalidAPIKey    = "invalid_api_key"
	CodeCanceled         = "canceled"

	// M3 model-check codes.
	CodeModelKeyUnavailable    = "model_key_unavailable"
	CodeModelHostNotAllowed    = "model_host_not_allowed"
	CodeModelConfigInvalid     = "model_config_invalid"
	CodeInputUnreadable        = "input_unreadable"
	CodeInputInvalid           = "input_invalid"
	CodeInputTooLarge          = "input_too_large"
	CodeRateLimited            = "rate_limited"
	CodeSpendCapExceeded       = "spend_cap_exceeded"
	CodeModelTimeout           = "model_timeout"
	CodeProviderFault          = "provider_fault"
	CodeAuthFailed             = "auth_failed"
	CodeRefusal                = "refusal"
	CodeInvalidOutput          = "invalid_output"
	CodeUsageMissing           = "usage_missing"
	CodeModelRunnerUnavailable = "model_runner_unavailable"
)

// Error is a classified client error that is not a model verdict. Code is a
// stable code; Error() never includes secrets, headers or provider bodies.
// HTTPStatus, when non-zero, is the provider HTTP status. structuredUnsupported
// records that the provider explicitly reported the requested structured
// output mode as unsupported (used by the capability probe without exposing
// provider text).
type Error struct {
	Code       string
	HTTPStatus int

	structuredUnsupported bool
}

func (e *Error) Error() string {
	if e == nil || e.Code == "" {
		return "models: model error"
	}
	return "models: " + e.Code
}

// HTTPStatusClass returns "4xx", "5xx" or "" for the error's provider status.
func (e *Error) HTTPStatusClass() string {
	if e == nil || e.HTTPStatus == 0 {
		return ""
	}
	switch {
	case e.HTTPStatus >= 400 && e.HTTPStatus < 500:
		return "4xx"
	case e.HTTPStatus >= 500 && e.HTTPStatus < 600:
		return "5xx"
	default:
		return ""
	}
}

// IsStructuredUnsupported reports whether err is a models error in which the
// provider explicitly reported structured output (response_format /
// json_schema / output_config.format) as unsupported.
func IsStructuredUnsupported(err error) bool {
	var me *Error
	if errors.As(err, &me) {
		return me.structuredUnsupported
	}
	return false
}

// AsError returns the *Error in err, if any.
func AsError(err error) (*Error, bool) {
	var me *Error
	if errors.As(err, &me) {
		return me, true
	}
	return nil, false
}

func newError(code string, status int) *Error {
	return &Error{Code: code, HTTPStatus: status}
}
