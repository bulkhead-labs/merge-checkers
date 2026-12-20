package webauthn

// Reason is a stable failure code from the closed set below.
type Reason string

const (
	ReasonInvalidExpectation           Reason = "invalid_expectation"
	ReasonCredentialMismatch           Reason = "credential_mismatch"
	ReasonMalformedClientData          Reason = "malformed_client_data"
	ReasonWrongType                    Reason = "wrong_type"
	ReasonChallengeMismatch            Reason = "challenge_mismatch"
	ReasonWrongOrigin                  Reason = "wrong_origin"
	ReasonCrossOrigin                  Reason = "cross_origin"
	ReasonUnsupportedClientData        Reason = "unsupported_client_data"
	ReasonMalformedAuthenticatorData   Reason = "malformed_authenticator_data"
	ReasonUnsupportedAuthenticatorData Reason = "unsupported_authenticator_data"
	ReasonRPIDMismatch                 Reason = "rp_id_mismatch"
	ReasonUserNotPresent               Reason = "user_not_present"
	ReasonUserNotVerified              Reason = "user_not_verified"
	ReasonUnsupportedAlgorithm         Reason = "unsupported_algorithm"
	ReasonMalformedPublicKey           Reason = "malformed_public_key"
	ReasonMalformedSignature           Reason = "malformed_signature"
	ReasonBadSignature                 Reason = "bad_signature"
	ReasonBackupEligibleMismatch       Reason = "backup_eligible_mismatch"
	ReasonCounterRegression            Reason = "counter_regression"
)

// Error is every failure returned by VerifyAssertion. Its Reason is one of
// the constants above; errors.Is works with the Err* sentinels.
type Error struct {
	Reason Reason
}

func (e *Error) Error() string {
	if e == nil {
		return "webauthn: <nil>"
	}
	return "webauthn: " + string(e.Reason)
}

// Is reports whether target is an *Error with the same Reason.
func (e *Error) Is(target error) bool {
	other, ok := target.(*Error)
	return ok && other != nil && e != nil && other.Reason == e.Reason
}

// Sentinels for errors.Is and errors.As.
var (
	ErrInvalidExpectation           = &Error{Reason: ReasonInvalidExpectation}
	ErrCredentialMismatch           = &Error{Reason: ReasonCredentialMismatch}
	ErrMalformedClientData          = &Error{Reason: ReasonMalformedClientData}
	ErrWrongType                    = &Error{Reason: ReasonWrongType}
	ErrChallengeMismatch            = &Error{Reason: ReasonChallengeMismatch}
	ErrWrongOrigin                  = &Error{Reason: ReasonWrongOrigin}
	ErrCrossOrigin                  = &Error{Reason: ReasonCrossOrigin}
	ErrUnsupportedClientData        = &Error{Reason: ReasonUnsupportedClientData}
	ErrMalformedAuthenticatorData   = &Error{Reason: ReasonMalformedAuthenticatorData}
	ErrUnsupportedAuthenticatorData = &Error{Reason: ReasonUnsupportedAuthenticatorData}
	ErrRPIDMismatch                 = &Error{Reason: ReasonRPIDMismatch}
	ErrUserNotPresent               = &Error{Reason: ReasonUserNotPresent}
	ErrUserNotVerified              = &Error{Reason: ReasonUserNotVerified}
	ErrUnsupportedAlgorithm         = &Error{Reason: ReasonUnsupportedAlgorithm}
	ErrMalformedPublicKey           = &Error{Reason: ReasonMalformedPublicKey}
	ErrMalformedSignature           = &Error{Reason: ReasonMalformedSignature}
	ErrBadSignature                 = &Error{Reason: ReasonBadSignature}
	ErrBackupEligibleMismatch       = &Error{Reason: ReasonBackupEligibleMismatch}
	ErrCounterRegression            = &Error{Reason: ReasonCounterRegression}
)

// AllReasons returns every Reason in the closed set.
func AllReasons() []Reason {
	return []Reason{
		ReasonInvalidExpectation,
		ReasonCredentialMismatch,
		ReasonMalformedClientData,
		ReasonWrongType,
		ReasonChallengeMismatch,
		ReasonWrongOrigin,
		ReasonCrossOrigin,
		ReasonUnsupportedClientData,
		ReasonMalformedAuthenticatorData,
		ReasonUnsupportedAuthenticatorData,
		ReasonRPIDMismatch,
		ReasonUserNotPresent,
		ReasonUserNotVerified,
		ReasonUnsupportedAlgorithm,
		ReasonMalformedPublicKey,
		ReasonMalformedSignature,
		ReasonBadSignature,
		ReasonBackupEligibleMismatch,
		ReasonCounterRegression,
	}
}

func fail(reason Reason) error {
	return &Error{Reason: reason}
}
