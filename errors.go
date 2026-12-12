package latchberry

import (
	"errors"
	"fmt"
)

// Error is the only error type returned by this package. Code is a stable,
// machine-readable string.
//
// SDK-side codes are upper case: BAD_SIGNATURE, NONCE_MISMATCH,
// PRODUCT_MISMATCH, FINGERPRINT_MISMATCH, CLOCK_SKEW, BAD_RESPONSE,
// NETWORK_ERROR, BAD_WEBHOOK_SIGNATURE, INVALID_ARGUMENT. API errors keep the
// server's lower case codes: unauthorized, forbidden, not_found,
// invalid_request, conflict, rate_limited, plan_limit, server_error.
type Error struct {
	Code    string
	Message string
	Status  int    // HTTP status for API errors, 0 otherwise
	Field   string // offending field for invalid_request errors
	Body    any    // parsed error body, if any
	cause   error
}

func (e *Error) Error() string {
	if e.Message == "" || e.Message == e.Code {
		return "latchberry: [" + e.Code + "]"
	}
	return fmt.Sprintf("latchberry: [%s] %s", e.Code, e.Message)
}

// Unwrap returns the underlying transport error, if any.
func (e *Error) Unwrap() error { return e.cause }

// IsNetwork reports whether the server could not be reached or was
// temporarily failing (connection error, timeout, HTTP 429 or 5xx). The
// client falls back to the cached lease only for these.
func (e *Error) IsNetwork() bool {
	return e.Code == "NETWORK_ERROR" || e.Status == 429 || e.Status >= 500
}

// IsSignature reports whether the response, file or cache entry failed a
// cryptographic or binding check.
func (e *Error) IsSignature() bool {
	switch e.Code {
	case "BAD_SIGNATURE", "NONCE_MISMATCH", "PRODUCT_MISMATCH", "FINGERPRINT_MISMATCH", "CLOCK_SKEW":
		return true
	}
	return false
}

// AsError extracts a *Error from err (nil if err is not one).
func AsError(err error) *Error {
	var e *Error
	if errors.As(err, &e) {
		return e
	}
	return nil
}

// ErrorCode returns the Code of a *Error, or "" for other errors and nil.
func ErrorCode(err error) string {
	if e := AsError(err); e != nil {
		return e.Code
	}
	return ""
}

func sigErr(code, msg string) *Error { return &Error{Code: code, Message: msg} }
