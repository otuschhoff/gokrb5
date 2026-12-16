// Package krberror provides typed Kerberos error categories and helpers for gokrb5.
package krberror

import (
	"errors"
	"fmt"

	"github.com/otuschhoff/gokrb5/v9/iana/ntstatus"
)

// Category sentinel errors for use with [errors.Is].
var (
	ErrEncoding   = errors.New("encoding error")
	ErrNetworking = errors.New("networking error")
	ErrDecrypting = errors.New("decrypting error")
	ErrEncrypting = errors.New("encrypting error")
	ErrChecksum   = errors.New("checksum error")
	ErrKRBMsg     = errors.New("kerberos message handling error")
	ErrConfig     = errors.New("configuration error")
	ErrKDC        = errors.New("KDC error")

	// ErrDelegationNotPermitted indicates that S4U2proxy policy rejected delegation.
	ErrDelegationNotPermitted = errors.New("delegation not permitted")
	// ErrProtocolTransitionNotPermitted indicates that S4U2self policy rejected protocol transition.
	ErrProtocolTransitionNotPermitted = errors.New("protocol transition not permitted")
)

// PolicyError classifies an S4U policy failure while retaining the KDC error.
type PolicyError struct {
	Kind  error
	Cause error
}

func (e PolicyError) Error() string {
	return fmt.Sprintf("%s: %v", e.Kind, e.Cause)
}

// Unwrap returns the underlying KDC error.
func (e PolicyError) Unwrap() error { return e.Cause }

// Is matches the policy classification or any wrapped error.
func (e PolicyError) Is(target error) bool {
	return target == e.Kind || errors.Is(e.Cause, target)
}

type ntStatusProvider interface {
	error
	NTStatus() (ntstatus.Code, bool)
}

// NTStatus returns an extended status carried by the KDC error.
func (e PolicyError) NTStatus() (ntstatus.Code, bool) {
	if provider, ok := errors.AsType[ntStatusProvider](e.Cause); ok {
		return provider.NTStatus()
	}
	return 0, false
}

// NewPolicyError classifies an S4U policy failure.
func NewPolicyError(kind, cause error) error {
	return PolicyError{Kind: kind, Cause: cause}
}

// Error is a structured Kerberos error carrying a category sentinel (Kind),
// descriptive message, and optional underlying cause.
type Error struct {
	Kind    error
	Message string
	Cause   error
}

// New creates a categorized Kerberos error without an underlying cause.
func New(kind error, message string) error {
	return &Error{Kind: kind, Message: message, Cause: nil}
}

// Newf creates a categorized Kerberos error with a formatted message.
// With no arguments, format is used as literal text.
func Newf(kind error, format string, args ...any) error {
	if len(args) > 0 {
		format = fmt.Sprintf(format, args...)
	}
	return &Error{Kind: kind, Message: format, Cause: nil}
}

// Wrap wraps err with a Kerberos error category and context message.
func Wrap(kind, err error, format string, args ...any) error {
	if len(args) > 0 {
		format = fmt.Sprintf(format, args...)
	}
	return &Error{Kind: kind, Message: format, Cause: err}
}

func (e *Error) Error() string {
	if e == nil {
		return "<nil>"
	}
	var prefix string
	if e.Kind != nil {
		prefix = e.Kind.Error()
	}
	switch {
	case prefix != "" && e.Message != "" && e.Cause != nil:
		return fmt.Sprintf("%s: %s: %v", prefix, e.Message, e.Cause)
	case prefix != "" && e.Message != "":
		return fmt.Sprintf("%s: %s", prefix, e.Message)
	case prefix != "" && e.Cause != nil:
		return fmt.Sprintf("%s: %v", prefix, e.Cause)
	case e.Message != "" && e.Cause != nil:
		return fmt.Sprintf("%s: %v", e.Message, e.Cause)
	case e.Message != "":
		return e.Message
	case e.Cause != nil:
		return e.Cause.Error()
	default:
		return prefix
	}
}

// Unwrap returns the underlying cause error.
func (e *Error) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Cause
}

// Is matches target against e.Kind.
func (e *Error) Is(target error) bool {
	if e == nil || e.Kind == nil {
		return false
	}
	return target == e.Kind
}

// NTStatus returns an MS-KILE extended status exposed by the wrapped cause.
func (e *Error) NTStatus() (ntstatus.Code, bool) {
	if e == nil {
		return 0, false
	}
	if provider, ok := errors.AsType[ntStatusProvider](e.Cause); ok {
		return provider.NTStatus()
	}
	return 0, false
}
