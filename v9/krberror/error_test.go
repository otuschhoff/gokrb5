package krberror

import (
	"errors"
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/otuschhoff/gokrb5/v9/iana/ntstatus"
)

func TestWrapAndSentinels(t *testing.T) {
	t.Parallel()

	cause := errors.New("an error")
	err := Wrap(ErrKDC, cause, "some text")
	assert.Equal(t, "KDC error: some text: an error", err.Error())
	assert.ErrorIs(t, err, ErrKDC)
	assert.ErrorIs(t, err, cause)

	formatted := Wrap(ErrEncoding, cause, "arg1=%d arg2=%s", 123, "arg")
	assert.Equal(t, "encoding error: arg1=123 arg2=arg: an error", formatted.Error())
	assert.ErrorIs(t, formatted, ErrEncoding)
	assert.ErrorIs(t, formatted, cause)

	outer := Wrap(ErrKRBMsg, formatted, "outer")
	assert.ErrorIs(t, outer, ErrKRBMsg)
	assert.ErrorIs(t, outer, ErrEncoding)
	assert.ErrorIs(t, outer, cause)
}

func TestWrapPreservesInterveningWrapper(t *testing.T) {
	t.Parallel()

	cause := errors.New("injected decoding failure")
	inner := Wrap(ErrEncoding, cause, "decode")
	wrapper := fmt.Errorf("outer context: %w", inner)
	result := Wrap(ErrNetworking, wrapper, "exchange")
	assert.ErrorIs(t, result, cause)
	assert.ErrorIs(t, result, wrapper)
	assert.ErrorIs(t, result, ErrEncoding)
	assert.ErrorIs(t, result, ErrNetworking)
	assert.Contains(t, result.Error(), "outer context")

	typed, ok := errors.AsType[*Error](result)
	require.True(t, ok)
	assert.Equal(t, ErrNetworking, typed.Kind)
}

type statusError struct{}

func (statusError) Error() string { return "KDC error" }
func (statusError) NTStatus() (ntstatus.Code, bool) {
	return ntstatus.STATUS_ACCOUNT_DISABLED, true
}

func TestErrorNTStatus(t *testing.T) {
	t.Parallel()

	err := Wrap(ErrKDC, statusError{}, "KDC rejected request")
	typed, ok := errors.AsType[*Error](err)
	require.True(t, ok)
	status, found := typed.NTStatus()
	if !found || status != ntstatus.STATUS_ACCOUNT_DISABLED {
		t.Fatalf("NTStatus = %v, %v", status, found)
	}
}

func TestPolicyErrorContracts(t *testing.T) {
	t.Parallel()

	cause := statusError{}
	err := NewPolicyError(ErrDelegationNotPermitted, cause)
	assert.EqualError(t, err, "delegation not permitted: KDC error")
	assert.ErrorIs(t, err, ErrDelegationNotPermitted)
	assert.ErrorIs(t, err, cause)
	var policy PolicyError
	require.ErrorAs(t, err, &policy)
	assert.IsType(t, policy, err)
	assert.ErrorIs(t, policy.Unwrap(), cause)
	status, ok := policy.NTStatus()
	if !ok || status != ntstatus.STATUS_ACCOUNT_DISABLED {
		t.Fatalf("policy NTStatus = %v, %v", status, ok)
	}
}

func TestPolicyErrorWithoutNTStatus(t *testing.T) {
	t.Parallel()

	cause := errors.New("denied")
	err := NewPolicyError(ErrProtocolTransitionNotPermitted, cause)
	assert.ErrorIs(t, err, ErrProtocolTransitionNotPermitted)
	var policy PolicyError
	require.ErrorAs(t, err, &policy)
	assert.IsType(t, policy, err)
	assert.ErrorIs(t, policy.Unwrap(), cause)
	if status, ok := policy.NTStatus(); ok || status != 0 {
		t.Fatalf("missing NTStatus = %v, %v", status, ok)
	}
}

func TestErrorConstructorsAndMissingStatus(t *testing.T) {
	t.Parallel()

	err := New(ErrConfig, "invalid configuration")
	assert.EqualError(t, err, "configuration error: invalid configuration")
	assert.ErrorIs(t, err, ErrConfig)
	typed, ok := errors.AsType[*Error](err)
	require.True(t, ok)
	assert.NoError(t, typed.Unwrap())
	if status, found := typed.NTStatus(); found || status != 0 {
		t.Fatalf("missing NTStatus = %v, %v", status, found)
	}

	formatted := Newf(ErrEncoding, "bad field %d", 3)
	assert.EqualError(t, formatted, "encoding error: bad field 3")
	assert.ErrorIs(t, formatted, ErrEncoding)
}

func TestNewfFormatting(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		name     string
		format   string
		args     []any
		wantText string
	}{
		{
			name:     "no arguments preserves percent signs",
			format:   "literal %d and %%",
			args:     []any{},
			wantText: "encoding error: literal %d and %%",
		},
		{
			name:     "arguments expand directives",
			format:   "field %d uses %%",
			args:     []any{3},
			wantText: "encoding error: field 3 uses %",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			err := Newf(ErrEncoding, tt.format, tt.args...)
			assert.EqualError(t, err, tt.wantText)
			assert.ErrorIs(t, err, ErrEncoding)
		})
	}
}
