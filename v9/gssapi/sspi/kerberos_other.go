//go:build !windows

package sspi

import (
	"encoding/asn1"
	"io"
	"time"

	"github.com/otuschhoff/gokrb5/v9/gssapi"
	"github.com/otuschhoff/gokrb5/v9/types"
)

var (
	_ gssapi.ContextMechanism      = (*KerberosMechanism)(nil)
	_ gssapi.ContextMechanism      = (*NegotiateMechanism)(nil)
	_ gssapi.Context               = (*SecurityContext)(nil)
	_ gssapi.SplitMessageProtector = (*SecurityContext)(nil)
	_ io.Closer                    = (*SecurityContext)(nil)
)

// KerberosMechanism is a non-Windows stub implementing [gssapi.ContextMechanism].
type KerberosMechanism struct{}

// NewKerberosMechanism returns [ErrUnsupportedPlatform] on non-Windows platforms.
func NewKerberosMechanism(_ ...Option) (*KerberosMechanism, error) {
	return nil, ErrUnsupportedPlatform
}

// OID returns the Kerberos 5 GSS-API mechanism OID.
func (m *KerberosMechanism) OID() asn1.ObjectIdentifier {
	return gssapi.OIDKRB5.OID()
}

// InitSecContext returns [ErrUnsupportedPlatform] on non-Windows platforms.
//
//nolint:ireturn // Implements gssapi.ContextMechanism.
func (m *KerberosMechanism) InitSecContext(
	_ string,
	_ []byte,
	_ ...gssapi.MechanismOption,
) ([]byte, gssapi.Context, bool, error) {
	return nil, nil, false, ErrUnsupportedPlatform
}

// AcceptSecContext returns [ErrUnsupportedPlatform] on non-Windows platforms.
//
//nolint:ireturn // Implements gssapi.ContextMechanism.
func (m *KerberosMechanism) AcceptSecContext(
	_ []byte,
	_ ...gssapi.MechanismOption,
) ([]byte, gssapi.Context, bool, error) {
	return nil, nil, false, ErrUnsupportedPlatform
}

// Close is a no-op on non-Windows platforms.
func (m *KerberosMechanism) Close() error { return nil }

// NegotiateMechanism is a non-Windows stub implementing [gssapi.ContextMechanism].
type NegotiateMechanism struct{}

// NewNegotiateMechanism returns [ErrUnsupportedPlatform] on non-Windows platforms.
func NewNegotiateMechanism(_ ...Option) (*NegotiateMechanism, error) {
	return nil, ErrUnsupportedPlatform
}

// OID returns the SPNEGO GSS-API mechanism OID.
func (m *NegotiateMechanism) OID() asn1.ObjectIdentifier {
	return gssapi.OIDSPNEGO.OID()
}

// InitSecContext returns [ErrUnsupportedPlatform] on non-Windows platforms.
//
//nolint:ireturn // Implements gssapi.ContextMechanism.
func (m *NegotiateMechanism) InitSecContext(
	_ string,
	_ []byte,
	_ ...gssapi.MechanismOption,
) ([]byte, gssapi.Context, bool, error) {
	return nil, nil, false, ErrUnsupportedPlatform
}

// AcceptSecContext returns [ErrUnsupportedPlatform] on non-Windows platforms.
//
//nolint:ireturn // Implements gssapi.ContextMechanism.
func (m *NegotiateMechanism) AcceptSecContext(
	_ []byte,
	_ ...gssapi.MechanismOption,
) ([]byte, gssapi.Context, bool, error) {
	return nil, nil, false, ErrUnsupportedPlatform
}

// Close is a no-op on non-Windows platforms.
func (m *NegotiateMechanism) Close() error { return nil }

// SecurityContext is a non-Windows stub implementing [gssapi.Context],
// [gssapi.SplitMessageProtector], and [io.Closer].
type SecurityContext struct{}

// Expiry returns the zero time on non-Windows platforms.
func (c *SecurityContext) Expiry() time.Time { return time.Time{} }

// WrapOverhead returns 0 on non-Windows platforms.
func (c *SecurityContext) WrapOverhead() int { return 0 }

// WrapSplit returns [ErrUnsupportedPlatform] on non-Windows platforms.
func (c *SecurityContext) WrapSplit(_ []byte, _ bool) ([]byte, []byte, error) {
	return nil, nil, ErrUnsupportedPlatform
}

// UnwrapSplit returns [ErrUnsupportedPlatform] on non-Windows platforms.
func (c *SecurityContext) UnwrapSplit(_, _ []byte) ([]byte, bool, error) {
	return nil, false, ErrUnsupportedPlatform
}

// Wrap returns [ErrUnsupportedPlatform] on non-Windows platforms.
func (c *SecurityContext) Wrap(_ []byte, _ bool) ([]byte, error) {
	return nil, ErrUnsupportedPlatform
}

// Unwrap returns [ErrUnsupportedPlatform] on non-Windows platforms.
func (c *SecurityContext) Unwrap(_ []byte) ([]byte, bool, error) {
	return nil, false, ErrUnsupportedPlatform
}

// GetMIC returns [ErrUnsupportedPlatform] on non-Windows platforms.
func (c *SecurityContext) GetMIC(_ []byte) ([]byte, error) {
	return nil, ErrUnsupportedPlatform
}

// VerifyMIC returns [ErrUnsupportedPlatform] on non-Windows platforms.
func (c *SecurityContext) VerifyMIC(_, _ []byte) error {
	return ErrUnsupportedPlatform
}

// NegoExKey returns false on non-Windows platforms.
func (c *SecurityContext) NegoExKey() (types.EncryptionKey, bool) {
	return types.EncryptionKey{}, false
}

// NegoExVerifyKey returns false on non-Windows platforms.
func (c *SecurityContext) NegoExVerifyKey() (types.EncryptionKey, bool) {
	return types.EncryptionKey{}, false
}

// Close is a no-op on non-Windows platforms.
func (c *SecurityContext) Close() error { return nil }
