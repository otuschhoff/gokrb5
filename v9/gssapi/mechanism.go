package gssapi

import (
	"encoding/asn1"

	"github.com/otuschhoff/gokrb5/v9/types"
)

// Context is an established GSS security context with per-message protection
// and access to the keys used by NEGOEX.
type Context interface {
	MessageProtector
	NegoExKeyProvider
}

// MessageProtector signs and optionally encrypts messages in an established context.
type MessageProtector interface {
	Wrap(message []byte, confidential bool) ([]byte, error)
	Unwrap(token []byte) (message []byte, confidential bool, err error)
	GetMIC(message []byte) ([]byte, error)
	VerifyMIC(message, token []byte) error
}

// IOVBufferType identifies the role of an ordered buffer in an RFC 4121
// AEAD / IOV wrap or unwrap operation.
type IOVBufferType uint8

const (
	// IOVBufferSignOnly marks associated data that is integrity-protected
	// (authenticated) without modifying its bytes.
	IOVBufferSignOnly IOVBufferType = iota + 1
	// IOVBufferData marks payload data that is both integrity-protected
	// and encrypted or decrypted in-place.
	IOVBufferData
)

// IOVBuffer describes a single ordered buffer passed to WrapEx or UnwrapEx.
type IOVBuffer struct {
	Type IOVBufferType
	Data []byte
}

// ExtendedMessageProtector provides RFC 4121 AEAD / IOV per-message protection
// for protocols such as MS-RPCE where sealed buffers are encrypted in-place
// while associated data is authenticated and a detached Wrap token trailer is
// emitted.
type ExtendedMessageProtector interface {
	WrapEx(buffers []IOVBuffer) (trailer []byte, err error)
	UnwrapEx(buffers []IOVBuffer, trailer []byte) error
	MICSize() int
	WrapExSize() int
}

// SplitMessageProtector provides RFC 4121 split per-message protection where
// a fixed-size security header (with EC = 0 and RRC = HdrLen + hmacLen for
// sealed tokens) is returned separately from the encrypted payload of equal
// length to the plaintext, as used by HTTP-SPNEGO-session-encrypted and
// Windows SSPI EncryptMessage(SECBUFFER_TOKEN + SECBUFFER_DATA).
type SplitMessageProtector interface {
	WrapSplit(message []byte, confidential bool) (header, payload []byte, err error)
	UnwrapSplit(header, payload []byte) (message []byte, confidential bool, err error)
	WrapOverhead() int
}

// AppendMessageProtector appends RFC 4121 Wrap and Unwrap outputs into
// caller-supplied destination buffers to enable buffer reuse on hot paths.
type AppendMessageProtector interface {
	AppendWrap(dst, message []byte, confidential bool) ([]byte, error)
	AppendUnwrap(dst, token []byte) ([]byte, bool, error)
}

// SessionKeyProvider exposes the negotiated session key of an established
// security context.
type SessionKeyProvider interface {
	SessionKey() (types.EncryptionKey, bool)
}

// NegoExKeyProvider supplies keys for local and peer NEGOEX VERIFY messages.
type NegoExKeyProvider interface {
	// NegoExKey protects locally generated NEGOEX VERIFY messages.
	NegoExKey() (types.EncryptionKey, bool)
	// NegoExVerifyKey verifies peer NEGOEX VERIFY messages.
	NegoExVerifyKey() (types.EncryptionKey, bool)
}

// MechanismOption is an implementation-defined context establishment option.
type MechanismOption any

// ContextMechanism is the step-oriented GSS mechanism contract used by
// negotiation mechanisms. It coexists with Mechanism for source compatibility
// with the original token-oriented API. Implementations may retain context
// establishment state, so calls for each direction must be serialized and a
// new instance used for each subsequent context.
type ContextMechanism interface {
	OID() asn1.ObjectIdentifier
	InitSecContext(
		target string, input []byte, options ...MechanismOption,
	) (output []byte, context Context, done bool, err error)
	AcceptSecContext(input []byte, options ...MechanismOption) (output []byte, context Context, done bool, err error)
}
