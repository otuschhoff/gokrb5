// Package sspi provides Windows SSPI Kerberos and Negotiate
// [gssapi.ContextMechanism] and [gssapi.SplitMessageProtector] implementations
// backed by either the current Windows user's credentials or explicit user
// credentials. On non-Windows platforms, constructors return
// [ErrUnsupportedPlatform].
package sspi

import (
	"errors"
	"slices"
)

// ErrUnsupportedPlatform is returned when Windows SSPI is invoked on a
// non-Windows operating system.
var ErrUnsupportedPlatform = errors.New("windows SSPI is only supported on Windows")

// Windows SSPI ISC_REQ_* context request flags (defined here as platform-independent
// constants so callers can configure flags in cross-platform code).
const (
	ISCReqMutualAuth      uint32 = 0x00000002
	ISCReqReplayDetect    uint32 = 0x00000004
	ISCReqSequenceDetect  uint32 = 0x00000008
	ISCReqConfidentiality uint32 = 0x00000010
	ISCReqConnection      uint32 = 0x00000800
	ISCReqIntegrity       uint32 = 0x00010000

	// DefaultFlags requests connection-oriented mutual authentication with
	// replay detection, sequence detection, confidentiality, and integrity.
	DefaultFlags = ISCReqConnection |
		ISCReqMutualAuth |
		ISCReqReplayDetect |
		ISCReqSequenceDetect |
		ISCReqConfidentiality |
		ISCReqIntegrity
)

type config struct {
	flags            uint32
	verifyFlags      bool
	useExplicitCreds bool
	domain           string
	username         string
	password         []byte
}

// Option configures a Windows SSPI mechanism created by
// [NewKerberosMechanism] or [NewNegotiateMechanism].
type Option func(*config)

// WithFlags overrides the SSPI ISC_REQ_* context request flags.
// If flags is 0, [DefaultFlags] is used.
func WithFlags(flags uint32) Option {
	return func(c *config) {
		if flags != 0 {
			c.flags = flags
		}
	}
}

// WithUserCredentials configures explicit Windows user credentials instead of
// acquiring the current Windows user's credentials.
// A defensive copy of password is stored so callers may clear their buffer immediately.
func WithUserCredentials(domain, username string, password []byte) Option {
	return func(c *config) {
		c.useExplicitCreds = true
		c.domain = domain
		c.username = username
		c.password = slices.Clone(password)
	}
}

// WithVerifyFlags controls whether negotiated SSPI context flags are verified
// against the requested flags when the context completes. Defaults to true.
func WithVerifyFlags(verify bool) Option {
	return func(c *config) {
		c.verifyFlags = verify
	}
}

func resolveConfig(opts []Option) config {
	cfg := config{
		flags:       DefaultFlags,
		verifyFlags: true,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	return cfg
}
