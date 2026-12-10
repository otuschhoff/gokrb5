// Package sspi provides a Windows SSPI Kerberos [gssapi.ContextMechanism] and
// [gssapi.SplitMessageProtector] implementation backed by the current Windows
// user's credentials. On non-Windows platforms, constructors return
// [ErrUnsupportedPlatform].
package sspi

import "errors"

// ErrUnsupportedPlatform is returned when Windows SSPI is invoked on a
// non-Windows operating system.
var ErrUnsupportedPlatform = errors.New("windows SSPI Kerberos is only supported on Windows")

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
	flags uint32
}

// Option configures a Windows SSPI Kerberos mechanism created by
// [NewKerberosMechanism].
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

func resolveConfig(opts []Option) config {
	cfg := config{flags: DefaultFlags}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	return cfg
}
