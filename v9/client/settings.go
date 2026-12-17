package client

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"slices"
	"time"

	"github.com/otuschhoff/gokrb5/v9/iana/etypeid"
	"github.com/otuschhoff/gokrb5/v9/keytab"
	"github.com/otuschhoff/gokrb5/v9/messages"
	"github.com/otuschhoff/gokrb5/v9/pkinit"
	"github.com/otuschhoff/gokrb5/v9/types"
)

// Option configures a client [Settings] instance.
type Option func(*Settings)

type fastArmorCredentials struct {
	ticket messages.Ticket
	key    types.EncryptionKey
	cname  types.PrincipalName
	realm  string
}

const defaultKKDCPTimeout = 5 * time.Second

// CNAMEResolver resolves a DNS CNAME record for a hostname.
// [*net.Resolver] satisfies this interface.
type CNAMEResolver interface {
	LookupCNAME(ctx context.Context, host string) (string, error)
}

// Settings holds optional client settings.
type Settings struct {
	disablePAFXFast         bool
	assumePreAuthentication bool
	preAuthEType            int32
	preAuthType             int32
	fastArmor               *fastArmorCredentials
	fastArmorKeytab         *keytab.Keytab
	requireFAST             bool
	kkdcpClient             *http.Client
	kkdcpNoRedirect         *http.Client
	dialer                  *net.Dialer
	cnameResolver           CNAMEResolver
	attemptTimeout          time.Duration
	permittedEnctypes       []int32
	pkinitOptions           *pkinit.ExchangeOptions
	kdcTimeOffset           time.Duration
	logger                  *slog.Logger
}

// PKINITIdentity enables certificate-based initial authentication.
func PKINITIdentity(identity *pkinit.Identity) Option {
	return func(settings *Settings) {
		if settings.pkinitOptions == nil {
			settings.pkinitOptions = new(pkinit.ExchangeOptions)
		}
		settings.pkinitOptions.Identity = identity
	}
}

// PKINITAnchors configures trust anchors for KDC certificate validation.
func PKINITAnchors(anchors *x509.CertPool) Option {
	return func(settings *Settings) {
		if settings.pkinitOptions == nil {
			settings.pkinitOptions = new(pkinit.ExchangeOptions)
		}
		settings.pkinitOptions.KDCCertificate.Roots = anchors
	}
}

// PKINITKDCCertificatePolicy configures KDC certificate name, EKU, and revocation validation.
func PKINITKDCCertificatePolicy(policy pkinit.KDCCertificatePolicy) Option {
	return func(settings *Settings) {
		if settings.pkinitOptions == nil {
			settings.pkinitOptions = new(pkinit.ExchangeOptions)
		}
		settings.pkinitOptions.KDCCertificate = policy
	}
}

// PKINITMode selects Diffie-Hellman or RSA reply-key transport.
func PKINITMode(mode pkinit.Mode) Option {
	return func(settings *Settings) {
		if settings.pkinitOptions == nil {
			settings.pkinitOptions = new(pkinit.ExchangeOptions)
		}
		settings.pkinitOptions.Mode = mode
	}
}

// PKINITMinimumDHBits sets the minimum accepted finite-field DH size.
func PKINITMinimumDHBits(bits int) Option {
	return func(settings *Settings) {
		if settings.pkinitOptions == nil {
			settings.pkinitOptions = new(pkinit.ExchangeOptions)
		}
		settings.pkinitOptions.MinimumDHBits = bits
	}
}

// PKINITRequireFreshness requires an RFC 8070 token from the KDC.
func PKINITRequireFreshness(required bool) Option {
	return func(settings *Settings) {
		if settings.pkinitOptions == nil {
			settings.pkinitOptions = new(pkinit.ExchangeOptions)
		}
		settings.pkinitOptions.RequireFreshness = required
	}
}

// PKINITOCSPResponse includes a caller-provided PA-PK-OCSP-RESPONSE value.
func PKINITOCSPResponse(response []byte) Option {
	return func(settings *Settings) {
		if settings.pkinitOptions == nil {
			settings.pkinitOptions = new(pkinit.ExchangeOptions)
		}
		settings.pkinitOptions.OCSPResponse = append([]byte(nil), response...)
	}
}

// jsonSettings is used when marshaling the Settings details to JSON format.
type jsonSettings struct {
	DisablePAFXFast         bool
	AssumePreAuthentication bool
	RequireFAST             bool
}

// NewSettings creates a new client settings struct.
func NewSettings(settings ...Option) *Settings {
	s := new(Settings)
	for _, set := range settings {
		set(s)
	}
	s.kkdcpNoRedirect = newKKDCPHTTPClient(s.kkdcpClient)
	return s
}

func newKKDCPHTTPClient(base *http.Client) *http.Client {
	var cloned http.Client
	if base != nil {
		cloned = *base
	} else {
		cloned.Timeout = defaultKKDCPTimeout
	}
	cloned.CheckRedirect = func(_ *http.Request, _ []*http.Request) error {
		return http.ErrUseLastResponse
	}
	return &cloned
}

// KDCTimeOffset initializes the difference between the KDC clock and the
// local clock. The client may refine this value from later KDC responses.
func KDCTimeOffset(offset time.Duration) Option {
	return func(s *Settings) {
		s.kdcTimeOffset = offset
	}
}

// DisablePAReqEncPARep configures the client not to request encrypted PA-REP.
func DisablePAReqEncPARep(b bool) Option {
	return func(s *Settings) {
		s.disablePAFXFast = b
	}
}

// DisablePAReqEncPARep indicates whether the client should omit
// PA-REQ-ENC-PA-REP.
func (s *Settings) DisablePAReqEncPARep() bool {
	return s.disablePAFXFast
}

// AssumePreAuthentication used to configure the client to assume pre-authentication is required.
//
// s := NewSettings(AssumePreAuthentication(true))
func AssumePreAuthentication(b bool) Option {
	return func(s *Settings) {
		s.assumePreAuthentication = b
	}
}

// AssumePreAuthentication indicates if the client should proactively assume using pre-authentication.
func (s *Settings) AssumePreAuthentication() bool {
	return s.assumePreAuthentication
}

// FASTArmor configures an armor TGT belonging to the client's principal.
func FASTArmor(ticket messages.Ticket, key types.EncryptionKey) Option {
	return func(s *Settings) {
		var cname types.PrincipalName
		s.fastArmor = &fastArmorCredentials{ticket: ticket, key: key, cname: cname, realm: ""}
	}
}

// FASTArmorWithIdentity configures an armor TGT and its client identity.
func FASTArmorWithIdentity(
	ticket messages.Ticket, key types.EncryptionKey, cname types.PrincipalName, realm string,
) Option {
	return func(s *Settings) {
		s.fastArmor = &fastArmorCredentials{ticket: ticket, key: key, cname: cname, realm: realm}
	}
}

// FASTArmorFromKeytab configures the client to acquire an armor TGT. A
// machine-account principal is preferred when the keytab contains one.
func FASTArmorFromKeytab(kt *keytab.Keytab) Option {
	return func(s *Settings) {
		s.fastArmorKeytab = kt
	}
}

// RequireFAST requires every configured AS and TGS exchange to be armored.
func RequireFAST(required bool) Option {
	return func(s *Settings) {
		s.requireFAST = required
	}
}

// RequireFAST indicates whether unarmored KDC responses must be rejected.
func (s *Settings) RequireFAST() bool {
	return s.requireFAST
}

// KKDCPClient configures the HTTP client used for KDC proxy requests. The
// client's transport controls TLS trust, client certificates, and proxies.
func KKDCPClient(httpClient *http.Client) Option {
	return func(s *Settings) {
		s.kkdcpClient = httpClient
	}
}

// WithHTTPClient configures the HTTP client used for KKDCP proxy requests.
func WithHTTPClient(httpClient *http.Client) Option {
	return KKDCPClient(httpClient)
}

// WithDialer configures the [*net.Dialer] used for TCP and UDP KDC connections.
func WithDialer(dialer *net.Dialer) Option {
	return func(s *Settings) {
		s.dialer = dialer
	}
}

// WithCNAMEResolver configures the DNS CNAME resolver used when
// dns_canonicalize_hostname fallback is active. If not configured,
// [net.DefaultResolver] is used.
func WithCNAMEResolver(resolver CNAMEResolver) Option {
	return func(s *Settings) {
		s.cnameResolver = resolver
	}
}

// RequireAESOnly restricts the client to supported AES encryption types
// (RFC 3962 and RFC 8009), cloning the provided [*config.Config] so the
// caller's configuration is not mutated, filtering keytab entries, and
// validating credential cache entries.
func RequireAESOnly(required bool) Option {
	return func(s *Settings) {
		if required {
			s.permittedEnctypes = etypeid.AESEnctypeIDs()
		} else {
			s.permittedEnctypes = nil
		}
	}
}

// PermittedEnctypes restricts the client to the specified IANA encryption type
// IDs, cloning the provided [*config.Config] so the caller's configuration is
// not mutated, filtering keytab entries, and validating credential cache entries.
func PermittedEnctypes(ids ...int32) Option {
	cloned := slices.Clone(ids)
	return func(s *Settings) {
		s.permittedEnctypes = slices.Clone(cloned)
	}
}

// WithAttemptTimeout configures the per-attempt network timeout for KDC and
// KKDCP requests. Values <= 0 use the default timeout (5s).
func WithAttemptTimeout(d time.Duration) Option {
	return func(s *Settings) {
		s.attemptTimeout = d
	}
}

func (s *Settings) attemptTimeoutDuration() time.Duration {
	if s != nil && s.attemptTimeout > 0 {
		return s.attemptTimeout
	}
	return kdcTimeout
}

func (s *Settings) netDialer() *net.Dialer {
	if s != nil && s.dialer != nil {
		return s.dialer
	}
	return &net.Dialer{Timeout: s.attemptTimeoutDuration()}
}

//nolint:ireturn // Returns the configured CNAMEResolver or net.DefaultResolver.
func (s *Settings) resolverForCNAME() CNAMEResolver {
	if s != nil && s.cnameResolver != nil {
		return s.cnameResolver
	}
	return net.DefaultResolver
}

//nolint:gochecknoglobals // Stateless shared discard logger avoiding per-call allocations when logging is disabled.
var discardLogger = slog.New(slog.DiscardHandler)

// Logger configures the client with a structured [*slog.Logger].
// If not configured (or nil), logging is discarded via [slog.DiscardHandler].
func Logger(l *slog.Logger) Option {
	return func(s *Settings) {
		s.logger = l
	}
}

// Logger returns the configured client logger, or a shared discard logger if none was set.
func (s *Settings) Logger() *slog.Logger {
	if s == nil || s.logger == nil {
		return discardLogger
	}
	return s.logger
}

// Log writes a formatted message to the client's structured logger.
func (cl *Client) Log(format string, v ...any) {
	if cl != nil && cl.settings != nil && cl.settings.logger != nil &&
		cl.settings.logger.Enabled(context.Background(), slog.LevelInfo) {
		cl.settings.logger.Info(fmt.Sprintf(format, v...))
	}
}

// LogAttrs emits a structured log record with zero-boxing [slog.Attr] fields
// when a client logger is configured and enabled for level.
func (cl *Client) LogAttrs(ctx context.Context, level slog.Level, msg string, attrs ...slog.Attr) {
	if cl == nil || cl.settings == nil || cl.settings.logger == nil {
		return
	}
	if !cl.settings.logger.Enabled(ctx, level) {
		return
	}
	cl.settings.logger.LogAttrs(ctx, level, msg, attrs...)
}

// JSON returns a JSON representation of the settings.
func (s *Settings) JSON() (string, error) {
	js := jsonSettings{
		DisablePAFXFast:         s.disablePAFXFast,
		AssumePreAuthentication: s.assumePreAuthentication,
		RequireFAST:             s.requireFAST,
	}

	b, err := json.MarshalIndent(js, "", "  ")
	if err != nil {
		return "", fmt.Errorf("encode client settings as JSON: %w", err)
	}
	return string(b), nil
}

func (s *Settings) httpClient() *http.Client {
	if s.kkdcpClient != nil {
		return s.kkdcpClient
	}
	if s.kkdcpNoRedirect != nil {
		return s.kkdcpNoRedirect
	}
	return newKKDCPHTTPClient(nil)
}

func (s *Settings) kkdcpRequestClient() *http.Client {
	if s.kkdcpNoRedirect != nil {
		return s.kkdcpNoRedirect
	}
	return newKKDCPHTTPClient(s.kkdcpClient)
}
