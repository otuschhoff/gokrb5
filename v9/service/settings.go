package service

import (
	"log/slog"
	"net/http"
	"sync"
	"time"

	"github.com/otuschhoff/gokrb5/v9/gssapi"
	"github.com/otuschhoff/gokrb5/v9/keytab"
	"github.com/otuschhoff/gokrb5/v9/messages"
	"github.com/otuschhoff/gokrb5/v9/types"
)

// Option configures a service [Settings] instance.
type Option func(*Settings)

// TicketKeyProvider resolves a decryption key for user-to-user AP_REQ tickets
// (RFC 4120 section 3.7, APOptionUseSessionKey).
type TicketKeyProvider interface {
	TicketKey(apReq *messages.APReq) (types.EncryptionKey, error)
}

// TicketKeyProviderFunc adapts a function to [TicketKeyProvider].
type TicketKeyProviderFunc func(apReq *messages.APReq) (types.EncryptionKey, error)

// TicketKey invokes f(apReq).
func (f TicketKeyProviderFunc) TicketKey(apReq *messages.APReq) (types.EncryptionKey, error) {
	return f(apReq)
}

// ExtendedProtectionPolicy controls channel-binding enforcement.
type ExtendedProtectionPolicy int

// ExtendedProtectionPolicy levels for the service.
const (
	// ExtendedProtectionDisabled disables extended protection (channel binding) checks.
	ExtendedProtectionDisabled ExtendedProtectionPolicy = iota
	// ExtendedProtectionAllowed enables extended protection when the client supports it.
	ExtendedProtectionAllowed
	ExtendedProtectionRequired
)

// Settings defines service side configuration settings.
type Settings struct {
	Keytab             *keytab.Keytab
	ktprinc            *types.PrincipalName
	sname              string
	requireHostAddr    bool
	disablePACDecoding bool
	cAddr              types.HostAddress
	maxClockSkew       time.Duration
	logger             *slog.Logger
	sessionMgr         SessionMgr
	extendedProtection ExtendedProtectionPolicy
	channelBindings    *gssapi.ChannelBindings
	servicePrincipals  []string
	replayStore        ReplayStore
	replayOnce         sync.Once
	ticketKeyProvider  TicketKeyProvider
}

const defaultMaxClockSkew = 5 * time.Minute

// NewSettings creates a new service Settings.
func NewSettings(kt *keytab.Keytab, settings ...Option) *Settings {
	s := new(Settings)
	s.Keytab = kt
	for _, set := range settings {
		set(s)
	}
	return s
}

// CloneWithClientAddress returns a shallow copy of s with its client address
// set to addr when s does not already have an explicit client address. The
// shared replay store is initialized and reused across clones.
func (s *Settings) CloneWithClientAddress(addr types.HostAddress) *Settings {
	store := s.ReplayCache()
	cAddr := s.cAddr
	if len(cAddr.Address) == 0 {
		cAddr = addr
	}
	return &Settings{
		Keytab:             s.Keytab,
		ktprinc:            s.ktprinc,
		sname:              s.sname,
		requireHostAddr:    s.requireHostAddr,
		disablePACDecoding: s.disablePACDecoding,
		cAddr:              cAddr,
		maxClockSkew:       s.maxClockSkew,
		logger:             s.logger,
		sessionMgr:         s.sessionMgr,
		extendedProtection: s.extendedProtection,
		channelBindings:    s.channelBindings,
		servicePrincipals:  s.servicePrincipals,
		replayStore:        store,
		ticketKeyProvider:  s.ticketKeyProvider,
	}
}

// ReplayCache configures the [ReplayStore] used by [VerifyAPREQ].
// If not set, Settings lazily creates an owned in-memory [Cache].
func ReplayCache(store ReplayStore) Option {
	return func(s *Settings) {
		s.replayStore = store
	}
}

// ReplayCache returns the configured [ReplayStore], lazily creating an owned
// in-memory [Cache] when none was provided.
//
//nolint:ireturn // Returns the pluggable ReplayStore interface.
func (s *Settings) ReplayCache() ReplayStore {
	s.replayOnce.Do(func() {
		if s.replayStore == nil {
			s.replayStore = NewReplayCache(0)
		}
	})
	return s.replayStore
}

// WithTicketKeyProvider configures a [TicketKeyProvider] for user-to-user
// AP_REQ ticket decryption.
func WithTicketKeyProvider(provider TicketKeyProvider) Option {
	return func(s *Settings) {
		s.ticketKeyProvider = provider
	}
}

// TicketKeyProvider returns the configured user-to-user ticket key provider, if any.
//
//nolint:ireturn // Returns the pluggable TicketKeyProvider interface.
func (s *Settings) TicketKeyProvider() TicketKeyProvider {
	return s.ticketKeyProvider
}

// ExtendedProtection configures channel-binding enforcement.
func ExtendedProtection(policy ExtendedProtectionPolicy) Option {
	return func(s *Settings) {
		s.extendedProtection = policy
	}
}

// ExtendedProtection returns the configured channel-binding policy.
func (s *Settings) ExtendedProtection() ExtendedProtectionPolicy {
	return s.extendedProtection
}

// ChannelBindings configures the channel bindings expected from initiators.
func ChannelBindings(bindings *gssapi.ChannelBindings) Option {
	return func(s *Settings) {
		s.channelBindings = bindings
	}
}

// ChannelBindings returns the configured acceptor channel bindings.
func (s *Settings) ChannelBindings() *gssapi.ChannelBindings {
	return s.channelBindings
}

// ServicePrincipals restricts tickets accepted by this service. By default,
// all principals in the configured keytab are accepted.
//
//nolint:revive // Preserve the published settings option name.
func ServicePrincipals(principals ...string) Option {
	return func(s *Settings) {
		s.servicePrincipals = append([]string(nil), principals...)
	}
}

// ServicePrincipals returns a copy of the configured principal allowlist.
func (s *Settings) ServicePrincipals() []string {
	return append([]string(nil), s.servicePrincipals...)
}

// RequireHostAddr used to configure service side to required host addresses to be specified in Kerberos tickets.
//
// s := NewSettings(kt, RequireHostAddr(true))
func RequireHostAddr(b bool) Option {
	return func(s *Settings) {
		s.requireHostAddr = b
	}
}

// RequireHostAddr indicates if the service should require the host address to be included in the ticket.
func (s *Settings) RequireHostAddr() bool {
	return s.requireHostAddr
}

// DecodePAC used to configure service side to enable/disable PAC decoding if the PAC is present.
// Defaults to enabled if not specified.
//
// s := NewSettings(kt, DecodePAC(false))
func DecodePAC(b bool) Option {
	return func(s *Settings) {
		s.disablePACDecoding = !b
	}
}

// DecodePAC indicates whether the service should decode any PAC information present in the ticket.
func (s *Settings) DecodePAC() bool {
	return !s.disablePACDecoding
}

// ClientAddress used to configure service side with the clients host address to be used during validation.
//
// s := NewSettings(kt, ClientAddress(h))
func ClientAddress(h types.HostAddress) Option {
	return func(s *Settings) {
		s.cAddr = h
	}
}

// ClientAddress returns the client host address which has been provided to the service.
func (s *Settings) ClientAddress() types.HostAddress {
	return s.cAddr
}

//nolint:gochecknoglobals // Stateless shared discard logger avoiding per-call allocations when logging is disabled.
var discardLogger = slog.New(slog.DiscardHandler)

// Logger configures the service with a structured [*slog.Logger].
// If not configured (or nil), logging is discarded via [slog.DiscardHandler].
func Logger(l *slog.Logger) Option {
	return func(s *Settings) {
		s.logger = l
	}
}

// HasLogger reports whether an explicit structured logger was configured.
func (s *Settings) HasLogger() bool {
	return s != nil && s.logger != nil
}

// Logger returns the configured service logger, or a shared discard logger if none was set.
func (s *Settings) Logger() *slog.Logger {
	if s == nil || s.logger == nil {
		return discardLogger
	}
	return s.logger
}

// KeytabPrincipal used to override the principal name used to find the key in the keytab.
//
// s := NewSettings(kt, KeytabPrincipal("someaccount"))
func KeytabPrincipal(p string) Option {
	return func(s *Settings) {
		pn, _ := types.ParseSPNString(p)
		s.ktprinc = &pn
	}
}

// KeytabPrincipal returns the principal name used to find the key in the keytab if it has been overridden.
func (s *Settings) KeytabPrincipal() *types.PrincipalName {
	return s.ktprinc
}

// MaxClockSkew used to configure service side with the maximum acceptable clock skew
// between the service and the issue time of kerberos tickets
//
// s := NewSettings(kt, MaxClockSkew(d))
func MaxClockSkew(d time.Duration) Option {
	return func(s *Settings) {
		s.maxClockSkew = d
	}
}

// MaxClockSkew returns the maximum acceptable clock skew between the service and the issue time of kerberos tickets.
// If none is defined a duration of 5 minutes is returned.
func (s *Settings) MaxClockSkew() time.Duration {
	if s.maxClockSkew.Nanoseconds() == 0 {
		return defaultMaxClockSkew
	}
	return s.maxClockSkew
}

// SName used provide a specific service name to the service settings.
//
// s := NewSettings(kt, SName("HTTP/some.service.com"))
func SName(sname string) Option {
	return func(s *Settings) {
		s.sname = sname
	}
}

// SName returns the specific service name to the service.
func (s *Settings) SName() string {
	return s.sname
}

// SessionManager configures client sessions to avoid repeated authentication challenges.
//
// s := NewSettings(kt, SessionManager(sm))
func SessionManager(sm SessionMgr) Option {
	return func(s *Settings) {
		s.sessionMgr = sm
	}
}

// SessionManager returns any configured session manager.
//
//nolint:ireturn // Returns the caller-supplied implementation of SessionMgr.
func (s *Settings) SessionManager() SessionMgr {
	return s.sessionMgr
}

// SessionMgr must provide a ways to:
//
// - Create new sessions and in the process add a value to the session under the key provided.
//
// - Get an existing session returning the value in the session under the key provided.
// Return nil bytes and/or error if there is no session.
type SessionMgr interface {
	New(w http.ResponseWriter, r *http.Request, k string, v []byte) error
	Get(r *http.Request, k string) ([]byte, error)
}
