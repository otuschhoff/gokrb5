package service

import (
	"log"
	"net/http"
	"sync"
	"time"

	"github.com/otuschhoff/gokrb5/v9/gssapi"
	"github.com/otuschhoff/gokrb5/v9/keytab"
	"github.com/otuschhoff/gokrb5/v9/messages"
	"github.com/otuschhoff/gokrb5/v9/types"
)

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
	logger             *log.Logger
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
func NewSettings(kt *keytab.Keytab, settings ...func(*Settings)) *Settings {
	s := new(Settings)
	s.Keytab = kt
	for _, set := range settings {
		set(s)
	}
	return s
}

// ReplayCache configures the [ReplayStore] used by [VerifyAPREQ].
// If not set, Settings lazily creates an owned in-memory [Cache].
func ReplayCache(store ReplayStore) func(*Settings) {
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
func WithTicketKeyProvider(provider TicketKeyProvider) func(*Settings) {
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
func ExtendedProtection(policy ExtendedProtectionPolicy) func(*Settings) {
	return func(s *Settings) {
		s.extendedProtection = policy
	}
}

// ExtendedProtection returns the configured channel-binding policy.
func (s *Settings) ExtendedProtection() ExtendedProtectionPolicy {
	return s.extendedProtection
}

// ChannelBindings configures the channel bindings expected from initiators.
func ChannelBindings(bindings *gssapi.ChannelBindings) func(*Settings) {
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
func ServicePrincipals(principals ...string) func(*Settings) {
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
func RequireHostAddr(b bool) func(*Settings) {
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
func DecodePAC(b bool) func(*Settings) {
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
func ClientAddress(h types.HostAddress) func(*Settings) {
	return func(s *Settings) {
		s.cAddr = h
	}
}

// ClientAddress returns the client host address which has been provided to the service.
func (s *Settings) ClientAddress() types.HostAddress {
	return s.cAddr
}

// Logger used to configure service side with a logger.
//
// s := NewSettings(kt, Logger(l))
func Logger(l *log.Logger) func(*Settings) {
	return func(s *Settings) {
		s.logger = l
	}
}

// Logger returns the logger instances configured for the service. If none is configured nill will be returned.
func (s *Settings) Logger() *log.Logger {
	return s.logger
}

// KeytabPrincipal used to override the principal name used to find the key in the keytab.
//
// s := NewSettings(kt, KeytabPrincipal("someaccount"))
func KeytabPrincipal(p string) func(*Settings) {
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
func MaxClockSkew(d time.Duration) func(*Settings) {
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
func SName(sname string) func(*Settings) {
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
func SessionManager(sm SessionMgr) func(*Settings) {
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
