package credentials

import (
	"context"
	"net/http"
	"time"
)

type identityContextKey struct{}

// Identity describes an authenticated Kerberos identity carried in request
// contexts and returned by authenticators.
//
//nolint:interfacebloat // Native replacement for goidentity.Identity implemented by *Credentials.
type Identity interface {
	UserName() string
	SetUserName(s string)
	Domain() string
	SetDomain(s string)
	DisplayName() string
	SetDisplayName(s string)
	Human() bool
	SetHuman(b bool)
	AuthTime() time.Time
	SetAuthTime(t time.Time)
	AuthzAttributes() []string
	AddAuthzAttribute(a string)
	RemoveAuthzAttribute(a string)
	Authenticated() bool
	SetAuthenticated(b bool)
	Authorized(a string) bool
	SessionID() string
	Expired() bool
	Attributes() map[string]any
	SetAttribute(k string, v any)
	SetAttributes(map[string]any)
	RemoveAttribute(k string)
	Marshal() ([]byte, error)
	Unmarshal([]byte) error
}

// Authenticator authenticates a peer and returns its [Identity].
type Authenticator interface {
	Authenticate() (Identity, bool, error)
	Mechanism() string
}

// NewContext returns a copy of ctx carrying id.
func NewContext(ctx context.Context, id Identity) context.Context {
	return context.WithValue(ctx, identityContextKey{}, id)
}

// FromContext extracts the [Identity] stored in ctx, if any.
//
//nolint:ireturn // Returns the Identity interface stored in context.
func FromContext(ctx context.Context) (Identity, bool) {
	if ctx == nil {
		return nil, false
	}
	id, ok := ctx.Value(identityContextKey{}).(Identity)
	return id, ok && id != nil
}

// AddToHTTPRequestContext returns a shallow copy of r whose context carries id.
func AddToHTTPRequestContext(id Identity, r *http.Request) *http.Request {
	return r.WithContext(NewContext(r.Context(), id))
}

// FromHTTPRequestContext returns the [Identity] stored in r's context, or nil if absent.
//
//nolint:ireturn // Returns the Identity interface stored in the HTTP request context.
func FromHTTPRequestContext(r *http.Request) Identity {
	if r == nil {
		return nil
	}
	id, _ := FromContext(r.Context())
	return id
}
