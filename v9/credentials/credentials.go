// Package credentials provides credentials management for Kerberos 5 authentication.
package credentials

import (
	"bytes"
	"crypto/rand"
	"crypto/x509"
	"encoding/gob"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"time"

	"github.com/otuschhoff/gokrb5/v9/iana/nametype"
	"github.com/otuschhoff/gokrb5/v9/keytab"
	"github.com/otuschhoff/gokrb5/v9/pac/mstypes"
	"github.com/otuschhoff/gokrb5/v9/types"
)

const (
	// AttributeKeyADCredentials identifies the AD credentials entry in the attribute map.
	// #nosec G101 -- this is a map key, not credential material.
	AttributeKeyADCredentials = "gokrb5AttributeKeyADCredentials"
	// AttributeKeyCertificateIdentity identifies certificate-authenticated peers.
	AttributeKeyCertificateIdentity = "gokrb5AttributeKeyCertificateIdentity"
)

// Credentials struct for a user.
// Contains either a keytab, password or both.
// Keytabs are used over passwords if both are defined.
type Credentials struct {
	username        string
	displayName     string
	realm           string
	cname           types.PrincipalName
	keytab          *keytab.Keytab
	password        []byte
	attributes      map[string]any
	validUntil      time.Time
	authenticated   bool
	human           bool
	authTime        time.Time
	groupMembership map[string]bool
	sessionID       string
	delegated       []*Credential
}

// marshalCredentials is used to enable marshaling and unmarshaling of credentials
// without having exported fields on the Credentials struct
type marshalCredentials struct {
	Username        string
	DisplayName     string
	Realm           string
	CName           types.PrincipalName `json:"-"`
	Keytab          bool
	Password        bool
	Attributes      map[string]any `json:"-"`
	ValidUntil      time.Time
	Authenticated   bool
	Human           bool
	AuthTime        time.Time
	GroupMembership map[string]bool `json:"-"`
	SessionID       string
}

// ADCredentials contains information obtained from the PAC.
type ADCredentials struct {
	EffectiveName       string
	FullName            string
	UserID              int
	PrimaryGroupID      int
	LogOnTime           time.Time
	LogOffTime          time.Time
	PasswordLastSet     time.Time
	GroupMembershipSIDs []string
	LogonDomainName     string
	LogonDomainID       string
	LogonServer         string
	UPN                 string
	DNSDomain           string
	SAMAccountName      string
	UserSID             string
	ExtraSIDs           []SIDAndAttributes
	ResourceGroupSIDs   []SIDAndAttributes
	UserAccountControl  uint32
	ClientClaims        *mstypes.ClaimsSet
	DeviceClaims        *mstypes.ClaimsSet
	DeviceInfo          *ADDeviceInfo
	S4UDelegationInfo   *ADS4UDelegationInfo
	PACAttributes       uint32
	PACRequestorSID     string
	TicketAuthTime      time.Time
}

// CertificateIdentity describes an authenticated X.509 peer.
type CertificateIdentity struct {
	Certificate *x509.Certificate
	Chain       []*x509.Certificate
	SubjectDN   string
	UPN         string
	IssuedBy    string
}

// SIDAndAttributes is a stable credential view of a PAC SID and its flags.
type SIDAndAttributes struct {
	SID        string
	Attributes uint32
}

// ADDeviceInfo is the device identity and group data carried by a PAC.
type ADDeviceInfo struct {
	UserSID         string
	PrimaryGroupSID string
	GroupSIDs       []SIDAndAttributes
	ExtraSIDs       []SIDAndAttributes
	DomainGroupSIDs []SIDAndAttributes
}

// ADS4UDelegationInfo describes constrained-delegation traversal from a PAC.
type ADS4UDelegationInfo struct {
	ProxyTarget       string
	TransitedServices []string
}

// New creates a new Credentials instance.
func New(username string, realm string) *Credentials {
	return &Credentials{
		username:        username,
		displayName:     username,
		realm:           realm,
		cname:           types.NewPrincipalName(nametype.KRB_NT_PRINCIPAL, username),
		keytab:          keytab.New(),
		password:        nil,
		attributes:      make(map[string]any),
		validUntil:      time.Time{},
		authenticated:   false,
		human:           true,
		authTime:        time.Time{},
		groupMembership: make(map[string]bool),
		sessionID:       generateSessionUUID(),
		delegated:       nil,
	}
}

// NewFromPrincipalName creates a new Credentials instance with the user details provides as a PrincipalName type.
func NewFromPrincipalName(cname types.PrincipalName, realm string) *Credentials {
	c := New(cname.PrincipalNameString(), realm)
	c.cname = cname
	return c
}

// WithKeytab sets the Keytab in the Credentials struct.
func (c *Credentials) WithKeytab(kt *keytab.Keytab) *Credentials {
	c.keytab = kt
	clear(c.password)
	c.password = nil
	return c
}

// Keytab returns the credential's Keytab.
func (c *Credentials) Keytab() *keytab.Keytab {
	return c.keytab
}

// HasKeytab queries if the Credentials has a keytab defined.
func (c *Credentials) HasKeytab() bool {
	if c.keytab != nil && len(c.keytab.Entries) > 0 {
		return true
	}
	return false
}

// WithPassword sets the password in the Credentials struct.
// A defensive copy is stored so callers may clear their buffer immediately.
func (c *Credentials) WithPassword(password []byte) *Credentials {
	clear(c.password)
	c.password = append([]byte(nil), password...)
	c.keytab = keytab.New() // clear any keytab
	return c
}

// Password returns a copy of the credential's password.
func (c *Credentials) Password() []byte {
	return append([]byte(nil), c.password...)
}

// HasPassword queries if the Credentials has a password defined.
func (c *Credentials) HasPassword() bool {
	return len(c.password) > 0
}

// SetValidUntil sets the expiry time of the credentials
func (c *Credentials) SetValidUntil(t time.Time) {
	c.validUntil = t
}

// SetADCredentials adds ADCredentials attributes to the credentials
func (c *Credentials) SetADCredentials(a ADCredentials) {
	c.SetAttribute(AttributeKeyADCredentials, a)
	if a.FullName != "" {
		c.SetDisplayName(a.FullName)
	}
	if a.EffectiveName != "" {
		c.SetUserName(a.EffectiveName)
	}
	for i := range a.GroupMembershipSIDs {
		c.AddAuthzAttribute(a.GroupMembershipSIDs[i])
	}
}

// SetDelegatedCredentials stores delegated Kerberos credentials.
func (c *Credentials) SetDelegatedCredentials(delegated []*Credential) {
	c.delegated = cloneDelegatedCredentials(delegated)
}

// DelegatedCredentials returns defensive copies of delegated Kerberos credentials.
// Delegated credentials are intentionally excluded from Credentials serialization.
func (c *Credentials) DelegatedCredentials() []*Credential {
	return cloneDelegatedCredentials(c.delegated)
}

func cloneDelegatedCredentials(credentials []*Credential) []*Credential {
	cloned := make([]*Credential, 0, len(credentials))
	for _, credential := range credentials {
		if credential == nil {
			continue
		}
		copyCredential := *credential
		copyCredential.Client.PrincipalName.NameString = append([]string(nil), credential.Client.PrincipalName.NameString...)
		copyCredential.Server.PrincipalName.NameString = append([]string(nil), credential.Server.PrincipalName.NameString...)
		copyCredential.Key.KeyValue = append([]byte(nil), credential.Key.KeyValue...)
		copyCredential.TicketFlags.Bytes = append([]byte(nil), credential.TicketFlags.Bytes...)
		copyCredential.Addresses = append([]types.HostAddress(nil), credential.Addresses...)
		for i := range copyCredential.Addresses {
			copyCredential.Addresses[i].Address = append([]byte(nil), credential.Addresses[i].Address...)
		}
		copyCredential.AuthData = append([]types.AuthorizationDataEntry(nil), credential.AuthData...)
		for i := range copyCredential.AuthData {
			copyCredential.AuthData[i].ADData = append([]byte(nil), credential.AuthData[i].ADData...)
		}
		copyCredential.Ticket = append([]byte(nil), credential.Ticket...)
		copyCredential.SecondTicket = append([]byte(nil), credential.SecondTicket...)
		cloned = append(cloned, &copyCredential)
	}
	return cloned
}

// GetADCredentials returns ADCredentials attributes sorted in the credential
func (c *Credentials) GetADCredentials() ADCredentials {
	a, _ := c.attributes[AttributeKeyADCredentials].(ADCredentials)
	return a
}

// SetCertificateIdentity stores certificate authentication details.
func (c *Credentials) SetCertificateIdentity(identity CertificateIdentity) {
	identity.Chain = append([]*x509.Certificate(nil), identity.Chain...)
	c.SetAttribute(AttributeKeyCertificateIdentity, identity)
}

// GetCertificateIdentity returns certificate authentication details.
func (c *Credentials) GetCertificateIdentity() (CertificateIdentity, bool) {
	identity, ok := c.attributes[AttributeKeyCertificateIdentity].(CertificateIdentity)
	identity.Chain = append([]*x509.Certificate(nil), identity.Chain...)
	return identity, ok
}

// Methods to implement Identity interface

// UserName returns the credential's username.
func (c *Credentials) UserName() string {
	return c.username
}

// SetUserName sets the username value on the credential.
func (c *Credentials) SetUserName(s string) {
	c.username = s
}

// CName returns the credential's client principal name.
func (c *Credentials) CName() types.PrincipalName {
	return c.cname
}

// SetCName sets the client principal name on the credential.
func (c *Credentials) SetCName(pn types.PrincipalName) {
	c.cname = pn
}

// Domain returns the credential's domain.
func (c *Credentials) Domain() string {
	return c.realm
}

// SetDomain sets the domain value on the credential.
func (c *Credentials) SetDomain(s string) {
	c.realm = s
}

// Realm returns the credential's realm. Same as the domain.
func (c *Credentials) Realm() string {
	return c.Domain()
}

// SetRealm sets the realm value on the credential. Same as the domain
func (c *Credentials) SetRealm(s string) {
	c.SetDomain(s)
}

// DisplayName returns the credential's display name.
func (c *Credentials) DisplayName() string {
	return c.displayName
}

// SetDisplayName sets the display name value on the credential.
func (c *Credentials) SetDisplayName(s string) {
	c.displayName = s
}

// Human returns if the  credential represents a human or not.
func (c *Credentials) Human() bool {
	return c.human
}

// SetHuman sets the credential as human.
func (c *Credentials) SetHuman(b bool) {
	c.human = b
}

// AuthTime returns the time the credential was authenticated.
func (c *Credentials) AuthTime() time.Time {
	return c.authTime
}

// SetAuthTime sets the time the credential was authenticated.
func (c *Credentials) SetAuthTime(t time.Time) {
	c.authTime = t
}

// AuthzAttributes returns the credentials authorizing attributes.
func (c *Credentials) AuthzAttributes() []string {
	s := make([]string, len(c.groupMembership))
	i := 0
	for a := range c.groupMembership {
		s[i] = a
		i++
	}
	return s
}

// Authenticated indicates if the credential has been successfully authenticated or not.
func (c *Credentials) Authenticated() bool {
	return c.authenticated
}

// SetAuthenticated sets the credential as having been successfully authenticated.
func (c *Credentials) SetAuthenticated(b bool) {
	c.authenticated = b
}

// AddAuthzAttribute adds an authorization attribute to the credential.
func (c *Credentials) AddAuthzAttribute(a string) {
	c.groupMembership[a] = true
}

// RemoveAuthzAttribute removes an authorization attribute from the credential.
func (c *Credentials) RemoveAuthzAttribute(a string) {
	if _, ok := c.groupMembership[a]; !ok {
		return
	}
	delete(c.groupMembership, a)
}

// EnableAuthzAttribute toggles an authorization attribute to an enabled state on the credential.
func (c *Credentials) EnableAuthzAttribute(a string) {
	if enabled, ok := c.groupMembership[a]; ok && !enabled {
		c.groupMembership[a] = true
	}
}

// DisableAuthzAttribute toggles an authorization attribute to a disabled state on the credential.
func (c *Credentials) DisableAuthzAttribute(a string) {
	if enabled, ok := c.groupMembership[a]; ok && enabled {
		c.groupMembership[a] = false
	}
}

// Authorized indicates if the credential has the specified authorizing attribute.
func (c *Credentials) Authorized(a string) bool {
	if enabled, ok := c.groupMembership[a]; ok && enabled {
		return true
	}
	return false
}

// SessionID returns the credential's session ID.
func (c *Credentials) SessionID() string {
	return c.sessionID
}

// Expired indicates if the credential has expired.
func (c *Credentials) Expired() bool {
	if !c.validUntil.IsZero() && time.Now().UTC().After(c.validUntil) {
		return true
	}
	return false
}

// ValidUntil returns the credential's valid until date
func (c *Credentials) ValidUntil() time.Time {
	return c.validUntil
}

// Attributes returns the Credentials' attributes map.
func (c *Credentials) Attributes() map[string]any {
	return c.attributes
}

// SetAttribute sets the value of an attribute.
func (c *Credentials) SetAttribute(k string, v any) {
	c.attributes[k] = v
}

// SetAttributes replaces the attributes map with the one provided.
func (c *Credentials) SetAttributes(a map[string]any) {
	c.attributes = a
}

// RemoveAttribute deletes an attribute from the attribute map that has the key provided.
func (c *Credentials) RemoveAttribute(k string) {
	delete(c.attributes, k)
}

func registerCredentialGobTypes() {
	var ad ADCredentials
	gob.Register(map[string]any{})
	gob.Register(ad)
}

// Marshal encodes credential metadata as gob. It records whether a password or
// keytab is configured without encoding either one. Attributes are included,
// so the output may contain sensitive information.
func (c *Credentials) Marshal() ([]byte, error) {
	registerCredentialGobTypes()
	buf := new(bytes.Buffer)
	enc := gob.NewEncoder(buf)
	mc := marshalCredentials{
		Username:        c.username,
		DisplayName:     c.displayName,
		Realm:           c.realm,
		CName:           c.cname,
		Keytab:          c.HasKeytab(),
		Password:        c.HasPassword(),
		Attributes:      c.attributes,
		ValidUntil:      c.validUntil,
		Authenticated:   c.authenticated,
		Human:           c.human,
		AuthTime:        c.authTime,
		GroupMembership: c.groupMembership,
		SessionID:       c.sessionID,
	}
	if err := enc.Encode(&mc); err != nil {
		return nil, fmt.Errorf("encode credentials gob: %w", err)
	}
	return buf.Bytes(), nil
}

// Unmarshal restores credential metadata from a trusted gob payload. A decode
// failure leaves the receiver unchanged. Passwords and keytabs are not restored.
func (c *Credentials) Unmarshal(b []byte) error {
	registerCredentialGobTypes()
	mc := new(marshalCredentials)
	buf := bytes.NewBuffer(b)
	dec := gob.NewDecoder(buf)
	if err := dec.Decode(mc); err != nil {
		return fmt.Errorf("decode credentials gob: %w", err)
	}
	c.username = mc.Username
	c.displayName = mc.DisplayName
	c.realm = mc.Realm
	c.cname = mc.CName
	c.attributes = mc.Attributes
	c.validUntil = mc.ValidUntil
	c.authenticated = mc.Authenticated
	c.human = mc.Human
	c.authTime = mc.AuthTime
	c.groupMembership = mc.GroupMembership
	c.sessionID = mc.SessionID
	return nil
}

// Clear wipes secret material (password, keytab keys, and delegated ticket
// keys) held by c.
func (c *Credentials) Clear() {
	if c == nil {
		return
	}
	clear(c.password)
	c.password = nil
	if c.keytab != nil {
		c.keytab.Clear()
		c.keytab = nil
	}
	for _, cred := range c.delegated {
		if cred == nil {
			continue
		}
		cred.Key.Clear()
		clear(cred.Ticket)
		clear(cred.SecondTicket)
	}
	c.delegated = nil
	c.authenticated = false
}

// JSON encodes credential metadata without including passwords, keytab contents,
// or attributes.
func (c *Credentials) JSON() (string, error) {
	mc := marshalCredentials{
		Username:        c.username,
		DisplayName:     c.displayName,
		Realm:           c.realm,
		CName:           c.cname,
		Keytab:          c.HasKeytab(),
		Password:        c.HasPassword(),
		Attributes:      nil,
		ValidUntil:      c.validUntil,
		Authenticated:   c.authenticated,
		Human:           c.human,
		AuthTime:        c.authTime,
		GroupMembership: nil,
		SessionID:       c.sessionID,
	}
	b, err := json.MarshalIndent(mc, "", "  ")
	if err != nil {
		return "", fmt.Errorf("encode credentials JSON: %w", err)
	}
	return string(b), nil
}

func generateSessionUUID() string {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "00unique-sess-ions-uuid-unavailable0"
	}
	// RFC 4122 version 4 and variant 10xx.
	raw[6] = (raw[6] & 0x0f) | 0x40
	raw[8] = (raw[8] & 0x3f) | 0x80

	var dst [36]byte
	hex.Encode(dst[0:8], raw[0:4])
	dst[8] = '-'
	hex.Encode(dst[9:13], raw[4:6])
	dst[13] = '-'
	hex.Encode(dst[14:18], raw[6:8])
	dst[18] = '-'
	hex.Encode(dst[19:23], raw[8:10])
	dst[23] = '-'
	hex.Encode(dst[24:36], raw[10:16])
	return string(dst[:])
}
