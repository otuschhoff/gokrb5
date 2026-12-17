package config

import (
	"net"
	"slices"
	"strings"

	"github.com/otuschhoff/gokrb5/v9/iana/etypeid"
)

// DNSCanonicalizeMode controls how host-based service principal names are
// canonicalized via DNS CNAME records (MIT Kerberos 1.18+
// dns_canonicalize_hostname).
type DNSCanonicalizeMode string

const (
	// DNSCanonicalizeFalse disables DNS CNAME canonicalization and fallback.
	DNSCanonicalizeFalse DNSCanonicalizeMode = "false"
	// DNSCanonicalizeTrue enables eager HTTP SPN DNS CNAME canonicalization
	// and bounded CNAME fallback on KDC_ERR_S_PRINCIPAL_UNKNOWN.
	DNSCanonicalizeTrue DNSCanonicalizeMode = "true"
	// DNSCanonicalizeFallback tries the original SPN first and only follows
	// DNS CNAME records if the KDC returns KDC_ERR_S_PRINCIPAL_UNKNOWN.
	// This is the default effective mode when DNSCanonicalizeHostname is true
	// and dns_canonicalize_hostname was not explicitly set to true.
	DNSCanonicalizeFallback DNSCanonicalizeMode = "fallback"
)

// ParseDNSCanonicalizeMode parses a krb5.conf dns_canonicalize_hostname value
// ("fallback" or any boolean literal accepted by krb5.conf).
func ParseDNSCanonicalizeMode(value string) (DNSCanonicalizeMode, error) {
	trimmed := strings.TrimSpace(value)
	if strings.EqualFold(trimmed, string(DNSCanonicalizeFallback)) {
		return DNSCanonicalizeFallback, nil
	}
	v, err := parseBoolean(trimmed)
	if err != nil {
		return "", err
	}
	if v {
		return DNSCanonicalizeTrue, nil
	}
	return DNSCanonicalizeFalse, nil
}

// DNSCanonicalizeHostnameMode returns the effective dns_canonicalize_hostname
// mode. When DNSCanonicalizeHostname is false it returns DNSCanonicalizeFalse.
// When DNSCanonicalizeHostname is true and no explicit mode was parsed or set,
// it defaults to DNSCanonicalizeFallback.
func (l LibDefaults) DNSCanonicalizeHostnameMode() DNSCanonicalizeMode {
	if !l.DNSCanonicalizeHostname {
		return DNSCanonicalizeFalse
	}
	if l.dnsCanonicalizeHostnameMode == DNSCanonicalizeTrue {
		return DNSCanonicalizeTrue
	}
	return DNSCanonicalizeFallback
}

// SetDNSCanonicalizeHostnameMode sets both the effective
// dns_canonicalize_hostname mode and the boolean DNSCanonicalizeHostname field.
// Unrecognized mode values are ignored.
func (l *LibDefaults) SetDNSCanonicalizeHostnameMode(mode DNSCanonicalizeMode) {
	switch mode {
	case DNSCanonicalizeFalse:
		l.DNSCanonicalizeHostname = false
		l.dnsCanonicalizeHostnameMode = DNSCanonicalizeFalse
	case DNSCanonicalizeTrue:
		l.DNSCanonicalizeHostname = true
		l.dnsCanonicalizeHostnameMode = DNSCanonicalizeTrue
	case DNSCanonicalizeFallback:
		l.DNSCanonicalizeHostname = true
		l.dnsCanonicalizeHostnameMode = DNSCanonicalizeFallback
	}
}

// Clone returns a deep copy of c so callers can apply policies such as
// [Config.EnforceAESOnly] without mutating a shared configuration.
func (c *Config) Clone() *Config {
	if c == nil {
		return nil
	}
	cp := *c
	cp.LibDefaults = cloneLibDefaults(c.LibDefaults)
	if c.Realms != nil {
		cp.Realms = make([]Realm, len(c.Realms))
		for i, r := range c.Realms {
			cp.Realms[i] = Realm{
				Realm:         r.Realm,
				AdminServer:   slices.Clone(r.AdminServer),
				DefaultDomain: r.DefaultDomain,
				KDC:           slices.Clone(r.KDC),
				KPasswdServer: slices.Clone(r.KPasswdServer),
				MasterKDC:     slices.Clone(r.MasterKDC),
			}
		}
	}
	if c.DomainRealm != nil {
		cp.DomainRealm = make(DomainRealm, len(c.DomainRealm))
		for k, v := range c.DomainRealm {
			cp.DomainRealm[k] = v
		}
	}
	cp.unresolvedDirectives = slices.Clone(c.unresolvedDirectives)
	cp.warnings = slices.Clone(c.warnings)
	cp.srvCache = newSRVCache()
	return &cp
}

func cloneLibDefaults(l LibDefaults) LibDefaults {
	l.DefaultTGSEnctypes = slices.Clone(l.DefaultTGSEnctypes)
	l.DefaultTktEnctypes = slices.Clone(l.DefaultTktEnctypes)
	l.DefaultTGSEnctypeIDs = slices.Clone(l.DefaultTGSEnctypeIDs)
	l.DefaultTktEnctypeIDs = slices.Clone(l.DefaultTktEnctypeIDs)
	if l.ExtraAddresses != nil {
		ips := make([]net.IP, len(l.ExtraAddresses))
		for i, ip := range l.ExtraAddresses {
			ips[i] = slices.Clone(ip)
		}
		l.ExtraAddresses = ips
	}
	l.KDCDefaultOptions.Bytes = slices.Clone(l.KDCDefaultOptions.Bytes)
	l.PermittedEnctypes = slices.Clone(l.PermittedEnctypes)
	l.PermittedEnctypeIDs = slices.Clone(l.PermittedEnctypeIDs)
	l.PreferredPreauthTypes = slices.Clone(l.PreferredPreauthTypes)
	l.PKINITAnchors = slices.Clone(l.PKINITAnchors)
	l.PKINITIdentities = slices.Clone(l.PKINITIdentities)
	l.PKINITPool = slices.Clone(l.PKINITPool)
	return l
}

// EnforceAESOnly disables weak cryptography and restricts DefaultTktEnctypes,
// DefaultTGSEnctypes, PermittedEnctypes, and their ID slices to AES enctypes.
func (c *Config) EnforceAESOnly() {
	if c == nil {
		return
	}
	c.LibDefaults.AllowWeakCrypto = false
	c.EnforcePermittedEnctypes(etypeid.AESEnctypeIDs())
}

// EnforcePermittedEnctypes restricts DefaultTktEnctypes, DefaultTGSEnctypes,
// PermittedEnctypes, and their ID slices to the provided permitted enctype IDs.
// Existing preference order is preserved; if no existing entries remain in a
// list, the deduplicated permitted list is used instead.
func (c *Config) EnforcePermittedEnctypes(permitted []int32) {
	if c == nil || len(permitted) == 0 {
		return
	}
	unique := make([]int32, 0, len(permitted))
	for _, id := range permitted {
		if !slices.Contains(unique, id) {
			unique = append(unique, id)
		}
	}
	allAES := true
	for _, id := range unique {
		if !etypeid.IsAES(id) {
			allAES = false
			break
		}
	}
	if allAES {
		c.LibDefaults.AllowWeakCrypto = false
	}
	c.LibDefaults.DefaultTktEnctypeIDs, c.LibDefaults.DefaultTktEnctypes = filterConfigEnctypes(
		c.LibDefaults.DefaultTktEnctypeIDs, unique,
	)
	c.LibDefaults.DefaultTGSEnctypeIDs, c.LibDefaults.DefaultTGSEnctypes = filterConfigEnctypes(
		c.LibDefaults.DefaultTGSEnctypeIDs, unique,
	)
	c.LibDefaults.PermittedEnctypeIDs, c.LibDefaults.PermittedEnctypes = filterConfigEnctypes(
		c.LibDefaults.PermittedEnctypeIDs, unique,
	)
}

func filterConfigEnctypes(existing, permitted []int32) ([]int32, []string) {
	filtered := make([]int32, 0, len(existing))
	for _, id := range existing {
		if slices.Contains(permitted, id) && !slices.Contains(filtered, id) {
			filtered = append(filtered, id)
		}
	}
	if len(filtered) == 0 {
		filtered = slices.Clone(permitted)
	}
	names := make([]string, len(filtered))
	for i, id := range filtered {
		names[i] = etypeid.ETypeToString(id)
	}
	return filtered, names
}
