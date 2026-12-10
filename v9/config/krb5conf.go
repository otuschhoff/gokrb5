// Package config implements KRB5 client and service configuration as described at
// https://web.mit.edu/kerberos/krb5-latest/doc/admin/conf_files/krb5_conf.html.
package config

import (
	"bufio"
	"bytes"
	"encoding/asn1"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os/user"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/otuschhoff/gokrb5/v9/iana/chksumtype"
	"github.com/otuschhoff/gokrb5/v9/iana/etypeid"
)

// Config represents the KRB5 configuration.
type Config struct {
	LibDefaults LibDefaults
	Realms      []Realm
	DomainRealm DomainRealm
	// CaPaths
	// AppDefaults
	// Plugins

	unresolvedDirectives []string
	warnings             []Warning
}

// WeakETypeList is the historical list of weak enctype names, retained for
// compatibility. The configuration parser applies its policy to enctype IDs.
const WeakETypeList = "des-cbc-crc des-cbc-md4 des-cbc-md5 des-cbc-raw des3-cbc-raw des-hmac-sha1 " +
	"arcfour-hmac-exp rc4-hmac-exp arcfour-hmac-md5-exp des"

const defaultEnctypes = "aes256-cts-hmac-sha1-96 aes128-cts-hmac-sha1-96"

const (
	defaultCCacheName         = "FILE:/tmp/krb5cc_%{euid}"
	defaultCCacheType         = 4
	defaultClockskew          = 5 * time.Minute
	defaultTicketLifetime     = 24 * time.Hour
	defaultUDPPreferenceLimit = 1465
	defaultKDCPort            = "88"
	defaultKPasswdPort        = "464"
	defaultPKINITDHMinBits    = 2048
)

// New creates a new config struct instance.
func New() *Config {
	d := make(DomainRealm)
	return &Config{
		LibDefaults: newLibDefaults(),
		Realms:      nil, // Preserve the JSON null when no realms are configured.
		DomainRealm: d,
	}
}

// NewFromString parses Kerberos configuration text.
// Fatal parse errors return (nil, err). Non-fatal warnings are recorded on the
// returned [Config] and can be inspected via [Config.Warnings] or [Parse].
func NewFromString(s string) (*Config, error) {
	cfg, _, err := Parse(s)
	return cfg, err
}

// Parse parses Kerberos configuration text and returns any non-fatal warnings
// separately from fatal parse errors.
func Parse(s string) (*Config, []Warning, error) {
	return ParseReader(strings.NewReader(s))
}

// NewFromReader parses Kerberos configuration from r without closing it.
// Fatal parse errors return (nil, err). Non-fatal warnings are recorded on the
// returned [Config] and can be inspected via [Config.Warnings] or [ParseReader].
func NewFromReader(r io.Reader) (*Config, error) {
	cfg, _, err := ParseReader(r)
	return cfg, err
}

// ParseReader parses Kerberos configuration from r without closing it and
// returns non-fatal warnings separately from fatal parse errors.
func ParseReader(r io.Reader) (*Config, []Warning, error) {
	return ParseScanner(bufio.NewScanner(r))
}

// NewFromScanner parses Kerberos configuration from a scanner that yields one
// line per token. To configure the scanner's buffer and token size limit,
// call [bufio.Scanner.Buffer] before passing the scanner in.
//
// Fatal parse or scanner errors return (nil, err). Non-fatal warnings are
// recorded on the returned [Config] and can be inspected via [Config.Warnings]
// or [ParseScanner].
func NewFromScanner(scanner *bufio.Scanner) (*Config, error) {
	cfg, _, err := ParseScanner(scanner)
	return cfg, err
}

// ParseScanner parses Kerberos configuration from a scanner and returns
// non-fatal warnings separately from fatal parse errors.
func ParseScanner(scanner *bufio.Scanner) (*Config, []Warning, error) {
	c := New()
	chunks, err := scanConfigChunks(scanner)
	if err != nil {
		return nil, nil, fmt.Errorf("error reading Kerberos configuration: %w", err)
	}

	for _, chunk := range chunks {
		if chunk.directiveKind != "" {
			c.recordUnresolvedDirective(chunk.directiveKind)
			c.recordWarning(Warning{
				Directive: chunk.directiveKind,
				Message:   chunk.directiveKind + " directive is not supported when parsing from a reader",
			})
			continue
		}
		sectionWarning, parseErr := parseConfigSection(c, chunk.section, chunk.lines)
		if parseErr != nil {
			return nil, nil, parseErr
		}
		if sectionWarning != nil {
			c.recordWarning(warningFromError(sectionWarning))
		}
	}
	return c, c.Warnings(), nil
}

func (c *Config) recordWarning(w Warning) {
	if c == nil || w.Message == "" {
		return
	}
	c.warnings = append(c.warnings, w)
}

func warningFromError(err error) Warning {
	if ud, ok := errors.AsType[UnsupportedDirective](err); ok {
		return Warning{Directive: ud.Directive(), Message: ud.Error()}
	}
	return Warning{Directive: "", Message: err.Error()}
}

// Warnings returns a copy of any non-fatal warnings encountered while parsing
// the configuration (such as unsupported legacy v4 directives).
func (c *Config) Warnings() []Warning {
	if c == nil || len(c.warnings) == 0 {
		return nil
	}
	return slices.Clone(c.warnings)
}

// UnresolvedDirectives returns the names of any directives (such as "include",
// "includedir", or "module") encountered during parsing that were not resolved.
func (c *Config) UnresolvedDirectives() []string {
	if c == nil || len(c.unresolvedDirectives) == 0 {
		return nil
	}
	return slices.Clone(c.unresolvedDirectives)
}

// HasUnresolvedDirectives reports whether parsing encountered any unresolved
// directives such as "include", "includedir", or "module".
func (c *Config) HasUnresolvedDirectives() bool {
	return c != nil && len(c.unresolvedDirectives) > 0
}

// LibDefaults represents the [libdefaults] section of the configuration.
type LibDefaults struct {
	ADSite          string
	AllowWeakCrypto bool // allows explicitly configured legacy enctypes; default false
	// ap_req_checksum_type int //unlikely to support this
	Canonicalize            bool          // default false
	CCacheType              int           // default is 4. unlikely to implement older
	Clockskew               time.Duration // max allowed skew in seconds, default 300
	DefaultCCacheName       string        // default FILE:/tmp/krb5cc_%{euid}
	DefaultClientKeytabName string        // default is build-time configurable in MIT krb5
	DefaultKeytabName       string        // default /etc/krb5.keytab
	DefaultRealm            string
	DefaultTGSEnctypes      []string // default AES256 then AES128 (RFC 3962)
	DefaultTktEnctypes      []string // default AES256 then AES128 (RFC 3962)
	DefaultTGSEnctypeIDs    []int32
	DefaultTktEnctypeIDs    []int32
	DNSCanonicalizeHostname bool // default true
	DNSLookupKDC            bool // default false
	DNSLookupRealm          bool
	ExtraAddresses          []net.IP       // Not implementing yet
	Forwardable             bool           // default false
	IgnoreAcceptorHostname  bool           // default false
	K5LoginAuthoritative    bool           // default false
	K5LoginDirectory        string         // default user's home directory. Must be owned by the user or root
	KDCDefaultOptions       asn1.BitString // default 0x00000010 (KDC_OPT_RENEWABLE_OK)
	KDCTimeSync             int            // default 1
	// kdc_req_checksum_type int //unlikely to implement as for very old KDCs
	NoAddresses         bool     // default true
	PermittedEnctypes   []string // default AES256 then AES128 (RFC 3962)
	PermittedEnctypeIDs []int32
	// plugin_base_dir string //not supporting plugins
	// PreferredPreauthTypes defaults to 17, 16, 15, 14, which forces libkrb5
	// to attempt PKINIT if it is supported.
	PreferredPreauthTypes []int
	PKINITAnchors         []string      `json:"-"`
	PKINITIdentities      []string      `json:"-"`
	PKINITKDCHostname     string        `json:"-"`
	PKINITEKUChecking     string        `json:"-"`
	PKINITRequireCRLCheck bool          `json:"-"`
	PKINITDHMinBits       int           `json:"-"`
	PKINITPool            []string      `json:"-"`
	Proxiable             bool          // default false
	RDNS                  bool          // default true
	RealmTryDomains       int           // default -1
	RequestPAC            bool          // default true
	RenewLifetime         time.Duration // default 0
	SafeChecksumType      int           // default 8
	TicketLifetime        time.Duration // default 1 day
	// UDPPreferenceLimit of 1 means to always use TCP. MIT krb5 defaults to
	// 1465 and does not allow values above 32700.
	UDPPreferenceLimit int
	VerifyAPReqNofail  bool // default false

	defaultCCacheNameExplicit   bool
	dnsCanonicalizeHostnameMode DNSCanonicalizeMode
}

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

// DefaultCCacheNameExplicit reports whether default_ccache_name was explicitly
// set in a parsed [libdefaults] section rather than populated from the built-in default.
func (l LibDefaults) DefaultCCacheNameExplicit() bool {
	return l.defaultCCacheNameExplicit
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

// Create a new LibDefaults struct.
func newLibDefaults() LibDefaults {
	var l LibDefaults
	usr, _ := user.Current()
	if usr != nil {
		l.K5LoginDirectory = usr.HomeDir
	}
	optionBytes := []byte{0x00, 0x00, 0x00, 0x10}
	l.KDCDefaultOptions = asn1.BitString{
		Bytes:     optionBytes,
		BitLength: len(optionBytes) * bitsPerByte,
	}
	l.CCacheType = defaultCCacheType
	l.Clockskew = defaultClockskew
	l.DefaultCCacheName = defaultCCacheName
	l.DefaultClientKeytabName = "FILE:/var/kerberos/krb5/user/%{euid}/client.keytab"
	l.DefaultKeytabName = "/etc/krb5.keytab"
	l.DefaultTGSEnctypes = strings.Fields(defaultEnctypes)
	l.DefaultTktEnctypes = strings.Fields(defaultEnctypes)
	l.DNSCanonicalizeHostname = true
	l.KDCTimeSync = 1
	l.NoAddresses = true
	l.PermittedEnctypes = strings.Fields(defaultEnctypes)
	l.PKINITEKUChecking = pkinitEKUModeKDC
	l.PKINITDHMinBits = defaultPKINITDHMinBits
	l.RDNS = true
	l.RealmTryDomains = -1
	l.RequestPAC = true
	l.SafeChecksumType = int(chksumtype.RSA_MD5_DES)
	l.TicketLifetime = defaultTicketLifetime
	l.UDPPreferenceLimit = defaultUDPPreferenceLimit
	l.PreferredPreauthTypes = []int{17, 16, 15, 14}

	l.DefaultTGSEnctypeIDs = parseETypes(l.DefaultTGSEnctypes, l.AllowWeakCrypto)
	l.DefaultTktEnctypeIDs = parseETypes(l.DefaultTktEnctypes, l.AllowWeakCrypto)
	l.PermittedEnctypeIDs = parseETypes(l.PermittedEnctypes, l.AllowWeakCrypto)
	return l
}

// Parse the lines of the [libdefaults] section of the configuration into the LibDefaults struct.
func (l *LibDefaults) parseLines(lines []string) error {
	for _, line := range lines {
		// Remove comments after the values
		if idx := strings.IndexAny(line, "#;"); idx != -1 {
			line = line[:idx]
		}
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		rawKey, rawVal, ok := strings.Cut(line, "=")
		if !ok {
			return InvalidErrorf("libdefaults section line (%s)", line)
		}
		rawVal, _, _ = strings.Cut(rawVal, "=")

		key := strings.TrimSpace(strings.ToLower(rawKey))
		if err := l.parseOption(key, rawVal, line); err != nil {
			return err
		}
	}
	l.DefaultTGSEnctypeIDs = parseETypes(l.DefaultTGSEnctypes, l.AllowWeakCrypto)
	l.DefaultTktEnctypeIDs = parseETypes(l.DefaultTktEnctypes, l.AllowWeakCrypto)
	l.PermittedEnctypeIDs = parseETypes(l.PermittedEnctypes, l.AllowWeakCrypto)
	return nil
}

// Realm represents an entry in the [realms] section of the configuration.
type Realm struct {
	Realm       string
	AdminServer []string
	// auth_to_local //Not implementing for now
	// auth_to_local_names //Not implementing for now
	DefaultDomain string
	KDC           []string
	KPasswdServer []string // default admin_server:464
	MasterKDC     []string
}

type realmLineState struct {
	depth     int
	isIgnored bool
	hasV4     bool
}

type realmFinalValues struct {
	adminServer   bool
	kdc           bool
	kpasswdServer bool
	masterKDC     bool
}

// parseLines applies directives in order and returns a warning for legacy v4 settings.
func (r *Realm) parseLines(name string, lines []string) error {
	r.Realm = name
	var state realmLineState
	var final realmFinalValues
	for _, line := range lines {
		line = state.directiveLine(line)
		if line == "" {
			continue
		}
		skip, err := state.skipDirective(line)
		if err != nil {
			return err
		}
		if !skip {
			applyRealmDirective(r, line, &final)
		}
	}
	defaultRealmKPasswdServers(r)
	if state.hasV4 {
		return UnsupportedDirective{text: "v4 configurations are not supported"}
	}
	return nil
}

func (s *realmLineState) directiveLine(line string) string {
	// Legacy blocks check the raw line for braces before stripping comments.
	inIgnoredBlock := s.isIgnored && s.depth > 0
	if inIgnoredBlock && !strings.ContainsAny(line, "{}") {
		return ""
	}
	if idx := strings.IndexAny(line, "#;"); idx != -1 {
		line = line[:idx]
	}
	return strings.TrimSpace(line)
}

func (s *realmLineState) skipDirective(line string) (bool, error) {
	closesBlock := strings.Contains(line, "}")
	if !closesBlock && !strings.Contains(line, "=") {
		return false, InvalidErrorf("realms section line (%s)", line)
	}
	if strings.Contains(line, "v4_") {
		s.isIgnored = true
		s.hasV4 = true
	}
	if strings.Contains(line, "{") {
		s.depth++
		if s.isIgnored {
			return true, nil
		}
	}
	if !closesBlock {
		return false, nil
	}
	return s.closeBlock()
}

func (s *realmLineState) closeBlock() (bool, error) {
	s.depth--
	if s.depth < 0 {
		return false, InvalidErrorf("unpaired curly brackets")
	}
	if !s.isIgnored {
		return false, nil
	}
	if s.depth == 0 {
		s.isIgnored = false
	}
	return true, nil
}

func applyRealmDirective(r *Realm, line string, final *realmFinalValues) {
	rawKey, rawVal, _ := strings.Cut(line, "=")
	rawVal, _, _ = strings.Cut(rawVal, "=")
	key := strings.TrimSpace(strings.ToLower(rawKey))
	value := strings.TrimSpace(rawVal)
	switch key {
	case "admin_server":
		appendUntilFinal(&r.AdminServer, value, &final.adminServer)
	case "default_domain":
		r.DefaultDomain = value
	case "kdc":
		appendUntilFinal(&r.KDC, realmKDCWithDefaultPort(value), &final.kdc)
	case "kpasswd_server":
		appendUntilFinal(&r.KPasswdServer, value, &final.kpasswdServer)
	case "master_kdc":
		appendUntilFinal(&r.MasterKDC, value, &final.masterKDC)
	}
}

func realmKDCWithDefaultPort(value string) string {
	if strings.Contains(value, ":") {
		return value
	}
	if host, isFinal := strings.CutSuffix(value, "*"); isFinal {
		return strings.TrimSpace(host) + ":" + defaultKDCPort + "*"
	}
	return strings.TrimSpace(value) + ":" + defaultKDCPort
}

func defaultRealmKPasswdServers(r *Realm) {
	if len(r.KPasswdServer) != 0 || len(r.AdminServer) == 0 {
		return
	}
	r.KPasswdServer = make([]string, 0, len(r.AdminServer))
	for _, server := range r.AdminServer {
		host, _, _ := strings.Cut(server, ":")
		r.KPasswdServer = append(r.KPasswdServer, host+":"+defaultKPasswdPort)
	}
}

type realmBlock struct {
	name  string
	start int
	depth int
}

// advance reports whether the line closes the outer block. Each line contributes
// at most one opening and one closing brace, in that order.
func (b *realmBlock) advance(i int, line string) (bool, error) {
	if idx := strings.IndexAny(line, "#;"); idx != -1 {
		line = line[:idx]
	}
	line = strings.TrimSpace(line)
	if strings.Contains(line, "{") {
		b.depth++
		name, _, ok := strings.Cut(line, "=")
		if !ok {
			return false, fmt.Errorf("realm configuration line invalid: %s", line)
		}
		if b.depth == 1 {
			b.start = i
			b.name = strings.TrimSpace(name)
		}
	}
	if !strings.Contains(line, "}") {
		return false, nil
	}
	if b.depth == 0 {
		return false, errors.New("invalid Realms section in configuration")
	}
	b.depth--
	return b.depth == 0, nil
}

// parseRealms parses completed realm blocks in order and retains the last warning.
func parseRealms(lines []string) ([]Realm, error) {
	var realms []Realm
	var warning error
	var block realmBlock
	for i, line := range lines {
		closed, err := block.advance(i, line)
		if err != nil {
			return nil, err
		}
		if !closed {
			continue
		}
		var r Realm
		if err := r.parseLines(block.name, lines[block.start+1:i]); err != nil {
			if _, ok := errors.AsType[UnsupportedDirective](err); !ok {
				return realms, err
			}
			warning = err
		}
		realms = append(realms, r)
	}
	return realms, warning
}

// DomainRealm maps the domains to realms representing the [domain_realm] section of the configuration.
type DomainRealm map[string]string

// Parse the lines of the [domain_realm] section of the configuration and add to the mapping.
func (d *DomainRealm) parseLines(lines []string) error {
	for _, line := range lines {
		// Remove comments after the values
		if idx := strings.IndexAny(line, "#;"); idx != -1 {
			line = line[:idx]
		}
		if strings.TrimSpace(line) == "" {
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			return InvalidErrorf("realm line (%s)", line)
		}
		// Preserve the legacy rule that fields after the second '=' are ignored.
		value, _, _ = strings.Cut(value, "=")
		domain := strings.TrimSpace(strings.ToLower(key))
		realm := strings.TrimSpace(value)
		d.addMapping(domain, realm)
	}
	return nil
}

// Add a domain to realm mapping.
func (d *DomainRealm) addMapping(domain, realm string) {
	(*d)[domain] = realm
}

// ResolveRealm looks up domainName in the [DomainRealm] map. It removes one
// trailing dot before checking for an exact match, then checks dot-prefixed
// domain suffixes from most to least specific. Matching is case-sensitive.
// If no mapping matches, ResolveRealm returns "" rather than the default realm.
func (c *Config) ResolveRealm(domainName string) string {
	domainName = strings.TrimSuffix(domainName, ".")

	if r, ok := c.DomainRealm[domainName]; ok {
		return r
	}

	for i, ch := range domainName {
		if ch != '.' {
			continue
		}
		if r, ok := c.DomainRealm[domainName[i:]]; ok {
			return r
		}
	}
	return ""
}

// Load parses Kerberos configuration from cfgPath, resolving MIT-compatible
// include and includedir directives with default safety bounds.
// Use [LoadWithOptions] to customize limits or disable include resolution.
func Load(cfgPath string) (*Config, error) {
	return LoadWithOptions(cfgPath)
}

const realmsSectionName = "realms"

type configChunk struct {
	section       string
	lines         []string
	directiveKind string
	directiveArg  string
}

func scanConfigChunks(scanner *bufio.Scanner) ([]configChunk, error) {
	var chunks []configChunk
	var currentSection string
	var currentLines []string

	flush := func() {
		if currentSection != "" && len(currentLines) > 0 {
			chunks = append(chunks, configChunk{
				section: currentSection,
				lines:   currentLines,
			})
			currentLines = nil
		}
	}

	for scanner.Scan() {
		raw := bytes.TrimSpace(scanner.Bytes())
		if len(raw) == 0 || raw[0] == '#' || raw[0] == ';' {
			continue
		}
		line := string(raw)
		if kind, arg, ok := parseConfigDirective(line); ok {
			flush()
			chunks = append(chunks, configChunk{
				directiveKind: kind,
				directiveArg:  arg,
			})
			continue
		}
		if section, ok := matchSectionHeader(line); ok {
			flush()
			currentSection = section
			continue
		}
		if currentSection != "" {
			currentLines = append(currentLines, line)
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("scan configuration: %w", err)
	}
	flush()
	return chunks, nil
}

func matchSectionHeader(line string) (string, bool) {
	trimmed := strings.TrimLeft(line, " \t\r\n\f\v")
	if len(trimmed) == 0 || trimmed[0] != '[' {
		return "", false
	}
	switch {
	case strings.HasPrefix(trimmed, "[libdefaults]"):
		return "libdefaults", true
	case strings.HasPrefix(trimmed, "[realms]"):
		return realmsSectionName, true
	case strings.HasPrefix(trimmed, "[domain_realm]"):
		return "domain_realm", true
	case strings.Contains(trimmed[1:], "]"):
		return "unknown_section", true
	default:
		return "", false
	}
}

func parseConfigDirective(line string) (string, string, bool) {
	trimmed := strings.TrimSpace(line)
	for _, kind := range []string{"includedir", "include", "module"} {
		if trimmed == kind {
			return kind, "", true
		}
		if rest, ok := strings.CutPrefix(trimmed, kind); ok && len(rest) > 0 && (rest[0] == ' ' || rest[0] == '\t') {
			arg := strings.TrimSpace(rest)
			if strings.HasPrefix(arg, "=") {
				return "", "", false
			}
			return kind, arg, true
		}
	}
	return "", "", false
}

// parseConfigSection returns an unsupported-directive warning separately from a fatal error.
func parseConfigSection(c *Config, section string, lines []string) (error, error) {
	var err error
	var realms []Realm
	switch section {
	case "libdefaults":
		err = c.LibDefaults.parseLines(lines)
	case realmsSectionName:
		realms, err = parseRealms(lines)
	case "domain_realm":
		err = c.DomainRealm.parseLines(lines)
	}
	if err != nil {
		if _, ok := errors.AsType[UnsupportedDirective](err); !ok {
			return nil, fmt.Errorf("error processing %s section: %w", section, err)
		}
	}
	if section == realmsSectionName && len(realms) > 0 {
		c.Realms = append(c.Realms, realms...)
	}
	return err, nil
}

// parseETypes resolves supported names before applying policy so aliases cannot bypass it.
func parseETypes(names []string, allowWeak bool) []int32 {
	var eti []int32
	for _, name := range names {
		id := etypeid.EtypeSupported(name)
		// These are the only supported enctypes deprecated by RFC 8429.
		weak := id == etypeid.RC4_HMAC || id == etypeid.DES3_CBC_SHA1_KD
		if id == 0 || (weak && !allowWeak) {
			continue
		}
		eti = append(eti, id)
	}
	return eti
}

// parseDuration reads the duration formats accepted by krb5.conf.
func parseDuration(s string) (time.Duration, error) {
	s = strings.ReplaceAll(strings.TrimSpace(s), " ", "")

	if days, suffix, ok := strings.Cut(s, "d"); ok {
		return parseDayDuration(days, suffix)
	}

	// handle Nm[Ns]
	d, err := time.ParseDuration(s)
	if err == nil {
		return d, nil
	}

	// handle N
	v, err := strconv.ParseUint(s, 10, 32)
	if err == nil && v > 0 {
		return time.Duration(v) * time.Second, nil
	}

	if strings.Contains(s, ":") {
		return parseColonDuration(s)
	}
	return 0, errors.New("invalid time duration value")
}

func parseDayDuration(days, suffix string) (time.Duration, error) {
	const hoursPerDay = 24
	n, err := strconv.ParseUint(days, 10, 32)
	if err != nil {
		return 0, errors.New("invalid time duration")
	}
	d := time.Duration(n*hoursPerDay) * time.Hour
	if suffix == "" {
		return d, nil
	}
	extra, err := time.ParseDuration(suffix)
	if err != nil {
		return 0, errors.New("invalid time duration")
	}
	return d + extra, nil
}

func parseColonDuration(s string) (time.Duration, error) {
	const (
		hoursAndMinutes = 2
		withSeconds     = 3
	)
	parts := strings.Split(s, ":")
	if len(parts) != hoursAndMinutes && len(parts) != withSeconds {
		return 0, errors.New("invalid time duration value")
	}
	var values [withSeconds]int64
	for i, part := range parts {
		n, err := strconv.ParseInt(part, 10, 16)
		if err != nil {
			return 0, errors.New("invalid time duration value")
		}
		values[i] = n
	}
	return time.Duration(values[0])*time.Hour +
		time.Duration(values[1])*time.Minute +
		time.Duration(values[2])*time.Second, nil
}

// Parse possible boolean values to golang bool.
func parseBoolean(s string) (bool, error) {
	s = strings.TrimSpace(s)
	v, err := strconv.ParseBool(s)
	if err == nil {
		return v, nil
	}
	switch strings.ToLower(s) {
	case "yes":
		return true, nil
	case "y":
		return true, nil
	case "no":
		return false, nil
	case "n":
		return false, nil
	}
	return false, errors.New("invalid boolean value")
}

// Parse array of strings but stop if an asterisk is placed at the end of a line.
func appendUntilFinal(s *[]string, value string, final *bool) {
	if *final {
		return
	}
	if last := len(value) - 1; last >= 0 && value[last] == '*' {
		*final = true
		value = value[:len(value)-1]
	}
	*s = append(*s, value)
}

// JSON encodes the configuration without its PKINIT settings.
func (c *Config) JSON() (string, error) {
	b, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return "", fmt.Errorf("encode Kerberos configuration JSON: %w", err)
	}
	return string(b), nil
}

func (c *Config) recordUnresolvedDirective(kind string) {
	if kind == "" || slices.Contains(c.unresolvedDirectives, kind) {
		return
	}
	c.unresolvedDirectives = append(c.unresolvedDirectives, kind)
}
