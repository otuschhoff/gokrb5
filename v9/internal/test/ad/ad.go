// Package ad discovers the Active Directory domain and credentials used by the
// AD integration tests from the host's FQDN and the repository root.
package ad

import (
	"bufio"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/otuschhoff/gokrb5/v9/config"
	"github.com/otuschhoff/gokrb5/v9/internal/test"
	"github.com/otuschhoff/gokrb5/v9/keytab"
)

// Environment variables that override Active Directory test discovery.
const (
	RealmEnvVar        = "TESTAD_REALM"
	DirEnvVar          = "TESTAD_DIR"
	KeytabEnvVar       = "TESTAD_KEYTAB"
	UserFileEnvVar     = "TESTAD_USER_FILE"
	PasswordFileEnvVar = "TESTAD_PASSWORD_FILE"
	KindEnvVar         = "TESTAD_KIND"
	KDCEnvVar          = "TESTAD_KDC"
	ServiceSPNEnvVar   = "TESTAD_SERVICE_SPN"
	DelegatorEnvVar    = "TESTAD_DELEGATOR"
	TargetSPNEnvVar    = "TESTAD_TARGET_SPN"
	DeniedSPNEnvVar    = "TESTAD_DENIED_SPN"
	DisabledUserEnvVar = "TESTAD_DISABLED_USER"
	DisabledPassEnvVar = "TESTAD_DISABLED_PASSWORD"
)

// Kind identifies the AD implementation used by an integration environment.
type Kind string

const (
	// KindSamba identifies a Samba AD DC test environment.
	KindSamba Kind = "samba"
	// KindWindows identifies a Windows AD DC test environment.
	KindWindows Kind = "windows"
)

// Default credential file names, resolved relative to the repository root.
const (
	KeytabFile   = "krb5.keytab"
	UserFile     = "user"
	PasswordFile = "pw"
)

// Env describes the Active Directory domain discovered for integration tests.
type Env struct {
	// Realm is the upper-case Kerberos realm derived from the host's DNS domain.
	Realm string
	// Domain is the lower-case DNS domain of the host.
	Domain string
	// HostFQDN is the fully qualified name of the local host.
	HostFQDN string
	// User and UserRealm are parsed from the user principal file.
	User      string
	UserRealm string
	// Password is read from the password file.
	Password string
	// Keytab is the service keytab loaded from KeytabPath.
	Keytab     *keytab.Keytab
	KeytabPath string
	// Config discovers KDCs for Realm through DNS SRV records.
	Config           *config.Config
	kind             Kind
	serviceSPN       string
	delegator        string
	targetSPN        string
	deniedSPN        string
	disabledUser     string
	disabledPassword string
}

// Kind reports whether this environment uses Samba or Windows AD.
func (e *Env) Kind() Kind { return e.kind }

// Environment skips the test unless TESTAD is set, then discovers the AD
// domain from the host's FQDN and loads credentials from the repository root.
func Environment(t *testing.T) *Env {
	t.Helper()
	test.AD(t)
	env, err := Discover()
	if err != nil {
		t.Fatalf("AD integration environment: %v", err)
	}
	return env
}

// Discover resolves the AD test environment without a testing.T.
func Discover() (*Env, error) {
	fqdn, err := hostFQDN()
	if err != nil {
		return nil, err
	}
	realm, domain, err := realmAndDomain(fqdn, os.Getenv(RealmEnvVar))
	if err != nil {
		return nil, err
	}
	kind, err := environmentKind(os.Getenv(KindEnvVar), realm, domain)
	if err != nil {
		return nil, err
	}

	keytabPath, userPath, passwordPath, err := credentialPaths()
	if err != nil {
		return nil, err
	}
	kt, err := keytab.Load(keytabPath)
	if err != nil {
		return nil, fmt.Errorf("load keytab %s: %w", keytabPath, err)
	}
	userLine, err := readTrimmedFile(userPath)
	if err != nil {
		return nil, err
	}
	user, userRealm := userLine, realm
	if at := strings.LastIndex(userLine, "@"); at > 0 {
		user, userRealm = userLine[:at], userLine[at+1:]
	}
	if user == "" {
		return nil, fmt.Errorf("user file %s does not contain a principal", userPath)
	}
	password, err := readTrimmedFile(passwordPath)
	if err != nil {
		return nil, err
	}

	return &Env{
		Realm:            realm,
		Domain:           domain,
		HostFQDN:         fqdn,
		User:             user,
		UserRealm:        userRealm,
		Password:         password,
		Keytab:           kt,
		KeytabPath:       keytabPath,
		Config:           kerberosConfig(realm, domain, splitCommaList(os.Getenv(KDCEnvVar))),
		kind:             kind,
		serviceSPN:       strings.TrimSpace(os.Getenv(ServiceSPNEnvVar)),
		delegator:        strings.TrimSpace(os.Getenv(DelegatorEnvVar)),
		targetSPN:        strings.TrimSpace(os.Getenv(TargetSPNEnvVar)),
		deniedSPN:        strings.TrimSpace(os.Getenv(DeniedSPNEnvVar)),
		disabledUser:     strings.TrimSpace(os.Getenv(DisabledUserEnvVar)),
		disabledPassword: os.Getenv(DisabledPassEnvVar),
	}, nil
}

func realmAndDomain(fqdn, realm string) (string, string, error) {
	domain := strings.ToLower(domainOf(fqdn))
	if realm == "" {
		if domain == "" {
			return "", "", fmt.Errorf("cannot derive AD domain from host name %q; set %s", fqdn, RealmEnvVar)
		}
		realm = strings.ToUpper(domain)
	}
	if domain == "" {
		domain = strings.ToLower(realm)
	}
	return realm, domain, nil
}

func kerberosConfig(realm, domain string, kdcs []string) *config.Config {
	cfg := config.New()
	cfg.LibDefaults.DefaultRealm = realm
	cfg.LibDefaults.DNSLookupKDC = true
	cfg.LibDefaults.UDPPreferenceLimit = 1
	cfg.DomainRealm[domain] = realm
	cfg.DomainRealm["."+domain] = realm
	if len(kdcs) > 0 {
		cfg.LibDefaults.DNSLookupKDC = false
		cfg.Realms = []config.Realm{{
			Realm:         realm,
			AdminServer:   nil,
			DefaultDomain: "",
			KDC:           kdcs,
			KPasswdServer: nil,
			MasterKDC:     nil,
		}}
	}
	return cfg
}

func splitCommaList(value string) []string {
	var values []string
	for item := range strings.SplitSeq(value, ",") {
		if item = strings.TrimSpace(item); item != "" {
			values = append(values, item)
		}
	}
	return values
}

func environmentKind(value, realm, domain string) (Kind, error) {
	switch normalized := strings.ToLower(strings.TrimSpace(value)); normalized {
	case string(KindSamba):
		return KindSamba, nil
	case string(KindWindows):
		return KindWindows, nil
	case "":
		if strings.Contains(strings.ToLower(realm), "samba") ||
			strings.Contains(strings.ToLower(domain), "samba") {
			return KindSamba, nil
		}
		return KindWindows, nil
	default:
		return "", fmt.Errorf("%s must be %q or %q, got %q", KindEnvVar, KindSamba, KindWindows, value)
	}
}

// ServicePrincipal returns the keytab principal used as the test service,
// preferring host/<fqdn> in the discovered realm.
func (e *Env) ServicePrincipal() (keytab.Principal, error) {
	principals := e.Keytab.Principals()
	if len(principals) == 0 {
		return keytab.Principal{}, errors.New("keytab contains no principals")
	}
	best := 0
	for i := range principals {
		if scoreOf(principals[i], e) > scoreOf(principals[best], e) {
			best = i
		}
	}
	return principals[best], nil
}

func scoreOf(p keytab.Principal, e *Env) int {
	score := 0
	if strings.EqualFold(p.Realm, e.Realm) {
		score += 4
	}
	if len(p.Components) == 2 && strings.EqualFold(p.Components[0], "host") {
		score += 2
		if strings.EqualFold(p.Components[1], e.HostFQDN) {
			score++
		}
		if p.Components[0] == "host" && strings.Contains(p.Components[1], ".") {
			score++
		}
	}
	return score
}

// ServiceSPN returns the service principal as "service/host".
func (e *Env) ServiceSPN() (string, error) {
	if e.serviceSPN != "" {
		return e.serviceSPN, nil
	}
	p, err := e.ServicePrincipal()
	if err != nil {
		return "", err
	}
	return strings.Join(p.Components, "/"), nil
}

// DelegationTargetSPN returns the configured positive S4U2proxy target.
func (e *Env) DelegationTargetSPN() (string, bool) {
	return e.targetSPN, e.targetSPN != ""
}

// DeniedTargetSPN returns a target for which S4U2proxy must be denied.
func (e *Env) DeniedTargetSPN() (string, bool) {
	return e.deniedSPN, e.deniedSPN != ""
}

// DelegationPrincipal returns the keytab identity configured for S4U, falling
// back to the machine account used by existing Windows AD test environments.
func (e *Env) DelegationPrincipal() (keytab.Principal, bool) {
	if e.delegator != "" {
		for _, principal := range e.Keytab.Principals() {
			if len(principal.Components) == 1 &&
				strings.EqualFold(principal.Components[0], e.delegator) &&
				strings.EqualFold(principal.Realm, e.Realm) {
				return principal, true
			}
		}
		var absent keytab.Principal
		return absent, false
	}
	return e.MachineAccountPrincipal()
}

// DisabledAccount returns credentials for the account-policy error test.
func (e *Env) DisabledAccount() (string, string, bool) {
	return e.disabledUser, e.disabledPassword, e.disabledUser != "" && e.disabledPassword != ""
}

// MachineAccountPrincipal returns the computer account (sAMAccountName ending
// in '$') from the keytab, which is the only keytab name AD accepts as an
// AS-REQ client name.
func (e *Env) MachineAccountPrincipal() (keytab.Principal, bool) {
	for _, p := range e.Keytab.Principals() {
		if len(p.Components) == 1 && strings.HasSuffix(p.Components[0], "$") && strings.EqualFold(p.Realm, e.Realm) {
			return p, true
		}
	}
	var absent keytab.Principal
	return absent, false
}

func hostFQDN() (string, error) {
	name, err := os.Hostname()
	if err != nil {
		return "", fmt.Errorf("hostname: %w", err)
	}
	if strings.Contains(name, ".") {
		return strings.TrimSuffix(name, "."), nil
	}
	if cname, err := net.LookupCNAME(name); err == nil && strings.Contains(cname, ".") {
		return strings.TrimSuffix(cname, "."), nil
	}
	if domain := resolvConfDomain(); domain != "" {
		return name + "." + domain, nil
	}
	return name, nil
}

func domainOf(fqdn string) string {
	_, domain, _ := strings.Cut(fqdn, ".")
	return domain
}

func resolvConfDomain() string {
	f, err := os.Open("/etc/resolv.conf")
	if err != nil {
		return ""
	}
	defer func() { _ = f.Close() }()
	var search string
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		const directiveAndValue = 2
		if len(fields) < directiveAndValue {
			continue
		}
		switch fields[0] {
		case "domain":
			return strings.TrimSuffix(fields[1], ".")
		case "search":
			if search == "" {
				search = strings.TrimSuffix(fields[1], ".")
			}
		}
	}
	if scanner.Err() != nil {
		return ""
	}
	return search
}

func credentialPaths() (string, string, string, error) {
	var keytabPath string
	var userPath string
	var passwordPath string
	var err error
	dir := os.Getenv(DirEnvVar)
	if dir == "" {
		dir, err = findRepoRoot()
		if err != nil {
			return "", "", "", err
		}
	}
	keytabPath = envOr(KeytabEnvVar, filepath.Join(dir, KeytabFile))
	userPath = envOr(UserFileEnvVar, filepath.Join(dir, UserFile))
	passwordPath = envOr(PasswordFileEnvVar, filepath.Join(dir, PasswordFile))
	for _, p := range []string{keytabPath, userPath, passwordPath} {
		// #nosec G703 -- paths come from explicit test environment variables or the discovered test workspace.
		if _, statErr := os.Stat(p); statErr != nil {
			return "", "", "", fmt.Errorf("AD credential file %s: %w", p, statErr)
		}
	}
	return keytabPath, userPath, passwordPath, nil
}

// findRepoRoot walks up from the working directory to the first directory
// holding the keytab file, or to the git top level. GitHub Actions can set
// GITHUB_WORKSPACE to the repository root even when the process working
// directory is a nested package directory or a container temp directory.
func findRepoRoot() (string, error) {
	if workspace := os.Getenv("GITHUB_WORKSPACE"); workspace != "" {
		// #nosec G703 -- GITHUB_WORKSPACE is an explicit CI root.
		if _, err := os.Stat(filepath.Join(workspace, ".git")); err == nil {
			return workspace, nil
		}
		// #nosec G703 -- GITHUB_WORKSPACE is an explicit CI root.
		if _, err := os.Stat(filepath.Join(workspace, KeytabFile)); err == nil {
			return workspace, nil
		}
	}

	dir, err := os.Getwd()
	if err != nil {
		return "", fmt.Errorf("get working directory: %w", err)
	}
	for {
		// #nosec G703 -- path search is confined to working-directory ancestors.
		if _, err := os.Stat(filepath.Join(dir, KeytabFile)); err == nil {
			return dir, nil
		}
		// #nosec G703 -- path search is confined to working-directory ancestors.
		if _, err := os.Stat(filepath.Join(dir, ".git")); err == nil {
			return dir, nil
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", fmt.Errorf("repository root with %s not found above %s; set %s", KeytabFile, dir, DirEnvVar)
		}
		dir = parent
	}
}

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func readTrimmedFile(path string) (string, error) {
	b, err := os.ReadFile(path) // #nosec G304 -- path is an explicit API/test/config input, not request-derived traversal.
	if err != nil {
		return "", fmt.Errorf("read AD credential file: %w", err)
	}
	return strings.TrimRight(string(b), "\r\n"), nil
}
