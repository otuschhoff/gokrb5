package config

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"unicode"
)

const (
	krb5ConfigEnv            = "KRB5_CONFIG"
	krb5FilePrefix           = "FILE:"
	windowsOS                = "windows"
	windowsProgramDataEnv    = "ProgramData"
	defaultUnixConfigPath    = "/etc/krb5.conf"
	defaultWindowsConfigPath = `C:\ProgramData\MIT\Kerberos5\krb5.ini`
)

// DefaultPaths returns the candidate Kerberos configuration paths from
// KRB5_CONFIG (split by [os.PathListSeparator], stripping any "FILE:" prefix)
// or the platform default (/etc/krb5.conf on Unix,
// %ProgramData%\MIT\Kerberos5\krb5.ini on Windows).
func DefaultPaths() []string {
	if value := os.Getenv(krb5ConfigEnv); value != "" {
		var paths []string
		for candidate := range strings.SplitSeq(value, string(os.PathListSeparator)) {
			candidate = strings.TrimSpace(candidate)
			candidate = strings.TrimPrefix(candidate, krb5FilePrefix)
			if candidate != "" {
				paths = append(paths, candidate)
			}
		}
		if len(paths) > 0 {
			return paths
		}
	}
	if runtime.GOOS == windowsOS {
		if root := os.Getenv(windowsProgramDataEnv); root != "" {
			return []string{filepath.Join(root, "MIT", "Kerberos5", "krb5.ini")}
		}
		return []string{defaultWindowsConfigPath}
	}
	return []string{defaultUnixConfigPath}
}

// LoadDefault loads the first existing Kerberos configuration from
// [DefaultPaths]. Missing files ([fs.ErrNotExist]) fall through to the next
// candidate path; parse or read errors on an existing file are returned
// immediately.
func LoadDefault(opts ...LoadOption) (*Config, error) {
	lastErr := errors.New("no Kerberos configuration path configured")
	for _, path := range DefaultPaths() {
		cfg, err := LoadWithOptions(path, opts...)
		if err == nil {
			return cfg, nil
		}
		if !errors.Is(err, fs.ErrNotExist) {
			return nil, err
		}
		lastErr = err
	}
	return nil, lastErr
}

// NewDNSAutoDiscovery returns a minimal [Config] for realm with DNS SRV KDC
// auto-discovery enabled (dns_lookup_kdc = true, rdns = false,
// udp_preference_limit = 1) and matching [domain_realm] mappings.
func NewDNSAutoDiscovery(realm string) (*Config, error) {
	normalized := strings.ToUpper(strings.TrimSuffix(strings.TrimSpace(realm), "."))
	if normalized == "" {
		return nil, errors.New("kerberos realm must not be empty")
	}
	for _, r := range normalized {
		if unicode.IsSpace(r) || r < 0x20 || r == 0x7f {
			return nil, fmt.Errorf("kerberos realm %q must not contain whitespace or control characters", normalized)
		}
	}
	dnsDomain := strings.ToLower(normalized)
	cfg := New()
	cfg.LibDefaults.DefaultRealm = normalized
	cfg.LibDefaults.DNSLookupKDC = true
	cfg.LibDefaults.RDNS = false
	cfg.LibDefaults.UDPPreferenceLimit = 1
	cfg.DomainRealm["."+dnsDomain] = normalized
	cfg.DomainRealm[dnsDomain] = normalized
	return cfg, nil
}
