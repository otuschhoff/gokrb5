package config

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

const (
	krb5ConfigEnv  = "KRB5_CONFIG"
	krb5FilePrefix = "FILE:"
)

// DefaultPaths returns the candidate Kerberos configuration paths from
// KRB5_CONFIG (split by [os.PathListSeparator], stripping any "FILE:" prefix)
// or the platform default (/etc/krb5.conf on Unix,
// %ProgramData%\MIT\Kerberos5\krb5.ini on Windows).
func DefaultPaths() []string {
	if value := os.Getenv(krb5ConfigEnv); value != "" {
		raw := strings.Split(value, string(os.PathListSeparator))
		paths := make([]string, 0, len(raw))
		for _, candidate := range raw {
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
	if runtime.GOOS == "windows" {
		if root := os.Getenv("ProgramData"); root != "" {
			return []string{filepath.Join(root, "MIT", "Kerberos5", "krb5.ini")}
		}
		return []string{`C:\ProgramData\MIT\Kerberos5\krb5.ini`}
	}
	return []string{"/etc/krb5.conf"}
}

// LoadDefault loads the first readable Kerberos configuration from
// [DefaultPaths].
func LoadDefault(opts ...LoadOption) (*Config, error) {
	paths := DefaultPaths()
	var lastErr error
	for _, path := range paths {
		cfg, err := LoadWithOptions(path, opts...)
		if err == nil {
			return cfg, nil
		}
		lastErr = err
	}
	if lastErr == nil {
		return nil, errors.New("no Kerberos configuration path configured")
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
	if strings.ContainsAny(normalized, "\r\n") {
		return nil, fmt.Errorf("kerberos realm %q must not contain newlines", normalized)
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
