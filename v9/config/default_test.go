package config

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestLoadDefaultFromEnv(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "krb5.conf")
	require.NoError(t, os.WriteFile(cfgPath, []byte("[libdefaults]\n default_realm = EXAMPLE.TEST\n"), 0o600))

	t.Setenv("KRB5_CONFIG", "FILE:"+cfgPath)

	cfg, err := LoadDefault()
	require.NoError(t, err)
	assert.Equal(t, "EXAMPLE.TEST", cfg.LibDefaults.DefaultRealm)
}

func TestLoadDefaultFallbackList(t *testing.T) {
	dir := t.TempDir()
	missing := filepath.Join(dir, "missing.conf")
	valid := filepath.Join(dir, "valid.conf")
	require.NoError(t, os.WriteFile(valid, []byte("[libdefaults]\n default_realm = FALLBACK.TEST\n"), 0o600))

	t.Setenv("KRB5_CONFIG", missing+string(os.PathListSeparator)+valid)

	cfg, err := LoadDefault()
	require.NoError(t, err)
	assert.Equal(t, "FALLBACK.TEST", cfg.LibDefaults.DefaultRealm)
}

func TestNewDNSAutoDiscovery(t *testing.T) {
	t.Parallel()

	cfg, err := NewDNSAutoDiscovery("eu.example.com.")
	require.NoError(t, err)
	assert.Equal(t, "EU.EXAMPLE.COM", cfg.LibDefaults.DefaultRealm)
	assert.True(t, cfg.LibDefaults.DNSLookupKDC)
	assert.False(t, cfg.LibDefaults.RDNS)
	assert.Equal(t, 1, cfg.LibDefaults.UDPPreferenceLimit)
	assert.Equal(t, "EU.EXAMPLE.COM", cfg.DomainRealm["eu.example.com"])
	assert.Equal(t, "EU.EXAMPLE.COM", cfg.DomainRealm[".eu.example.com"])

	_, err = NewDNSAutoDiscovery("   ")
	assert.Error(t, err)

	_, err = NewDNSAutoDiscovery("EXAMPLE.COM\n[other]")
	assert.Error(t, err)

	_, err = NewDNSAutoDiscovery("EXAMPLE COM")
	assert.Error(t, err)

	_, err = NewDNSAutoDiscovery("EXAMPLE\x00COM")
	assert.Error(t, err)
}

func TestLoadDefaultDoesNotMaskParseError(t *testing.T) {
	dir := t.TempDir()
	malformed := filepath.Join(dir, "malformed.conf")
	missing := filepath.Join(dir, "missing.conf")
	require.NoError(t, os.WriteFile(malformed, []byte("[libdefaults]\nnot a valid line\n"), 0o600))

	t.Setenv("KRB5_CONFIG", malformed+string(os.PathListSeparator)+missing)

	_, err := LoadDefault()
	require.Error(t, err)
	assert.NotErrorIs(t, err, os.ErrNotExist)
}
