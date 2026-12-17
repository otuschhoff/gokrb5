package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"io"
	"io/fs"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"github.com/stretchr/testify/assert"

	"github.com/otuschhoff/gokrb5/v9/client"
	"github.com/otuschhoff/gokrb5/v9/cmd/internal/krbcli"
	"github.com/otuschhoff/gokrb5/v9/config"
	"github.com/otuschhoff/gokrb5/v9/credentials"
	"github.com/otuschhoff/gokrb5/v9/internal/test/testdata"
)

const (
	testKeytabName = "client.keytab"
	testPrincipal  = "user@REALM"
	exampleUser    = "user@EXAMPLE.ORG"
	pinPrompt      = "PIN for PKINIT identity: "
)

func TestLoadPKINITIdentityDecodeErrors(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "invalid")
	if err := os.WriteFile(path, []byte("invalid identity"), 0o600); err != nil {
		t.Fatal(err)
	}
	inputErr := errors.New("injected PIN read failure")
	tests := []struct {
		name, source, prefix, prompt string
		input                        io.Reader
		cause                        error
	}{
		{
			name: "PEM decode", source: "FILE:", prefix: "decode PKINIT PEM identity:", prompt: "",
			input: iotest.ErrReader(inputErr), cause: nil,
		},
		{
			name: "PKCS12 PIN read", source: "PKCS12:", prefix: "read PKINIT identity PIN:", prompt: pinPrompt,
			input: iotest.ErrReader(inputErr), cause: inputErr,
		},
		{
			name: "PKCS12 retry decode", source: "PKCS12:", prefix: "decode PKINIT PKCS#12 identity:",
			prompt: pinPrompt, input: strings.NewReader("test-pin\n"), cause: nil,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var stderr bytes.Buffer
			identity, err := loadPKINITIdentity(tt.source+path, tt.input, &stderr, true)
			if identity != nil || err == nil || !strings.HasPrefix(err.Error(), tt.prefix) {
				t.Fatalf("want nil identity and error prefixed by %q, got error %v", tt.prefix, err)
			}
			if tt.cause != nil && !errors.Is(err, tt.cause) {
				t.Errorf("error lost PIN read cause: %v", err)
			}
			assert.Equal(t, tt.prompt, stderr.String())
		})
	}
}

func TestLegacyPEMMarkerPromptsForPIN(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "marked.pem")
	data := pem.EncodeToMemory(&pem.Block{
		Type: "RSA PRIVATE KEY", Headers: map[string]string{"DEK-Info": "invalid marker"}, Bytes: []byte("not a key"),
	})
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}

	var stderr bytes.Buffer
	inputErr := errors.New("injected PIN read failure")
	identity, err := loadPKINITIdentity("FILE:"+path, iotest.ErrReader(inputErr), &stderr, true)
	assert.Nil(t, identity)
	assert.ErrorIs(t, err, inputErr)
	assert.ErrorContains(t, err, "read PKINIT identity PIN:")
	assert.Equal(t, pinPrompt, stderr.String())
}

func TestLoadExplicitKeytabError(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "missing.keytab")
	var opts initOptions
	opts.keytabName = path
	_, err := loadKeytab(opts, config.New())
	if !errors.Is(err, fs.ErrNotExist) || !strings.HasPrefix(err.Error(), "load explicit keytab:") {
		t.Fatalf("expected contextual missing-keytab error, got %v", err)
	}
}

func TestParseArgsMapsMITFlags(t *testing.T) {
	var stderr bytes.Buffer
	args := []string{
		"-V", "-l", "2h", "-r", "7d", "-F", "-p", "-A", "-C", "-E", "-k", "-t", testKeytabName,
		"-c", "FILE:cache", "-S", "HTTP/host", testPrincipal,
	}
	opts, err := parseArgs(args, &stderr)
	if err != nil {
		t.Fatal(err)
	}
	assert.True(t, opts.verbose)
	assert.True(t, opts.useKeytab)
	assert.Equal(t, testKeytabName, opts.keytabName)
	assert.Equal(t, testPrincipal, opts.principal)
	assert.Equal(t, boolChoice{set: true, value: false}, opts.forwardable)
	assert.Equal(t, boolChoice{set: true, value: true}, opts.proxiable)
	assert.Equal(t, boolChoice{set: true, value: false}, opts.addresses)
}

func TestASRequestOptions(t *testing.T) {
	cfg := config.New()
	var opts initOptions
	opts.lifetime = "2h"
	opts.renewLifetime = "7d"
	opts.forwardable = boolChoice{set: true, value: false}
	opts.proxiable = boolChoice{set: true, value: true}
	opts.addresses = boolChoice{set: true, value: false}
	opts.canonicalize = true
	opts.enterprise = true
	opts.service = "HTTP/host.example.org"
	request, err := asRequestOptions(opts, cfg)
	if err != nil {
		t.Fatal(err)
	}
	assert.Equal(t, 2*time.Hour, *request.Lifetime)
	assert.Equal(t, 7*24*time.Hour, *request.RenewLifetime)
	assert.False(t, *request.Forwardable)
	assert.True(t, *request.Proxiable)
	assert.Empty(t, request.Addresses)
	assert.NotNil(t, request.Addresses)
	assert.True(t, *request.Canonicalize)
	assert.True(t, *request.Enterprise)
	assert.Equal(t, []string{"HTTP", "host.example.org"}, request.ServicePrincipal.NameString)
}

func TestParseArgsRejectsConflicts(t *testing.T) {
	var stderr bytes.Buffer
	_, err := parseArgs([]string{"-i", "-t", testKeytabName}, &stderr)
	assert.EqualError(t, err, "-i and -t are mutually exclusive")
	_, err = parseArgs([]string{"-R", testPrincipal}, &stderr)
	assert.EqualError(t, err, "-R cannot be combined with credential acquisition options")
}

func TestParseArgsAcceptsCombinedKeytabFlags(t *testing.T) {
	var stderr bytes.Buffer
	opts, err := parseArgs([]string{"-kt", testKeytabName, testPrincipal}, &stderr)
	if err != nil {
		t.Fatal(err)
	}
	assert.True(t, opts.useKeytab)
	assert.Equal(t, testKeytabName, opts.keytabName)

	opts, err = parseArgs([]string{"-ki", testPrincipal}, &stderr)
	if err != nil {
		t.Fatal(err)
	}
	assert.True(t, opts.useKeytab)
	assert.True(t, opts.clientKeytab)
}

func TestParseArgsDisablesPAReqEncPARep(t *testing.T) {
	var stderr bytes.Buffer
	opts, err := parseArgs([]string{"--no-request-enc-pa-rep", testPrincipal}, &stderr)
	if err != nil {
		t.Fatal(err)
	}
	assert.True(t, opts.disablePAReqEncPARep)
}

func TestParseArgsAcceptsPKINITOptions(t *testing.T) {
	var stderr bytes.Buffer
	args := []string{"-X", "X509_user_identity=PKCS12:user.p12", "-X", "X509_anchors=FILE:ca.pem", testPrincipal}
	opts, err := parseArgs(args, &stderr)
	if err != nil {
		t.Fatal(err)
	}
	assert.Equal(t, stringList{"X509_user_identity=PKCS12:user.p12", "X509_anchors=FILE:ca.pem"}, opts.pkinitOptions)
}

func TestPKINITFilePath(t *testing.T) {
	path, err := pkinitFilePath("FILE:/etc/krb5/ca.pem")
	assert.NoError(t, err)
	assert.Equal(t, "/etc/krb5/ca.pem", path)
	_, err = pkinitFilePath("DIR:/etc/krb5/certs")
	assert.EqualError(t, err, `unsupported PKINIT anchor source "DIR:/etc/krb5/certs"`)
}

func TestValidateIsExplicitlyUnsupported(t *testing.T) {
	var stdout, stderr bytes.Buffer
	assert.Equal(t, 1, run([]string{"-v"}, bytes.NewReader(nil), &stdout, &stderr))
	assert.Equal(t, "gokinit: -v not supported\n", stderr.String())
}

func TestRunCredentialAcquisitionFailures(t *testing.T) {
	directory := t.TempDir()
	configPath := filepath.Join(directory, "krb5.conf")
	configText := `[libdefaults]
 default_realm = EXAMPLE.ORG
 dns_lookup_kdc = false
 udp_preference_limit = 1
 default_tkt_enctypes = aes128-cts-hmac-sha1-96
[realms]
 EXAMPLE.ORG = {
  kdc = 127.0.0.1:1
 }
`
	if err := os.WriteFile(configPath, []byte(configText), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("KRB5_CONFIG", configPath)

	var stdout, stderr bytes.Buffer
	cachePath := filepath.Join(directory, "ccache")
	args := []string{"--password-stdin", "-c", "FILE:" + cachePath, exampleUser}
	code := run(args, strings.NewReader("password\n"), &stdout, &stderr)
	if code != 1 || !strings.Contains(stderr.String(), "while getting initial credentials") {
		t.Fatalf("password acquisition = code %d, stderr %q", code, stderr.String())
	}

	stdout.Reset()
	stderr.Reset()
	args = []string{"-k", "-t", filepath.Join(directory, "missing.keytab"), "-c", "FILE:" + cachePath, exampleUser}
	code = run(args, strings.NewReader(""), &stdout, &stderr)
	if code != 1 || !strings.Contains(stderr.String(), "while resolving keytab") {
		t.Fatalf("keytab acquisition = code %d, stderr %q", code, stderr.String())
	}
}

func TestHelpSucceeds(t *testing.T) {
	var stdout, stderr bytes.Buffer
	assert.Equal(t, 0, run([]string{"-h"}, bytes.NewReader(nil), &stdout, &stderr))
	assert.Contains(t, stderr.String(), usageLine)
}

func TestWriteCacheOmitsGSSRefreshTime(t *testing.T) {
	data, err := hex.DecodeString(testdata.CCACHE_TEST)
	if err != nil {
		t.Fatal(err)
	}
	cache := new(credentials.CCache)
	if ierr := cache.Unmarshal(data); ierr != nil {
		t.Fatal(ierr)
	}
	cl, err := client.NewFromCCache(cache, config.New())
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "ccache")
	var stdout, stderr bytes.Buffer
	assert.Equal(t, 0, writeCache(cl, "FILE:"+path, false, &stdout, &stderr))
	written, err := credentials.LoadCCache(path)
	if err != nil {
		t.Fatal(err)
	}
	_, found := written.GetConfig("refresh_time", "")
	assert.False(t, found)
}

func TestLoadPKINITSettings(t *testing.T) {
	directory := t.TempDir()
	certificatePath, keyPath := writePKINITIdentity(t, directory)
	cfg := config.New()
	cfg.LibDefaults.PKINITIdentities = []string{"FILE:" + certificatePath + "," + keyPath}
	cfg.LibDefaults.PKINITAnchors = []string{"FILE:" + certificatePath}
	cfg.LibDefaults.PKINITPool = []string{"FILE:" + certificatePath}

	var opts initOptions
	settings, usingPKINIT, err := loadPKINITSettings(opts, cfg, bytes.NewReader(nil), io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if !usingPKINIT || len(settings) != 3 {
		t.Fatalf("using/settings = %v/%d", usingPKINIT, len(settings))
	}

	opts.pkinitOptions = stringList{
		"X509_user_identity=FILE:" + certificatePath + "," + keyPath,
		"X509_anchors=FILE:" + certificatePath,
	}
	overrideCfg := config.New()
	overrideCfg.LibDefaults.PKINITIdentities = []string{"PKCS11:unused"}
	overrideCfg.LibDefaults.PKINITAnchors = []string{"DIR:unused"}
	settings, usingPKINIT, err = loadPKINITSettings(opts, overrideCfg, bytes.NewReader(nil), io.Discard)
	if err != nil || !usingPKINIT || len(settings) != 3 {
		t.Fatalf("override settings = %d, %v, %v", len(settings), usingPKINIT, err)
	}
}

func TestInitConfigConsumersRejectNil(t *testing.T) {
	var opts initOptions
	_, _, err := loadPKINITSettings(opts, nil, bytes.NewReader(nil), io.Discard)
	assert.EqualError(t, err, "kerberos configuration is nil")
	opts.addresses = boolChoice{set: true, value: true}
	_, err = asRequestOptions(opts, nil)
	assert.EqualError(t, err, "kerberos configuration is nil")
}

func TestLoadPKINITSettingsRejectsInvalidConfiguration(t *testing.T) {
	directory := t.TempDir()
	certificatePath, keyPath := writePKINITIdentity(t, directory)
	identity := "FILE:" + certificatePath + "," + keyPath
	tests := []struct {
		name    string
		options stringList
		setup   func(*config.Config)
		wantErr string
	}{
		{name: "malformed option", options: stringList{"X509_user_identity"}, setup: nil, wantErr: "invalid -X option"},
		{name: "empty option", options: stringList{"X509_user_identity="}, setup: nil, wantErr: "invalid -X option"},
		{name: "unsupported option", options: stringList{"flag=value"}, setup: nil, wantErr: "unsupported -X option"},
		{name: "multiple identities", options: nil, setup: func(config *config.Config) {
			config.LibDefaults.PKINITIdentities = []string{identity, identity}
		}, wantErr: "exactly one"},
		{name: "unsupported identity", options: nil, setup: func(config *config.Config) {
			config.LibDefaults.PKINITIdentities = []string{"PKCS11:token"}
		}, wantErr: "unsupported PKINIT identity"},
		{name: "missing anchors", options: nil, setup: func(config *config.Config) {
			config.LibDefaults.PKINITIdentities = []string{identity}
		}, wantErr: "trust anchors are required"},
		{name: "unsupported anchor", options: nil, setup: func(config *config.Config) {
			config.LibDefaults.PKINITIdentities = []string{identity}
			config.LibDefaults.PKINITAnchors = []string{"DIR:" + directory}
		}, wantErr: "unsupported PKINIT anchor"},
		{name: "malformed anchor", options: nil, setup: func(config *config.Config) {
			path := filepath.Join(directory, "malformed.pem")
			if err := os.WriteFile(path, []byte("not a certificate"), 0o600); err != nil {
				t.Fatal(err)
			}
			config.LibDefaults.PKINITIdentities = []string{identity}
			config.LibDefaults.PKINITAnchors = []string{"FILE:" + path}
		}, wantErr: "contains no certificates"},
		{name: "missing pool", options: nil, setup: func(config *config.Config) {
			config.LibDefaults.PKINITIdentities = []string{identity}
			config.LibDefaults.PKINITAnchors = []string{"FILE:" + certificatePath}
			config.LibDefaults.PKINITPool = []string{"FILE:" + filepath.Join(directory, "missing.pem")}
		}, wantErr: "read PKINIT certificate pool"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			config := config.New()
			if test.setup != nil {
				test.setup(config)
			}
			var opts initOptions
			opts.pkinitOptions = test.options
			_, _, err := loadPKINITSettings(opts, config, bytes.NewReader(nil), io.Discard)
			if err == nil || !strings.Contains(err.Error(), test.wantErr) {
				t.Fatalf("error = %v, want containing %q", err, test.wantErr)
			}
		})
	}
}

func TestGokinitPureHelpers(t *testing.T) {
	if krbcli.DisplayCacheName("/tmp/ccache") != "FILE:/tmp/ccache" ||
		krbcli.DisplayCacheName("MEMORY:cache") != "MEMORY:cache" {
		t.Fatal("DisplayCacheName returned an unexpected value")
	}
	var stderr bytes.Buffer
	code := fail(&stderr, errors.New("failure"), "testing")
	if code != 1 || !strings.Contains(stderr.String(), "failure testing") {
		t.Fatalf("fail = %d, %q", code, stderr.String())
	}
	if isPasswordExpired(errors.New("ordinary error")) {
		t.Fatal("ordinary error treated as an expired password")
	}
	var opts initOptions
	opts.lifetime = "invalid"
	_, err := asRequestOptions(opts, config.New())
	assert.EqualError(t, err, `invalid ticket lifetime "invalid"`)
	opts.lifetime, opts.renewLifetime = "2h", "invalid"
	request, err := asRequestOptions(opts, config.New())
	assert.EqualError(t, err, `invalid renewable lifetime "invalid"`)
	assert.Equal(t, new(2*time.Hour), request.Lifetime)
	opts.renewLifetime, opts.service = "", "/"
	_, err = asRequestOptions(opts, config.New())
	assert.ErrorContains(t, err, "invalid service principal:")
	if _, err := parseArgs([]string{"one", "two"}, io.Discard); err == nil {
		t.Fatal("multiple principals accepted")
	}
}

func TestLoadKeytab(t *testing.T) {
	data, err := hex.DecodeString(testdata.KEYTAB_TESTUSER1_TEST_GOKRB5)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), testKeytabName)
	if ierr := os.WriteFile(path, data, 0o600); ierr != nil {
		t.Fatal(ierr)
	}
	var opts initOptions
	opts.keytabName = path
	loaded, err := loadKeytab(opts, config.New())
	if err != nil {
		t.Fatal(err)
	}
	if len(loaded.Entries) == 0 {
		t.Fatalf("loaded keytab entries = %d, %v", len(loaded.Entries), err)
	}
	opts.keytabName = filepath.Join(t.TempDir(), "missing")
	if _, ierr := loadKeytab(opts, config.New()); ierr == nil {
		t.Fatal("missing keytab returned no error")
	}
}

func TestVerboseCacheOutput(t *testing.T) {
	cacheData, err := hex.DecodeString(testdata.CCACHE_TEST)
	if err != nil {
		t.Fatal(err)
	}
	cache := new(credentials.CCache)
	if ierr := cache.Unmarshal(cacheData); ierr != nil {
		t.Fatal(ierr)
	}
	cl, err := client.NewFromCCache(cache, config.New())
	if err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	cachePath := filepath.Join(t.TempDir(), "ccache")
	if code := writeCache(cl, cachePath, true, &stdout, &stderr); code != 0 {
		t.Fatalf("write cache = %d, stdout %q, stderr %q", code, stdout.String(), stderr.String())
	}
	assert.Contains(t, stdout.String(), "Authenticated to Kerberos v5")
	assert.Contains(t, stdout.String(), "Using default cache: "+krbcli.DisplayCacheName(cachePath))
	if code := writeCache(cl, t.TempDir(), false, io.Discard, &stderr); code != 1 {
		t.Fatalf("directory cache write = %d", code)
	}
}

func TestLoadPKINITIdentityIOFailures(t *testing.T) {
	directory := t.TempDir()
	missing := filepath.Join(directory, "missing")
	tests := []struct {
		name   string
		source string
		want   string
	}{
		{"missing certificate", "FILE:" + missing, "read PKINIT certificate"},
		{
			"missing separate key",
			"FILE:" + filepath.Join(directory, "certificate") + "," + missing,
			"read PKINIT private key",
		},
		{"missing PKCS12", "PKCS12:" + missing, "read PKINIT PKCS#12 identity"},
		{"unsupported", "PKCS11:token", "unsupported PKINIT identity"},
	}
	if err := os.WriteFile(filepath.Join(directory, "certificate"), []byte("certificate"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, err := loadPKINITIdentity(test.source, bytes.NewReader(nil), io.Discard, true)
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("error = %v, want containing %q", err, test.want)
			}
		})
	}
}

func TestLoadDefaultKeytabVariants(t *testing.T) {
	data, err := hex.DecodeString(testdata.KEYTAB_TESTUSER1_TEST_GOKRB5)
	if err != nil {
		t.Fatal(err)
	}
	directory := t.TempDir()
	acceptorPath := filepath.Join(directory, "acceptor.keytab")
	clientPath := filepath.Join(directory, testKeytabName)
	if err := os.WriteFile(acceptorPath, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(clientPath, data, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("KRB5_KTNAME", "FILE:"+acceptorPath)
	t.Setenv("KRB5_CLIENT_KTNAME", "FILE:"+clientPath)
	var opts initOptions
	if loaded, err := loadKeytab(opts, config.New()); err != nil || len(loaded.Entries) == 0 {
		t.Fatalf("default keytab = %v, %v", loaded, err)
	}
	opts.clientKeytab = true
	if loaded, err := loadKeytab(opts, config.New()); err != nil || len(loaded.Entries) == 0 {
		t.Fatalf("client keytab = %v, %v", loaded, err)
	}
}

func TestRenewAndPasswordChangeFailures(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := renewCredentials(
		context.Background(), filepath.Join(t.TempDir(), "missing.ccache"), config.New(), false, &stdout, &stderr,
	)
	if code != 1 || !strings.Contains(stderr.String(), "while renewing credentials") {
		t.Fatalf("missing renewal cache = %d, %q", code, stderr.String())
	}

	data, err := hex.DecodeString(testdata.CCACHE_TEST)
	if err != nil {
		t.Fatal(err)
	}
	cachePath := filepath.Join(t.TempDir(), "ccache")
	if writeErr := os.WriteFile(cachePath, data, 0o600); writeErr != nil {
		t.Fatal(writeErr)
	}
	stderr.Reset()
	code = renewCredentials(context.Background(), cachePath, config.New(), false, &stdout, &stderr)
	if code != 1 || !strings.Contains(stderr.String(), "while renewing credentials") {
		t.Fatalf("offline renewal = %d, %q", code, stderr.String())
	}

	cl, err := client.NewWithPassword("user", "EXAMPLE.ORG", []byte("old"), config.New())
	if err != nil {
		t.Fatal(err)
	}
	stderr.Reset()
	err = changeExpiredPassword(context.Background(), cl, exampleUser, strings.NewReader("first\nsecond\n"), &stderr, true)
	assert.EqualError(t, err, "password mismatch")
}

func TestRunRejectsInvalidArgumentsAndConfiguration(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := run([]string{"one", "two"}, strings.NewReader(""), &stdout, &stderr)
	if code != 1 || !strings.Contains(stderr.String(), "too many arguments") {
		t.Fatalf("invalid arguments = %d, %q", code, stderr.String())
	}
	stderr.Reset()
	t.Setenv("KRB5_CONFIG", filepath.Join(t.TempDir(), "missing.conf"))
	code = run([]string{exampleUser}, strings.NewReader(""), &stdout, &stderr)
	if code != 1 || !strings.Contains(stderr.String(), "loading Kerberos configuration") {
		t.Fatalf("missing configuration = %d, %q", code, stderr.String())
	}
}

func writePKINITIdentity(t *testing.T, directory string) (string, string) {
	t.Helper()
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	template := new(x509.Certificate)
	template.SerialNumber = big.NewInt(1)
	template.Subject.CommonName = "PKINIT Test"
	template.NotBefore = now.Add(-time.Hour)
	template.NotAfter = now.Add(time.Hour)
	template.KeyUsage = x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign
	template.IsCA = true
	template.BasicConstraintsValid = true
	certificateDER, err := x509.CreateCertificate(rand.Reader, template, template, &privateKey.PublicKey, privateKey)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(privateKey)
	if err != nil {
		t.Fatal(err)
	}
	certificatePath := filepath.Join(directory, "identity.pem")
	keyPath := filepath.Join(directory, "identity.key")
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Headers: nil, Bytes: certificateDER})
	if err := os.WriteFile(certificatePath, certPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Headers: nil, Bytes: keyDER})
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	return certificatePath, keyPath
}
