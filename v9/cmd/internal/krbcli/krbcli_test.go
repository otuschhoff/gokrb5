package krbcli

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"testing/iotest"
	"time"

	"github.com/creack/pty"
	"github.com/stretchr/testify/assert"

	"github.com/otuschhoff/gokrb5/v9/config"
	"github.com/otuschhoff/gokrb5/v9/credentials"
	"github.com/otuschhoff/gokrb5/v9/iana/errorcode"
	"github.com/otuschhoff/gokrb5/v9/iana/nametype"
	"github.com/otuschhoff/gokrb5/v9/internal/test/testdata"
	"github.com/otuschhoff/gokrb5/v9/krberror"
	"github.com/otuschhoff/gokrb5/v9/messages"
	"github.com/otuschhoff/gokrb5/v9/types"
)

type passwordTestWriter struct{ err error }

func (w passwordTestWriter) Write([]byte) (int, error) { return 0, w.err }

func TestReadPasswordStdinErrors(t *testing.T) {
	t.Parallel()

	cause := errors.New("injected I/O failure")
	tests := []struct {
		name   string
		input  io.Reader
		output io.Writer
	}{
		{name: "write password prompt", input: strings.NewReader("fixture\n"), output: passwordTestWriter{err: cause}},
		{name: "read password from stdin", input: iotest.ErrReader(cause), output: io.Discard},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			password, err := ReadPassword("Password: ", tt.input, tt.output, true)
			if len(password) != 0 || !errors.Is(err, cause) || !strings.HasPrefix(err.Error(), tt.name+":") {
				t.Fatalf("want empty password and contextual I/O error, got empty=%t, err=%v", len(password) == 0, err)
			}
		})
	}
}

func TestLoadConfigFromEnvironment(t *testing.T) {
	path := filepath.Join(t.TempDir(), "krb5.conf")
	if err := os.WriteFile(path, []byte("[libdefaults]\n default_realm = EXAMPLE.ORG\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("KRB5_CONFIG", filepath.Join(t.TempDir(), "missing")+string(os.PathListSeparator)+path)
	cfg, err := LoadConfig()
	if err != nil {
		t.Fatal(err)
	}
	if cfg == nil {
		t.Fatal("LoadConfig returned nil configuration without error")
	}
	assert.Equal(t, "EXAMPLE.ORG", cfg.LibDefaults.DefaultRealm)
}

func TestParseDuration(t *testing.T) {
	for input, expected := range map[string]time.Duration{
		"3600":     time.Hour,
		"2h30m":    2*time.Hour + 30*time.Minute,
		"7d":       7 * 24 * time.Hour,
		"1d2h3m4s": 26*time.Hour + 3*time.Minute + 4*time.Second,
		"12:30:15": 12*time.Hour + 30*time.Minute + 15*time.Second,
	} {
		actual, err := ParseDuration(input)
		if assert.NoError(t, err, input) {
			assert.Equal(t, expected, actual, input)
		}
	}
	invalid := []string{
		"tomorrow", "1x:30", "1:2x", "1h2d", "d", "1:60", "1:02:60",
		"1000000000d", "999999999999:00", "99999999999999999999",
	}
	for _, value := range invalid {
		_, err := ParseDuration(value)
		assert.Error(t, err, value)
	}
}

func TestParseDurationBoundaries(t *testing.T) {
	tests := []struct {
		input string
		want  time.Duration
		err   string
	}{
		{input: "", want: 0, err: "empty duration"},
		{input: "1d-1h", want: 23 * time.Hour, err: ""},
		{input: "1:02", want: time.Hour + 2*time.Minute, err: ""},
		{input: "1:02:03:04", want: 0, err: "invalid duration"},
		{input: "1d2x", want: 0, err: "invalid duration"},
		{input: "106751d23h47m16.854775807s", want: time.Duration(1<<63 - 1), err: ""},
		{input: "106751d23h47m16.854775808s", want: 0, err: "duration out of range"},
		{input: "9223372037", want: 0, err: "duration out of range"},
	}
	for _, tt := range tests {
		t.Run(tt.input, func(t *testing.T) {
			got, err := ParseDuration(tt.input)
			if tt.err != "" {
				assert.EqualError(t, err, tt.err)
			} else {
				assert.NoError(t, err)
			}
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestReadPasswordFromTTYWithoutEcho(t *testing.T) {
	if os.Getenv("GOKRB5_PASSWORD_HELPER") == "1" {
		password, err := ReadPassword("Password: ", os.Stdin, os.Stderr, false)
		if err != nil {
			_, _ = fmt.Fprintln(os.Stdout, err)
			os.Exit(2)
		}
		_, _ = fmt.Fprintf(os.Stdout, "RESULT:%s\n", password)
		os.Exit(0)
	}
	if runtime.GOOS == "windows" {
		t.Skip("PTY test is Unix-specific")
	}
	// #nosec G204,G702 -- executes the current test binary with a fixed argument.
	command := exec.Command(os.Args[0], "-test.run=TestReadPasswordFromTTYWithoutEcho")
	command.Env = append(os.Environ(), "GOKRB5_PASSWORD_HELPER=1")
	tty, err := pty.Start(command)
	if err != nil {
		t.Skipf("PTY unavailable: %v", err)
	}
	defer func() { _ = tty.Close() }()
	reader := bufio.NewReader(tty)
	prompt, err := reader.ReadString(' ')
	if err != nil {
		t.Fatal(err)
	}
	assert.Equal(t, "Password: ", prompt)
	if _, ierr := io.WriteString(tty, "secret\n"); ierr != nil {
		t.Fatal(ierr)
	}
	output, err := io.ReadAll(reader)
	if err != nil && !errors.Is(err, syscall.EIO) {
		t.Fatal(err)
	}
	if err := command.Wait(); err != nil {
		t.Fatal(err)
	}
	assert.Contains(t, string(output), "RESULT:secret")
	assert.Equal(t, 1, strings.Count(string(output), "secret"), "password was echoed by the terminal")
}

func TestResolveExplicitPrincipalUsesDefaultRealm(t *testing.T) {
	cfg := config.New()
	cfg.LibDefaults.DefaultRealm = "EXAMPLE.ORG"
	principal, err := ResolvePrincipal("user@corp.example", "", false, true, cfg)
	if err != nil {
		t.Fatal(err)
	}
	assert.Equal(t, "EXAMPLE.ORG", principal.Realm)
	assert.Equal(t, []string{"user@corp.example"}, principal.Components)
}

func TestReadPasswordFromExplicitStdin(t *testing.T) {
	var stderr bytes.Buffer
	password, err := ReadPassword("Password: ", bytes.NewBufferString("secret\n"), &stderr, true)
	if err != nil {
		t.Fatal(err)
	}
	assert.Equal(t, []byte("secret"), password)
	assert.Contains(t, stderr.String(), "Password: ")
}

func TestReadPasswordReusesBufferedStdin(t *testing.T) {
	reader := bufio.NewReader(strings.NewReader("old\nnew\nnew"))
	var stderr bytes.Buffer
	for _, expected := range []string{"old", "new", "new"} {
		password, err := ReadPassword("Password: ", reader, &stderr, true)
		if err != nil {
			t.Fatal(err)
		}
		assert.Equal(t, []byte(expected), password)
	}
}

func TestErrorTextUsesWrappedKDCCode(t *testing.T) {
	var kdcErr messages.KRBError
	kdcErr.ErrorCode = errorcode.KDC_ERR_KEY_EXPIRED
	wrapped := krberror.Wrap(krberror.ErrKDC, kdcErr, "login failed")
	assert.Equal(t, "Password has expired", ErrorText(wrapped))
	assert.Equal(t, "plain failure", ErrorText(errors.New("plain failure")))
}

func TestInitialCredentialErrorTextAddsMITContext(t *testing.T) {
	var kdcErr messages.KRBError
	kdcErr.ErrorCode = errorcode.KDC_ERR_C_PRINCIPAL_UNKNOWN
	unknown := krberror.Wrap(krberror.ErrKDC, kdcErr, "login failed")
	text := InitialCredentialErrorText(unknown, "does-not-exist@TEST.GOKRB5", "TEST.GOKRB5")
	assert.Equal(t, "Client 'does-not-exist@TEST.GOKRB5' not found in Kerberos database", text)
	text = InitialCredentialErrorText(errors.New("failed sending request"), "testuser1@TEST.GOKRB5", "TEST.GOKRB5")
	assert.Equal(t, "Cannot contact any KDC for realm 'TEST.GOKRB5'", text)
}

func TestErrorTextIncludesWrappedNTStatus(t *testing.T) {
	eData, err := hex.DecodeString(testdata.MSKILEKerbErrorDataAccountDisabled)
	if err != nil {
		t.Fatal(err)
	}
	var kdcErr messages.KRBError
	kdcErr.ErrorCode = errorcode.KDC_ERR_CLIENT_REVOKED
	kdcErr.EData = eData
	wrapped := krberror.Wrap(krberror.ErrKDC, kdcErr, "login failed")
	assert.Equal(t, "Clients credentials have been revoked: STATUS_ACCOUNT_DISABLED (0xC0000072)", ErrorText(wrapped))
}

func TestResolvePrincipalVariants(t *testing.T) {
	cfg := config.New()
	cfg.LibDefaults.DefaultRealm = "EXAMPLE.COM"

	t.Run("explicit principal with default realm", func(t *testing.T) {
		princ, err := ResolvePrincipal("alice", "", false, false, cfg)
		assert.NoError(t, err)
		assert.Equal(t, "EXAMPLE.COM", princ.Realm)
		assert.Equal(t, []string{"alice"}, princ.Components)
	})

	t.Run("enterprise principal appends default realm", func(t *testing.T) {
		princ, err := ResolvePrincipal("alice@corp.local", "", false, true, cfg)
		assert.NoError(t, err)
		assert.Equal(t, "EXAMPLE.COM", princ.Realm)
		assert.Equal(t, []string{"alice@corp.local"}, princ.Components)

		_, err = ResolvePrincipal("alice@corp.local", "", false, true, nil)
		assert.Error(t, err)
	})

	t.Run("principal without realm and no default realm fails", func(t *testing.T) {
		_, err := ResolvePrincipal("alice", "", false, false, nil)
		assert.Error(t, err)
	})

	t.Run("resolves from existing ccache", func(t *testing.T) {
		cacheName := "MEMORY:krbcli-resolve-" + t.Name()
		t.Cleanup(func() { _ = credentials.DestroyCCache(cacheName) })
		cache := credentials.NewCCache(types.NewPrincipalName(nametype.KRB_NT_PRINCIPAL, "cacheduser"), "CACHED.REALM")
		if err := cache.WriteFile(cacheName); err != nil {
			t.Fatal(err)
		}
		princ, err := ResolvePrincipal("", cacheName, false, false, cfg)
		assert.NoError(t, err)
		assert.Equal(t, "CACHED.REALM", princ.Realm)
		assert.Equal(t, []string{"cacheduser"}, princ.Components)
	})

	t.Run("keytab login uses host principal", func(t *testing.T) {
		princ, err := ResolvePrincipal("", "", true, false, cfg)
		assert.NoError(t, err)
		assert.Equal(t, "EXAMPLE.COM", princ.Realm)
		assert.Len(t, princ.Components, 2)
		assert.Equal(t, "host", princ.Components[0])
	})

	t.Run("falls back to current OS user", func(t *testing.T) {
		princ, err := ResolvePrincipal("", "", false, false, cfg)
		assert.NoError(t, err)
		assert.Equal(t, "EXAMPLE.COM", princ.Realm)
		assert.NotEmpty(t, princ.Components)
	})
}

func TestErrorTextAdditionalCodesAndLoadConfigErrors(t *testing.T) {
	assert.Empty(t, ErrorText(nil))
	for _, tc := range []struct {
		code int32
		want string
	}{
		{code: errorcode.KDC_ERR_S_PRINCIPAL_UNKNOWN, want: "Server not found in Kerberos database"},
		{code: errorcode.KDC_ERR_KEY_EXPIRED, want: "Password has expired"},
		{code: errorcode.KDC_ERR_PREAUTH_FAILED, want: "Password incorrect"},
		{code: errorcode.KRB_AP_ERR_SKEW, want: "Clock skew too great"},
		{code: errorcode.KDC_ERR_ETYPE_NOSUPP, want: "KDC has no support for encryption type"},
		{code: errorcode.KDC_ERR_BADOPTION, want: "custom etext"},
	} {
		var kerr messages.KRBError
		kerr.ErrorCode = tc.code
		kerr.EText = "custom etext"
		assert.Equal(t, tc.want, ErrorText(kerr))
	}
	assert.Equal(t, "Password incorrect", ErrorText(errors.New("incorrect password supplied")))

	t.Setenv("KRB5_CONFIG", string(os.PathListSeparator))
	_, err := LoadConfig()
	assert.Error(t, err)
}
