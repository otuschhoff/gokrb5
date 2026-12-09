package credentials

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/otuschhoff/gokrb5/v8/config"
)

func mapEnvLookup(values map[string]string) func(string) (string, bool) {
	return func(key string) (string, bool) {
		v, ok := values[key]
		return v, ok
	}
}

func fixedTokenResolver(uid, euid, username, tempDir string, userErr error) tokenResolver {
	return tokenResolver{
		lookupUIDs: func() (string, string) { return uid, euid },
		lookupUsername: func() (string, error) {
			if userErr != nil {
				return "", userErr
			}
			return username, nil
		},
		lookupTempDir: func() string { return tempDir },
	}
}

func TestResolveDefaultCCacheFallbacksToEUID(t *testing.T) {
	t.Parallel()

	missingDefault := filepath.Join(t.TempDir(), "missing-krb5.conf")
	res, err := ResolveDefaultCCache(
		WithEnvLookup(mapEnvLookup(nil)),
		WithDefaultConfigPath(missingDefault),
		withTokenResolver(fixedTokenResolver("1000", "2000", "", "/tmp", errors.New("no passwd"))),
	)
	require.NoError(t, err)
	assert.Equal(t, CCacheSourceDefault, res.Source)
	assert.Equal(t, "FILE", res.Scheme)
	assert.Equal(t, filepath.Clean("/tmp/krb5cc_2000"), res.Path)
	assert.Empty(t, res.ConfigPath)

	// Verify resolution never creates the cache file.
	_, statErr := os.Stat(res.Path)
	assert.ErrorIs(t, statErr, fs.ErrNotExist)
}

func TestResolveDefaultCCacheConfigOmittingDefaultCCacheName(t *testing.T) {
	t.Parallel()

	cfgPath := filepath.Join(t.TempDir(), "krb5.conf")
	require.NoError(t, os.WriteFile(cfgPath, []byte("[libdefaults]\ndefault_realm = EXAMPLE.COM\n"), 0o600))

	res, err := ResolveDefaultCCache(
		WithEnvLookup(mapEnvLookup(nil)),
		WithDefaultConfigPath(cfgPath),
		withTokenResolver(fixedTokenResolver("1000", "2001", "alice", "/tmp", nil)),
	)
	require.NoError(t, err)
	assert.Equal(t, CCacheSourceDefault, res.Source)
	assert.Equal(t, "FILE", res.Scheme)
	assert.Equal(t, filepath.Clean("/tmp/krb5cc_2001"), res.Path)
	assert.Equal(t, cfgPath, res.ConfigPath)
}

func TestResolveDefaultCCachePrecedence(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "krb5.conf")
	cfgCache := filepath.Join(dir, "from-config")
	envCache := filepath.Join(dir, "from-env")
	overrideCache := filepath.Join(dir, "from-override")

	require.NoError(t, os.WriteFile(cfgPath, []byte("[libdefaults]\ndefault_ccache_name = FILE:"+cfgCache+"\n"), 0o600))

	t.Run("override beats env and config", func(t *testing.T) {
		t.Parallel()

		res, err := ResolveDefaultCCache(
			WithCCacheOverride("FILE:"+overrideCache),
			WithEnvLookup(mapEnvLookup(map[string]string{
				"KRB5CCNAME":  "FILE:" + envCache,
				"KRB5_CONFIG": cfgPath,
			})),
		)
		require.NoError(t, err)
		assert.Equal(t, CCacheSourceOverride, res.Source)
		assert.Equal(t, "FILE", res.Scheme)
		assert.Equal(t, overrideCache, res.Path)
	})

	t.Run("KRB5CCNAME beats config", func(t *testing.T) {
		t.Parallel()

		res, err := ResolveDefaultCCache(
			WithEnvLookup(mapEnvLookup(map[string]string{
				"KRB5CCNAME":  "FILE:" + envCache,
				"KRB5_CONFIG": cfgPath,
			})),
		)
		require.NoError(t, err)
		assert.Equal(t, CCacheSourceEnv, res.Source)
		assert.Equal(t, "FILE", res.Scheme)
		assert.Equal(t, envCache, res.Path)
	})

	t.Run("KRB5_CONFIG supplies default_ccache_name", func(t *testing.T) {
		t.Parallel()

		res, err := ResolveDefaultCCache(
			WithEnvLookup(mapEnvLookup(map[string]string{
				"KRB5_CONFIG": cfgPath,
			})),
		)
		require.NoError(t, err)
		assert.Equal(t, CCacheSourceConfig, res.Source)
		assert.Equal(t, "FILE", res.Scheme)
		assert.Equal(t, cfgCache, res.Path)
		assert.Equal(t, cfgPath, res.ConfigPath)
	})

	t.Run("multi-path KRB5_CONFIG uses first explicit setting", func(t *testing.T) {
		t.Parallel()

		secondPath := filepath.Join(dir, "krb5-second.conf")
		secondCache := filepath.Join(dir, "from-second")
		require.NoError(t, os.WriteFile(secondPath, []byte("[libdefaults]\ndefault_ccache_name = FILE:"+secondCache+"\n"), 0o600))

		res, err := ResolveDefaultCCache(
			WithEnvLookup(mapEnvLookup(map[string]string{
				"KRB5_CONFIG": cfgPath + string(os.PathListSeparator) + secondPath,
			})),
		)
		require.NoError(t, err)
		assert.Equal(t, CCacheSourceConfig, res.Source)
		assert.Equal(t, cfgCache, res.Path)
		assert.Equal(t, cfgPath, res.ConfigPath)
	})
}

func TestResolveDefaultCCacheConfigErrorsFailClosed(t *testing.T) {
	t.Parallel()

	t.Run("explicit KRB5_CONFIG missing fails closed", func(t *testing.T) {
		t.Parallel()

		missing := filepath.Join(t.TempDir(), "does-not-exist.conf")
		_, err := ResolveDefaultCCache(
			WithEnvLookup(mapEnvLookup(map[string]string{"KRB5_CONFIG": missing})),
		)
		require.ErrorIs(t, err, ErrConfigMissing)
	})

	t.Run("implicit default krb5.conf malformed fails closed without leaking content", func(t *testing.T) {
		t.Parallel()

		cfgPath := filepath.Join(t.TempDir(), "krb5.conf")
		const secretLine = "SENSITIVE_SECRET_TOKEN_LINE"
		require.NoError(t, os.WriteFile(cfgPath, []byte("[libdefaults]\n"+secretLine+"\n"), 0o600))

		_, err := ResolveDefaultCCache(
			WithEnvLookup(mapEnvLookup(nil)),
			WithDefaultConfigPath(cfgPath),
		)
		require.ErrorIs(t, err, ErrConfigMalformed)
		assert.NotContains(t, err.Error(), secretLine)
	})

	t.Run("implicit default krb5.conf directory fails closed as unreadable", func(t *testing.T) {
		t.Parallel()

		_, err := ResolveDefaultCCache(
			WithEnvLookup(mapEnvLookup(nil)),
			WithDefaultConfigPath(t.TempDir()),
		)
		require.ErrorIs(t, err, ErrConfigUnreadable)
	})

	t.Run("implicit default krb5.conf with missing include fails closed", func(t *testing.T) {
		t.Parallel()

		dir := t.TempDir()
		cfgPath := filepath.Join(dir, "krb5.conf")
		missingInc := filepath.Join(dir, "missing-inc.conf")
		require.NoError(t, os.WriteFile(cfgPath, []byte("include "+missingInc+"\n"), 0o600))

		_, err := ResolveDefaultCCache(
			WithEnvLookup(mapEnvLookup(nil)),
			WithDefaultConfigPath(cfgPath),
		)
		require.ErrorIs(t, err, ErrConfigMissing)
	})

	t.Run("krb5.conf with module directive fails closed", func(t *testing.T) {
		t.Parallel()

		cfgPath := filepath.Join(t.TempDir(), "krb5.conf")
		require.NoError(t, os.WriteFile(cfgPath, []byte("module /usr/lib/krb5/mod.so:sym\n"), 0o600))

		_, err := ResolveDefaultCCache(
			WithEnvLookup(mapEnvLookup(nil)),
			WithDefaultConfigPath(cfgPath),
		)
		require.ErrorIs(t, err, ErrUnsupportedConfigDirective)
		cfgErr, ok := errors.AsType[*ConfigResolutionError](err)
		require.True(t, ok)
		assert.Equal(t, "module", cfgErr.Directive)
	})

	t.Run("parsed config with unresolved includedir fails closed", func(t *testing.T) {
		t.Parallel()

		cfg, parseErr := config.NewFromString("includedir /etc/krb5.conf.d/\n[libdefaults]\ndefault_realm = EXAMPLE.COM\n")
		require.NotNil(t, cfg)
		require.ErrorIs(t, parseErr, config.ErrUnsupportedDirective)

		_, err := ResolveDefaultCCache(
			WithEnvLookup(mapEnvLookup(nil)),
			WithConfig(cfg),
		)
		require.ErrorIs(t, err, ErrUnsupportedConfigDirective)
		cfgErr, ok := errors.AsType[*ConfigResolutionError](err)
		require.True(t, ok)
		assert.Equal(t, "includedir", cfgErr.Directive)
	})

	t.Run("includedir setting KCM resolves KCM scheme from config", func(t *testing.T) {
		t.Parallel()

		dir := t.TempDir()
		incDir := filepath.Join(dir, "krb5.conf.d")
		require.NoError(t, os.Mkdir(incDir, 0o700))
		require.NoError(t, os.WriteFile(filepath.Join(incDir, "kcm_default_ccache"), []byte("[libdefaults]\ndefault_ccache_name = KCM:\n"), 0o600))

		cfgPath := filepath.Join(dir, "krb5.conf")
		require.NoError(t, os.WriteFile(cfgPath, []byte("includedir "+incDir+"\n[libdefaults]\ndefault_realm = EXAMPLE.COM\n"), 0o600))

		res, err := ResolveDefaultCCache(
			WithEnvLookup(mapEnvLookup(nil)),
			WithDefaultConfigPath(cfgPath),
		)
		require.NoError(t, err)
		assert.Equal(t, CCacheSourceConfig, res.Source)
		assert.Equal(t, CCacheSchemeKCM, res.Scheme)
		assert.Equal(t, "KCM:", res.Name)
		assert.Empty(t, res.Path)
		assert.Equal(t, cfgPath, res.ConfigPath)
	})

	t.Run("disabled includes fail closed", func(t *testing.T) {
		t.Parallel()

		dir := t.TempDir()
		incDir := filepath.Join(dir, "krb5.conf.d")
		require.NoError(t, os.Mkdir(incDir, 0o700))
		cfgPath := filepath.Join(dir, "krb5.conf")
		require.NoError(t, os.WriteFile(cfgPath, []byte("includedir "+incDir+"\n"), 0o600))

		_, err := ResolveDefaultCCache(
			WithEnvLookup(mapEnvLookup(nil)),
			WithDefaultConfigPath(cfgPath),
			WithConfigLoadOptions(config.WithDisableIncludes()),
		)
		require.ErrorIs(t, err, ErrUnsupportedConfigDirective)
	})
}

func TestResolveCCacheSchemesPathsAndTokens(t *testing.T) {
	t.Parallel()

	t.Run("supported non-FILE schemes resolve with normalized metadata", func(t *testing.T) {
		t.Parallel()

		cases := []struct {
			input        string
			wantScheme   string
			wantName     string
			wantResidual string
			wantPath     string
		}{
			{input: "KCM:", wantScheme: "KCM", wantName: "KCM:", wantResidual: ""},
			{input: "kcm:%{euid}", wantScheme: "KCM", wantName: "KCM:2000", wantResidual: "2000"},
			{input: "DIR:/run/user/%{euid}/krb5cc", wantScheme: "DIR", wantName: "DIR:/run/user/2000/krb5cc", wantResidual: "/run/user/2000/krb5cc", wantPath: "/run/user/2000/krb5cc"},
			{input: "DIR::/run/user/2000/krb5cc/tkt1", wantScheme: "DIR", wantName: "DIR::/run/user/2000/krb5cc/tkt1", wantResidual: ":/run/user/2000/krb5cc/tkt1", wantPath: "/run/user/2000/krb5cc/tkt1"},
			{input: "KEYRING:persistent:%{euid}", wantScheme: "KEYRING", wantName: "KEYRING:persistent:2000", wantResidual: "persistent:2000"},
			{input: "MEMORY:ephemeral", wantScheme: "MEMORY", wantName: "MEMORY:ephemeral", wantResidual: "ephemeral"},
		}
		for _, tc := range cases {
			res, err := ResolveDefaultCCache(
				WithEnvLookup(mapEnvLookup(map[string]string{"KRB5CCNAME": tc.input})),
				withTokenResolver(fixedTokenResolver("1000", "2000", "alice", "/tmp", nil)),
			)
			require.NoError(t, err, "input=%q", tc.input)
			assert.Equal(t, tc.wantScheme, res.Scheme)
			assert.Equal(t, tc.wantName, res.Name)
			assert.Equal(t, tc.wantResidual, res.Residual)
			assert.Equal(t, tc.wantPath, res.Path)
		}
	})

	t.Run("unsupported schemes return normalized scheme without leaking residual", func(t *testing.T) {
		t.Parallel()

		cases := []struct {
			input      string
			wantScheme string
		}{
			{input: "API:secret-cache", wantScheme: "API"},
			{input: "mslsa:secret-cache", wantScheme: "MSLSA"},
			{input: "CUSTOM:secret-cache", wantScheme: "CUSTOM"},
		}
		for _, tc := range cases {
			_, err := ResolveDefaultCCache(
				WithEnvLookup(mapEnvLookup(map[string]string{"KRB5CCNAME": tc.input})),
			)
			require.ErrorIs(t, err, ErrUnsupportedCCacheScheme)
			schemeErr, ok := errors.AsType[*UnsupportedCCacheSchemeError](err)
			require.True(t, ok)
			assert.Equal(t, tc.wantScheme, schemeErr.Scheme)
			assert.NotContains(t, err.Error(), "secret")
		}
	})

	t.Run("invalid and relative paths fail closed without leaking path", func(t *testing.T) {
		t.Parallel()

		badPaths := []string{
			"relative/secret-cache",
			"FILE:./secret-cache",
			"FILE:/tmp/../tmp/secret-cache",
			"FILE:/tmp//secret-cache",
			"FILE:/tmp/secret\x00cache",
			":secret-cache",
			"FILE:",
		}
		for _, input := range badPaths {
			_, err := ResolveCCacheName(input)
			require.ErrorIs(t, err, ErrInvalidCCachePath, "input=%q", input)
			assert.NotContains(t, err.Error(), "secret")
		}
	})

	t.Run("unexpandable username fails closed", func(t *testing.T) {
		t.Parallel()

		for _, tc := range []struct {
			name     string
			username string
			userErr  error
		}{
			{name: "lookup error", userErr: errors.New("passwd unavailable")},
			{name: "empty username", username: ""},
			{name: "whitespace username", username: "   "},
		} {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()

				_, err := ResolveDefaultCCache(
					WithCCacheOverride("FILE:/tmp/krb5cc_%{username}"),
					withTokenResolver(fixedTokenResolver("1000", "1000", tc.username, "/tmp", tc.userErr)),
				)
				require.ErrorIs(t, err, ErrUnexpandableCCacheToken)
				tokErr, ok := errors.AsType[*UnexpandableCCacheTokenError](err)
				require.True(t, ok)
				assert.Equal(t, "%{username}", tokErr.Token)
			})
		}
	})

	t.Run("unexpandable uid and euid fail closed", func(t *testing.T) {
		t.Parallel()

		for _, tc := range []struct {
			name   string
			tmpl   string
			uid    string
			euid   string
			expect string
		}{
			{name: "empty uid", tmpl: "FILE:/tmp/krb5cc_%{uid}", uid: "", euid: "1000", expect: "%{uid}"},
			{name: "negative uid", tmpl: "FILE:/tmp/krb5cc_%{uid}", uid: "-1", euid: "1000", expect: "%{uid}"},
			{name: "non-numeric uid", tmpl: "FILE:/tmp/krb5cc_%{uid}", uid: "S-1-5-21", euid: "1000", expect: "%{uid}"},
			{name: "empty euid", tmpl: "FILE:/tmp/krb5cc_%{euid}", uid: "1000", euid: "", expect: "%{euid}"},
			{name: "negative euid", tmpl: "FILE:/tmp/krb5cc_%{euid}", uid: "1000", euid: "-1", expect: "%{euid}"},
			{name: "unknown token", tmpl: "FILE:/tmp/krb5cc_%{bogus}", uid: "1000", euid: "1000", expect: "%{bogus}"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()

				_, err := ResolveDefaultCCache(
					WithCCacheOverride(tc.tmpl),
					withTokenResolver(fixedTokenResolver(tc.uid, tc.euid, "alice", "/tmp", nil)),
				)
				require.ErrorIs(t, err, ErrUnexpandableCCacheToken)
				tokErr, ok := errors.AsType[*UnexpandableCCacheTokenError](err)
				require.True(t, ok)
				assert.Equal(t, tc.expect, tokErr.Token)
			})
		}
	})
}

func TestDefaultCCacheNameUsesEUID(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX EUID check")
	}
	t.Setenv("KRB5CCNAME", "")
	path, err := DefaultCCacheName(nil)
	require.NoError(t, err)
	assert.Equal(t, "/tmp/krb5cc_"+strconv.Itoa(os.Geteuid()), path)
}
