package config

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDefaultCCacheNameUsesEUIDAndTracksExplicit(t *testing.T) {
	t.Parallel()

	t.Run("built-in default", func(t *testing.T) {
		t.Parallel()

		cfg := New()
		assert.Equal(t, "FILE:/tmp/krb5cc_%{euid}", cfg.LibDefaults.DefaultCCacheName)
		assert.False(t, cfg.LibDefaults.DefaultCCacheNameExplicit())
	})

	t.Run("parsed without default_ccache_name", func(t *testing.T) {
		t.Parallel()

		cfg, err := NewFromString("[libdefaults]\ndefault_realm = EXAMPLE.COM\n")
		require.NoError(t, err)
		assert.Equal(t, "FILE:/tmp/krb5cc_%{euid}", cfg.LibDefaults.DefaultCCacheName)
		assert.False(t, cfg.LibDefaults.DefaultCCacheNameExplicit())
	})

	t.Run("parsed with explicit default matching built-in", func(t *testing.T) {
		t.Parallel()

		cfg, err := NewFromString("[libdefaults]\ndefault_ccache_name = FILE:/tmp/krb5cc_%{euid}\n")
		require.NoError(t, err)
		assert.Equal(t, "FILE:/tmp/krb5cc_%{euid}", cfg.LibDefaults.DefaultCCacheName)
		assert.True(t, cfg.LibDefaults.DefaultCCacheNameExplicit())
	})
}

func TestReaderRecordsUnresolvedDirectives(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		input     string
		wantKinds []string
	}{
		{
			name:      "includedir",
			input:     "includedir /etc/krb5.conf.d/\n[libdefaults]\ndefault_realm = EXAMPLE.COM\n",
			wantKinds: []string{"includedir"},
		},
		{
			name:      "include",
			input:     "include /etc/krb5.extra.conf\n[libdefaults]\ndefault_realm = EXAMPLE.COM\n",
			wantKinds: []string{"include"},
		},
		{
			name:      "module",
			input:     "module /usr/lib/krb5/mod.so:sym\n[libdefaults]\ndefault_realm = EXAMPLE.COM\n",
			wantKinds: []string{"module"},
		},
		{
			name:      "multiple directives deduplicated",
			input:     "includedir /etc/a\ninclude /etc/b\nincludedir /etc/c\nmodule /etc/d:sym\n",
			wantKinds: []string{"includedir", "include", "module"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			cfg, err := NewFromString(tt.input)
			require.NotNil(t, cfg)
			require.ErrorIs(t, err, ErrUnsupportedDirective)
			ud, ok := errors.AsType[UnsupportedDirective](err)
			require.True(t, ok)
			assert.NotEmpty(t, ud.Directive())
			assert.True(t, cfg.HasUnresolvedDirectives())
			assert.Equal(t, tt.wantKinds, cfg.UnresolvedDirectives())
		})
	}
}

func TestLoadIncludeDirAndPrecedence(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	incDir := filepath.Join(dir, "krb5.conf.d")
	require.NoError(t, os.Mkdir(incDir, 0o700))

	// Valid MIT includedir filenames: alphanumeric, hyphen, underscore.
	require.NoError(t, os.WriteFile(filepath.Join(incDir, "01_kcm"), []byte("[libdefaults]\ndefault_ccache_name = KCM:\n"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(incDir, "02-realm"), []byte("[realms]\nINC.EXAMPLE = {\n kdc = kdc.inc.example\n}\n"), 0o600))

	// Ignored by MIT includedir rules: dots, tildes, spaces, subdirectories.
	require.NoError(t, os.WriteFile(filepath.Join(incDir, "99_ignored.conf"), []byte("[libdefaults]\ndefault_ccache_name = DIR:/ignored\n"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(incDir, ".hidden"), []byte("[libdefaults]\ndefault_ccache_name = DIR:/hidden\n"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(incDir, "backup~"), []byte("[libdefaults]\ndefault_ccache_name = DIR:/backup\n"), 0o600))
	require.NoError(t, os.Mkdir(filepath.Join(incDir, "subdir"), 0o700))

	mainPath := filepath.Join(dir, "krb5.conf")
	mainConf := "includedir " + incDir + "\n\n[libdefaults]\n default_realm = EXAMPLE.COM\n\n[realms]\nEXAMPLE.COM = {\n kdc = kdc.example.com\n}\n"
	require.NoError(t, os.WriteFile(mainPath, []byte(mainConf), 0o600))

	cfg, err := Load(mainPath)
	require.NoError(t, err)
	require.NotNil(t, cfg)
	assert.False(t, cfg.HasUnresolvedDirectives())
	assert.Equal(t, "KCM:", cfg.LibDefaults.DefaultCCacheName)
	assert.True(t, cfg.LibDefaults.DefaultCCacheNameExplicit())
	assert.Equal(t, "EXAMPLE.COM", cfg.LibDefaults.DefaultRealm)
	require.Len(t, cfg.Realms, 2)
	assert.Equal(t, "INC.EXAMPLE", cfg.Realms[0].Realm)
	assert.Equal(t, "EXAMPLE.COM", cfg.Realms[1].Realm)
}

func TestLoadIncludeOverridesAndOrder(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	extraPath := filepath.Join(dir, "extra.conf")
	require.NoError(t, os.WriteFile(extraPath, []byte("[libdefaults]\ndefault_ccache_name = FILE:/tmp/from_include\n"), 0o600))

	mainPath := filepath.Join(dir, "krb5.conf")
	mainConf := "[libdefaults]\ndefault_ccache_name = FILE:/tmp/from_main\ninclude " + extraPath + "\n"
	require.NoError(t, os.WriteFile(mainPath, []byte(mainConf), 0o600))

	cfg, err := Load(mainPath)
	require.NoError(t, err)
	assert.Equal(t, "FILE:/tmp/from_include", cfg.LibDefaults.DefaultCCacheName)
	assert.True(t, cfg.LibDefaults.DefaultCCacheNameExplicit())
}

func TestLoadFailClosedDirectivesAndBounds(t *testing.T) {
	t.Parallel()

	t.Run("module fails closed", func(t *testing.T) {
		t.Parallel()

		path := writeConfigFixture(t, "module /usr/lib/krb5/mod.so:sym\n[libdefaults]\ndefault_realm = EXAMPLE.COM\n")
		cfg, err := Load(path)
		assert.Nil(t, cfg)
		require.ErrorIs(t, err, ErrUnsupportedDirective)
		ud, ok := errors.AsType[UnsupportedDirective](err)
		require.True(t, ok)
		assert.Equal(t, "module", ud.Directive())
	})

	t.Run("disable includes fails closed", func(t *testing.T) {
		t.Parallel()

		dir := t.TempDir()
		incPath := filepath.Join(dir, "inc.conf")
		require.NoError(t, os.WriteFile(incPath, []byte("[libdefaults]\ndefault_realm = INC\n"), 0o600))
		mainPath := filepath.Join(dir, "krb5.conf")
		require.NoError(t, os.WriteFile(mainPath, []byte("include "+incPath+"\n"), 0o600))

		cfg, err := LoadWithOptions(mainPath, WithDisableIncludes())
		assert.Nil(t, cfg)
		require.ErrorIs(t, err, ErrUnsupportedDirective)
		ud, ok := errors.AsType[UnsupportedDirective](err)
		require.True(t, ok)
		assert.Equal(t, "include", ud.Directive())
	})

	t.Run("relative include path fails closed", func(t *testing.T) {
		t.Parallel()

		path := writeConfigFixture(t, "include relative.conf\n")
		cfg, err := Load(path)
		assert.Nil(t, cfg)
		_, ok := errors.AsType[Invalid](err)
		assert.True(t, ok, "expected Invalid error, got %v", err)
	})

	t.Run("missing include file fails closed", func(t *testing.T) {
		t.Parallel()

		missing := filepath.Join(t.TempDir(), "missing.conf")
		path := writeConfigFixture(t, "include "+missing+"\n")
		cfg, err := Load(path)
		assert.Nil(t, cfg)
		require.ErrorIs(t, err, ErrInclude)
		require.ErrorIs(t, err, fs.ErrNotExist)
	})

	t.Run("missing includedir fails closed", func(t *testing.T) {
		t.Parallel()

		missingDir := filepath.Join(t.TempDir(), "missing.d")
		path := writeConfigFixture(t, "includedir "+missingDir+"\n")
		cfg, err := Load(path)
		assert.Nil(t, cfg)
		require.ErrorIs(t, err, ErrInclude)
		require.ErrorIs(t, err, fs.ErrNotExist)
	})

	t.Run("include cycle fails closed", func(t *testing.T) {
		t.Parallel()

		dir := t.TempDir()
		aPath := filepath.Join(dir, "a.conf")
		bPath := filepath.Join(dir, "b.conf")
		require.NoError(t, os.WriteFile(aPath, []byte("include "+bPath+"\n"), 0o600))
		require.NoError(t, os.WriteFile(bPath, []byte("include "+aPath+"\n"), 0o600))

		cfg, err := Load(aPath)
		assert.Nil(t, cfg)
		require.ErrorIs(t, err, ErrIncludeCycle)
	})

	t.Run("include depth limit fails closed", func(t *testing.T) {
		t.Parallel()

		dir := t.TempDir()
		aPath := filepath.Join(dir, "a.conf")
		bPath := filepath.Join(dir, "b.conf")
		cPath := filepath.Join(dir, "c.conf")
		require.NoError(t, os.WriteFile(aPath, []byte("include "+bPath+"\n"), 0o600))
		require.NoError(t, os.WriteFile(bPath, []byte("include "+cPath+"\n"), 0o600))
		require.NoError(t, os.WriteFile(cPath, []byte("[libdefaults]\ndefault_realm = C\n"), 0o600))

		cfg, err := LoadWithOptions(aPath, WithMaxIncludeDepth(1))
		assert.Nil(t, cfg)
		require.ErrorIs(t, err, ErrIncludeDepthExceeded)
	})

	t.Run("include file count limit fails closed", func(t *testing.T) {
		t.Parallel()

		dir := t.TempDir()
		incDir := filepath.Join(dir, "conf.d")
		require.NoError(t, os.Mkdir(incDir, 0o700))
		for _, name := range []string{"01", "02", "03"} {
			require.NoError(t, os.WriteFile(filepath.Join(incDir, name), []byte("[libdefaults]\n"), 0o600))
		}
		mainPath := filepath.Join(dir, "krb5.conf")
		require.NoError(t, os.WriteFile(mainPath, []byte("includedir "+incDir+"\n"), 0o600))

		cfg, err := LoadWithOptions(mainPath, WithMaxIncludedFiles(2))
		assert.Nil(t, cfg)
		require.ErrorIs(t, err, ErrIncludeFileLimitExceeded)
	})

	t.Run("max file size limit fails closed", func(t *testing.T) {
		t.Parallel()

		path := writeConfigFixture(t, "[libdefaults]\n# "+strings.Repeat("a", 128)+"\n")
		cfg, err := LoadWithOptions(path, WithMaxFileSize(64))
		assert.Nil(t, cfg)
		require.ErrorIs(t, err, ErrConfigTooLarge)
	})

	t.Run("non-regular file fails closed", func(t *testing.T) {
		t.Parallel()

		cfg, err := Load(t.TempDir())
		assert.Nil(t, cfg)
		require.ErrorIs(t, err, ErrNotRegularFile)
	})
}
