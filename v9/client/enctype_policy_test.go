package client

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/otuschhoff/gokrb5/v9/config"
	"github.com/otuschhoff/gokrb5/v9/credentials"
	"github.com/otuschhoff/gokrb5/v9/iana/etypeid"
	"github.com/otuschhoff/gokrb5/v9/iana/nametype"
	"github.com/otuschhoff/gokrb5/v9/keytab"
	"github.com/otuschhoff/gokrb5/v9/types"
)

func TestAESEnctypeHelpersAndConfigPolicy(t *testing.T) {
	t.Parallel()

	ids := etypeid.AESEnctypeIDs()
	assert.Equal(t, []int32{
		etypeid.AES128_CTS_HMAC_SHA1_96,
		etypeid.AES256_CTS_HMAC_SHA1_96,
		etypeid.AES128_CTS_HMAC_SHA256_128,
		etypeid.AES256_CTS_HMAC_SHA384_192,
	}, ids)
	assert.Equal(t, []string{
		"aes128-cts-hmac-sha1-96",
		"aes256-cts-hmac-sha1-96",
		"aes128-cts-hmac-sha256-128",
		"aes256-cts-hmac-sha384-192",
	}, etypeid.AESEnctypeNames())

	for _, id := range ids {
		assert.True(t, etypeid.IsAES(id))
	}
	assert.False(t, etypeid.IsAES(etypeid.RC4_HMAC))
	assert.False(t, etypeid.IsAES(etypeid.DES3_CBC_SHA1_KD))

	// Mutating returned slices must not affect subsequent calls.
	ids[0] = 999
	assert.Equal(t, etypeid.AES128_CTS_HMAC_SHA1_96, etypeid.AESEnctypeIDs()[0])

	// Test LoadWithOptions(..., config.WithAESOnly()).
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "krb5.conf")
	rawCfg := `[libdefaults]
default_realm = EXAMPLE.ORG
allow_weak_crypto = true
default_tkt_enctypes = rc4-hmac aes256-cts-hmac-sha1-96
default_tgs_enctypes = rc4-hmac
permitted_enctypes = rc4-hmac aes128-cts-hmac-sha256-128
`
	require.NoError(t, os.WriteFile(cfgPath, []byte(rawCfg), 0o600))
	loaded, err := config.LoadWithOptions(cfgPath, config.WithAESOnly())
	require.NoError(t, err)
	assert.False(t, loaded.LibDefaults.AllowWeakCrypto)
	assert.Equal(t, []int32{etypeid.AES256_CTS_HMAC_SHA1_96}, loaded.LibDefaults.DefaultTktEnctypeIDs)
	assert.Equal(t, etypeid.AESEnctypeIDs(), loaded.LibDefaults.DefaultTGSEnctypeIDs)
	assert.Equal(t, []int32{etypeid.AES128_CTS_HMAC_SHA256_128}, loaded.LibDefaults.PermittedEnctypeIDs)
}

func TestClientRequireAESOnlyPasswordDoesNotMutateCallerConfig(t *testing.T) {
	t.Parallel()

	shared, err := config.NewFromString(`[libdefaults]
default_realm = EXAMPLE.ORG
allow_weak_crypto = true
default_tkt_enctypes = rc4-hmac aes256-cts-hmac-sha1-96
default_tgs_enctypes = rc4-hmac aes128-cts-hmac-sha1-96
permitted_enctypes = rc4-hmac
`)
	require.NoError(t, err)

	cl, err := NewWithPassword("alice", "", []byte("secret"), shared, RequireAESOnly(true))
	require.NoError(t, err)

	// Client's config must be restricted to AES-only.
	assert.False(t, cl.Config().LibDefaults.AllowWeakCrypto)
	assert.Equal(t, []int32{etypeid.AES256_CTS_HMAC_SHA1_96}, cl.Config().LibDefaults.DefaultTktEnctypeIDs)
	assert.Equal(t, []int32{etypeid.AES128_CTS_HMAC_SHA1_96}, cl.Config().LibDefaults.DefaultTGSEnctypeIDs)
	assert.Equal(t, etypeid.AESEnctypeIDs(), cl.Config().LibDefaults.PermittedEnctypeIDs)

	// Caller's shared config must remain untouched.
	assert.True(t, shared.LibDefaults.AllowWeakCrypto)
	assert.Contains(t, shared.LibDefaults.DefaultTktEnctypeIDs, etypeid.RC4_HMAC)
	assert.Contains(t, shared.LibDefaults.PermittedEnctypeIDs, etypeid.RC4_HMAC)
}

func TestClientRequireAESOnlyKeytabFiltering(t *testing.T) {
	t.Parallel()

	cfg := config.New()
	cfg.LibDefaults.DefaultRealm = "EXAMPLE.ORG"

	mixed := keytab.New()
	require.NoError(t, mixed.AddEntry("alice", "EXAMPLE.ORG", []byte("pw"), time.Now(), 1, etypeid.RC4_HMAC))
	require.NoError(t, mixed.AddEntry("alice", "EXAMPLE.ORG", []byte("pw"), time.Now(), 1, etypeid.AES256_CTS_HMAC_SHA1_96))

	cl, err := NewWithKeytab("alice", "EXAMPLE.ORG", mixed, cfg, RequireAESOnly(true))
	require.NoError(t, err)
	assert.Len(t, cl.Credentials().Keytab().Entries, 1)
	assert.Equal(t, etypeid.AES256_CTS_HMAC_SHA1_96, cl.Credentials().Keytab().Entries[0].Key.KeyType)
	// Original keytab must not be mutated.
	assert.Len(t, mixed.Entries, 2)

	// RC4-only keytab must be rejected.
	rc4Only := keytab.New()
	require.NoError(t, rc4Only.AddEntry("alice", "EXAMPLE.ORG", []byte("pw"), time.Now(), 1, etypeid.RC4_HMAC))
	_, err = NewWithKeytab("alice", "EXAMPLE.ORG", rc4Only, cfg, RequireAESOnly(true))
	require.Error(t, err)
	assert.ErrorContains(t, err, "no entries matching permitted encryption types")
}

func TestClientRequireAESOnlyCCacheValidation(t *testing.T) {
	t.Parallel()

	cfg := config.New()
	cfg.LibDefaults.DefaultRealm = "EXAMPLE.ORG"

	makeCCache := func(keyType int32) *credentials.CCache {
		tkt := s4uTestTicket("EXAMPLE.ORG", "krbtgt/EXAMPLE.ORG")
		tktBytes, err := tkt.Marshal()
		require.NoError(t, err)

		cc := credentials.NewCCache(types.NewPrincipalName(nametype.KRB_NT_PRINCIPAL, "alice"), "EXAMPLE.ORG")
		cc.Credentials = []*credentials.Credential{
			{
				Client:    cc.DefaultPrincipal,
				Server:    credentials.Principal{Realm: "EXAMPLE.ORG", PrincipalName: tkt.SName},
				Key:       types.EncryptionKey{KeyType: keyType, KeyValue: []byte("0123456789abcdef")},
				AuthTime:  time.Now().UTC(),
				StartTime: time.Now().UTC(),
				EndTime:   time.Now().UTC().Add(time.Hour),
				RenewTill: time.Now().UTC().Add(2 * time.Hour),
				Ticket:    tktBytes,
			},
		}
		return cc
	}

	// Valid AES ccache succeeds.
	aesCC := makeCCache(etypeid.AES128_CTS_HMAC_SHA1_96)
	cl, err := NewFromCCache(aesCC, cfg, RequireAESOnly(true))
	require.NoError(t, err)
	assert.NotNil(t, cl)

	// RC4 ccache fails under RequireAESOnly.
	rc4CC := makeCCache(etypeid.RC4_HMAC)
	_, err = NewFromCCache(rc4CC, cfg, RequireAESOnly(true))
	require.Error(t, err)
	assert.ErrorContains(t, err, "disallowed enctype")

	// PermittedEnctypes with custom subset rejects unlisted AES enctype.
	_, err = NewFromCCache(aesCC, cfg, PermittedEnctypes(etypeid.AES256_CTS_HMAC_SHA1_96))
	require.Error(t, err)
	assert.ErrorContains(t, err, "disallowed enctype")
}
