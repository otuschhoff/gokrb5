package credentials

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/otuschhoff/gokrb5/v9/iana/etypeid"
	"github.com/otuschhoff/gokrb5/v9/iana/nametype"
	"github.com/otuschhoff/gokrb5/v9/types"
)

func newTestCCacheWithTGT(
	startTime, endTime time.Time,
	keyType int32,
	includeTGT bool,
) *CCache {
	const (
		user  = "alice"
		realm = "EXAMPLE.ORG"
	)
	cc := NewCCache(types.NewPrincipalName(nametype.KRB_NT_PRINCIPAL, user), realm)
	if !includeTGT {
		return cc
	}
	cc.Credentials = []*Credential{
		{
			Client: cc.DefaultPrincipal,
			Server: Principal{
				Realm:         realm,
				PrincipalName: types.NewPrincipalName(nametype.KRB_NT_SRV_INST, "krbtgt/"+realm),
			},
			Key:       types.EncryptionKey{KeyType: keyType, KeyValue: []byte("0123456789abcdef")},
			AuthTime:  startTime,
			StartTime: startTime,
			EndTime:   endTime,
			RenewTill: endTime.Add(time.Hour),
			Ticket:    []byte("dummy-ticket"),
		},
	}
	return cc
}

func TestCCacheInspectValidAndExpiredTGT(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)

	validCC := newTestCCacheWithTGT(
		now.Add(-time.Minute), now.Add(time.Hour),
		etypeid.AES256_CTS_HMAC_SHA1_96, true,
	)
	info, err := validCC.Inspect(
		InspectWithNow(now),
		InspectWithUsername("alice"),
		InspectWithRealm("example.org"),
		InspectWithAESOnly(),
		InspectRequireValidTGT(true),
	)
	require.NoError(t, err)
	assert.True(t, info.HasValidTGT)
	assert.Equal(t, "alice", info.Principal.PrincipalNameString())
	assert.Equal(t, "EXAMPLE.ORG", info.Realm)
	assert.Equal(t, etypeid.AES256_CTS_HMAC_SHA1_96, info.TGTKeyType)

	// Full user@REALM matching.
	_, err = validCC.Inspect(InspectWithNow(now), InspectWithUsername("alice@example.org"))
	require.NoError(t, err)

	// Mismatched username.
	_, err = validCC.Inspect(InspectWithNow(now), InspectWithUsername("bob"))
	require.ErrorIs(t, err, ErrCCachePrincipalMismatch)

	// Mismatched realm in user@REALM.
	_, err = validCC.Inspect(InspectWithNow(now), InspectWithUsername("alice@OTHER.ORG"))
	require.ErrorIs(t, err, ErrCCacheRealmMismatch)

	// Mismatched explicit realm.
	_, err = validCC.Inspect(InspectWithNow(now), InspectWithRealm("OTHER.ORG"))
	require.ErrorIs(t, err, ErrCCacheRealmMismatch)

	// Expired TGT.
	expiredCC := newTestCCacheWithTGT(
		now.Add(-2*time.Hour), now.Add(-time.Minute),
		etypeid.AES256_CTS_HMAC_SHA1_96, true,
	)
	info, err = expiredCC.Inspect(InspectWithNow(now))
	require.NoError(t, err)
	assert.False(t, info.HasValidTGT)

	_, err = expiredCC.Inspect(InspectWithNow(now), InspectRequireValidTGT(true))
	require.ErrorIs(t, err, ErrNoValidTGT)

	// Missing TGT.
	emptyCC := newTestCCacheWithTGT(now, now.Add(time.Hour), etypeid.AES256_CTS_HMAC_SHA1_96, false)
	info, err = emptyCC.Inspect(InspectWithNow(now), InspectRequireValidTGT(true))
	require.ErrorIs(t, err, ErrNoValidTGT)
	assert.False(t, info.HasValidTGT)

	// StartTime within clock skew is valid; beyond clock skew is not.
	skewCC := newTestCCacheWithTGT(
		now.Add(2*time.Minute), now.Add(time.Hour),
		etypeid.AES256_CTS_HMAC_SHA1_96, true,
	)
	info, err = skewCC.Inspect(InspectWithNow(now), InspectWithClockSkew(5*time.Minute))
	require.NoError(t, err)
	assert.True(t, info.HasValidTGT)

	info, err = skewCC.Inspect(InspectWithNow(now), InspectWithClockSkew(time.Minute))
	require.NoError(t, err)
	assert.False(t, info.HasValidTGT)

	// Enctype filtering rejects RC4.
	rc4CC := newTestCCacheWithTGT(
		now.Add(-time.Minute), now.Add(time.Hour),
		etypeid.RC4_HMAC, true,
	)
	_, err = rc4CC.Inspect(InspectWithNow(now), InspectWithAESOnly())
	require.Error(t, err)
	assert.ErrorContains(t, err, "disallowed enctype")
}

func TestInspectCCacheFromFile(t *testing.T) {
	t.Parallel()

	now := time.Now().UTC().Truncate(time.Second)
	cc := newTestCCacheWithTGT(
		now.Add(-time.Minute), now.Add(time.Hour),
		etypeid.AES128_CTS_HMAC_SHA1_96, true,
	)
	path := filepath.Join(t.TempDir(), "krb5cc_test")
	raw, err := cc.Marshal()
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(path, raw, 0o600))

	info, err := InspectCCache(path, InspectWithUsername("alice"), InspectWithAESOnly(), InspectRequireValidTGT(true))
	require.NoError(t, err)
	assert.True(t, info.HasValidTGT)
	assert.Equal(t, "alice", info.Principal.PrincipalNameString())
	assert.Equal(t, "EXAMPLE.ORG", info.Realm)

	// Missing file returns error.
	_, err = InspectCCache(filepath.Join(t.TempDir(), "missing"))
	require.Error(t, err)
}
