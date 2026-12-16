package sspi

import (
	"runtime"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/otuschhoff/gokrb5/v9/gssapi"
)

func TestDefaultFlagsAndOptions(t *testing.T) {
	t.Parallel()

	cfg := resolveConfig(nil)
	assert.Equal(t, DefaultFlags, cfg.flags)
	assert.True(t, cfg.verifyFlags)
	assert.False(t, cfg.useExplicitCreds)

	custom := ISCReqMutualAuth | ISCReqConfidentiality
	cfg = resolveConfig([]Option{
		WithFlags(custom),
		WithVerifyFlags(false),
		WithUserCredentials("EXAMPLE.COM", "alice", []byte("secret")),
	})
	assert.Equal(t, custom, cfg.flags)
	assert.False(t, cfg.verifyFlags)
	assert.True(t, cfg.useExplicitCreds)
	assert.Equal(t, "EXAMPLE.COM", cfg.domain)
	assert.Equal(t, "alice", cfg.username)
	assert.Equal(t, []byte("secret"), cfg.password)

	cfg = resolveConfig([]Option{WithFlags(0)})
	assert.Equal(t, DefaultFlags, cfg.flags)
}

func TestNonWindowsStubBehavior(t *testing.T) {
	t.Parallel()
	if runtime.GOOS == "windows" {
		t.Skip("non-Windows stub test")
	}

	mech, err := NewKerberosMechanism()
	require.ErrorIs(t, err, ErrUnsupportedPlatform)
	assert.Nil(t, mech)

	negMech, err := NewNegotiateMechanism()
	require.ErrorIs(t, err, ErrUnsupportedPlatform)
	assert.Nil(t, negMech)

	var stubMech KerberosMechanism
	assert.True(t, stubMech.OID().Equal(gssapi.OIDKRB5.OID()))
	_, _, _, err = stubMech.InitSecContext("HTTP/example.test", nil)
	assert.ErrorIs(t, err, ErrUnsupportedPlatform)
	_, _, _, err = stubMech.AcceptSecContext(nil)
	assert.ErrorIs(t, err, ErrUnsupportedPlatform)
	assert.NoError(t, stubMech.Close())

	var stubNeg NegotiateMechanism
	assert.True(t, stubNeg.OID().Equal(gssapi.OIDSPNEGO.OID()))
	_, _, _, err = stubNeg.InitSecContext("DNS/ns.example.test", nil)
	assert.ErrorIs(t, err, ErrUnsupportedPlatform)
	_, _, _, err = stubNeg.AcceptSecContext(nil)
	assert.ErrorIs(t, err, ErrUnsupportedPlatform)
	assert.NoError(t, stubNeg.Close())

	var stubCtx SecurityContext
	assert.True(t, stubCtx.Expiry().IsZero())
	assert.Zero(t, stubCtx.WrapOverhead())
	_, _, err = stubCtx.WrapSplit([]byte("hello"), true)
	assert.ErrorIs(t, err, ErrUnsupportedPlatform)
	_, _, err = stubCtx.UnwrapSplit(nil, nil)
	assert.ErrorIs(t, err, ErrUnsupportedPlatform)
	_, err = stubCtx.Wrap([]byte("hello"), true)
	assert.ErrorIs(t, err, ErrUnsupportedPlatform)
	_, _, err = stubCtx.Unwrap(nil)
	assert.ErrorIs(t, err, ErrUnsupportedPlatform)
	_, err = stubCtx.GetMIC([]byte("hello"))
	assert.ErrorIs(t, err, ErrUnsupportedPlatform)
	err = stubCtx.VerifyMIC([]byte("hello"), nil)
	assert.ErrorIs(t, err, ErrUnsupportedPlatform)
	_, ok := stubCtx.NegoExKey()
	assert.False(t, ok)
	_, ok = stubCtx.NegoExVerifyKey()
	assert.False(t, ok)
	assert.NoError(t, stubCtx.Close())
}
