package gssapi

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/otuschhoff/gokrb5/v9/crypto"
	"github.com/otuschhoff/gokrb5/v9/iana/etypeid"
	"github.com/otuschhoff/gokrb5/v9/iana/keyusage"
	"github.com/otuschhoff/gokrb5/v9/types"
)

func mustSecurityContext(
	t testing.TB,
	key types.EncryptionKey,
	initiator bool,
	sendSequence, receiveSequence uint64,
	acceptorSubkey bool,
) *SecurityContext {
	t.Helper()
	context, err := NewSecurityContext(key, initiator, sendSequence, receiveSequence, acceptorSubkey)
	if err != nil {
		t.Fatal(err)
	}
	return context
}

func TestSecurityContextBidirectionalProtection(t *testing.T) {
	testCases := []types.EncryptionKey{
		{KeyType: etypeid.AES128_CTS_HMAC_SHA1_96, KeyValue: []byte("0123456789abcdef")},
		{KeyType: etypeid.AES256_CTS_HMAC_SHA1_96, KeyValue: []byte("0123456789abcdef0123456789abcdef")},
		{KeyType: etypeid.AES128_CTS_HMAC_SHA256_128, KeyValue: []byte("0123456789abcdef")},
		{KeyType: etypeid.AES256_CTS_HMAC_SHA384_192, KeyValue: []byte("0123456789abcdef0123456789abcdef")},
	}
	for _, key := range testCases {
		t.Run(fmt.Sprintf("etype-%d", key.KeyType), func(t *testing.T) {
			initiator, err := NewSecurityContext(key, true, 7, 11, true)
			require.NoError(t, err)
			acceptor, err := NewSecurityContext(key, false, 11, 7, true)
			require.NoError(t, err)

			sealed, err := initiator.Wrap([]byte("secret"), true)
			require.NoError(t, err)
			message, confidential, err := acceptor.Unwrap(sealed)
			require.NoError(t, err)
			assert.True(t, confidential)
			assert.Equal(t, []byte("secret"), message)

			plain, err := acceptor.Wrap([]byte("visible"), false)
			require.NoError(t, err)
			message, confidential, err = initiator.Unwrap(plain)
			require.NoError(t, err)
			assert.False(t, confidential)
			assert.Equal(t, []byte("visible"), message)
		})
	}
}

func TestSecurityContextAcceptsADStyleRotation(t *testing.T) {
	key := types.EncryptionKey{
		KeyType:  etypeid.AES256_CTS_HMAC_SHA1_96,
		KeyValue: []byte("0123456789abcdef0123456789abcdef"),
	}
	initiator, err := NewSecurityContext(key, true, 0, 0, true)
	require.NoError(t, err)
	acceptor, err := NewSecurityContext(key, false, 0, 0, true)
	require.NoError(t, err)
	token, err := initiator.Wrap([]byte("LDAP sealed payload"), true)
	require.NoError(t, err)

	body := token[HdrLen:]
	rotateRight(body, 28)
	binary.BigEndian.PutUint16(token[6:8], 28)
	message, confidential, err := acceptor.Unwrap(token)
	require.NoError(t, err)
	assert.True(t, confidential)
	assert.Equal(t, []byte("LDAP sealed payload"), message)
}

func TestSecurityContextSignOnlyConnection(t *testing.T) {
	key := types.EncryptionKey{KeyType: etypeid.AES128_CTS_HMAC_SHA1_96, KeyValue: []byte("0123456789abcdef")}
	initiator, err := NewSecurityContext(key, true, 3, 0, true)
	require.NoError(t, err)
	acceptor, err := NewSecurityContext(key, false, 0, 3, true)
	require.NoError(t, err)
	token, err := initiator.Wrap([]byte("signed LDAP payload"), false)
	require.NoError(t, err)
	assert.Zero(t, token[2]&MICTokenFlagSealed)
	assert.True(t, bytes.Contains(token, []byte("signed LDAP payload")))

	body := token[HdrLen:]
	rotation := len(body) + 7
	rotateRight(body, rotation)
	rotation16, err := gssUint16Length("rotation", rotation)
	require.NoError(t, err)
	binary.BigEndian.PutUint16(token[6:8], rotation16)
	tampered := append([]byte(nil), token...)
	tampered[HdrLen+7] ^= 1
	_, _, err = acceptor.Unwrap(tampered)
	assert.Error(t, err)

	message, confidential, err := acceptor.Unwrap(token)
	require.NoError(t, err)
	assert.False(t, confidential)
	assert.Equal(t, []byte("signed LDAP payload"), message)
}

func TestSecurityContextIgnoresAuthenticatedUnknownWrapFlags(t *testing.T) {
	key := types.EncryptionKey{KeyType: etypeid.AES128_CTS_HMAC_SHA1_96, KeyValue: []byte("0123456789abcdef")}
	initiator := mustSecurityContext(t, key, true, 0, 0, true)
	acceptor := mustSecurityContext(t, key, false, 0, 0, true)
	token, err := initiator.Wrap([]byte("future flag"), false)
	require.NoError(t, err)
	token[2] |= 0x80

	checksumLength := int(binary.BigEndian.Uint16(token[4:6]))
	etype, err := crypto.GetEtype(key.KeyType)
	require.NoError(t, err)
	checksum, err := etype.GetChecksumHash(
		key.KeyValue,
		append(append([]byte(nil), token[HdrLen:len(token)-checksumLength]...), checksumWrapHeader(token[:HdrLen])...),
		keyusage.GSSAPI_INITIATOR_SEAL,
	)
	require.NoError(t, err)
	copy(token[len(token)-checksumLength:], checksum)

	message, confidential, err := acceptor.Unwrap(token)
	require.NoError(t, err)
	assert.False(t, confidential)
	assert.Equal(t, []byte("future flag"), message)
}

func TestSecurityContextAcceptsConfidentialExtraCount(t *testing.T) {
	key := types.EncryptionKey{KeyType: etypeid.AES128_CTS_HMAC_SHA1_96, KeyValue: []byte("0123456789abcdef")}
	const extraCount = 5
	header := wrapHeader(MICTokenFlagSealed|MICTokenFlagAcceptorSubkey, extraCount, 0, 0)
	plaintext := append([]byte("message"), []byte{0xff, 0xff, 0xff, 0xff, 0xff}...)
	plaintext = append(plaintext, header...)
	etype, err := crypto.GetEtype(key.KeyType)
	require.NoError(t, err)
	_, body, err := etype.EncryptMessage(key.KeyValue, plaintext, keyusage.GSSAPI_INITIATOR_SEAL)
	require.NoError(t, err)

	const rotation = 31
	rotateRight(body, rotation)
	binary.BigEndian.PutUint16(header[6:8], rotation)
	acceptor, err := NewSecurityContext(key, false, 0, 0, true)
	require.NoError(t, err)
	message, confidential, err := acceptor.Unwrap(append(header, body...))
	require.NoError(t, err)
	assert.True(t, confidential)
	assert.Equal(t, []byte("message"), message)
}

func TestSecurityContextRejectsTamperingAndReplay(t *testing.T) {
	key := types.EncryptionKey{KeyType: etypeid.AES128_CTS_HMAC_SHA1_96, KeyValue: []byte("0123456789abcdef")}
	initiator := mustSecurityContext(t, key, true, 0, 0, true)
	acceptor := mustSecurityContext(t, key, false, 0, 0, true)
	token, err := initiator.Wrap([]byte("message"), true)
	require.NoError(t, err)

	tampered := append([]byte(nil), token...)
	tampered[len(tampered)-1] ^= 1
	_, _, err = acceptor.Unwrap(tampered)
	assert.Error(t, err)
	message, _, err := acceptor.Unwrap(token)
	require.NoError(t, err)
	assert.Equal(t, []byte("message"), message)
	_, _, err = acceptor.Unwrap(token)
	assert.Error(t, err)
}

func TestSecurityContextMICProtection(t *testing.T) {
	key := types.EncryptionKey{
		KeyType:  etypeid.AES256_CTS_HMAC_SHA1_96,
		KeyValue: []byte("0123456789abcdef0123456789abcdef"),
	}
	initiator, err := NewSecurityContext(key, true, 4, 0, true)
	require.NoError(t, err)
	acceptor, err := NewSecurityContext(key, false, 0, 4, true)
	require.NoError(t, err)
	token, err := initiator.GetMIC([]byte("signed message"))
	require.NoError(t, err)

	tampered := append([]byte(nil), token...)
	tampered[len(tampered)-1] ^= 1
	assert.Error(t, acceptor.VerifyMIC([]byte("signed message"), tampered))
	require.NoError(t, acceptor.VerifyMIC([]byte("signed message"), token))
	assert.Error(t, acceptor.VerifyMIC([]byte("signed message"), token))

	reply, err := acceptor.GetMIC([]byte("reply"))
	require.NoError(t, err)
	require.NoError(t, initiator.VerifyMIC([]byte("reply"), reply))
}

func TestSecurityContextReplayWindowAndLifecycle(t *testing.T) {
	t.Parallel()

	key := types.EncryptionKey{
		KeyType:  etypeid.AES256_CTS_HMAC_SHA1_96,
		KeyValue: []byte("0123456789abcdef0123456789abcdef"),
	}
	expiry := time.Now().Add(time.Hour).UTC().Truncate(time.Second)

	initiator, err := NewSecurityContextWithOptions(
		key, true, 10, 100, true,
		WithReplayDetection(true, false),
		WithExpiry(expiry),
	)
	require.NoError(t, err)
	assert.Equal(t, expiry, initiator.Expiry())

	acceptor, err := NewSecurityContextWithOptions(
		key, false, 100, 10, true,
		WithReplayDetection(true, true),
	)
	require.NoError(t, err)

	// Acceptor emits 3 MICs (seq 100, 101, 102); initiator verifies out of order (102, 100, 101).
	m0, err := acceptor.GetMIC([]byte("m0"))
	require.NoError(t, err)
	m1, err := acceptor.GetMIC([]byte("m1"))
	require.NoError(t, err)
	m2, err := acceptor.GetMIC([]byte("m2"))
	require.NoError(t, err)

	require.NoError(t, initiator.VerifyMIC([]byte("m2"), m2))
	require.NoError(t, initiator.VerifyMIC([]byte("m0"), m0))
	require.ErrorIs(t, initiator.VerifyMIC([]byte("m0"), m0), ErrDuplicateToken)
	// Tampered token must not pollute the replay window for m1.
	assert.Error(t, initiator.VerifyMIC([]byte("wrong"), m1))
	require.NoError(t, initiator.VerifyMIC([]byte("m1"), m1))

	// Acceptor has sequence detection enabled, so skipping a sequence fails with ErrGapToken.
	i0, err := initiator.GetMIC([]byte("i0"))
	require.NoError(t, err)
	i1, err := initiator.GetMIC([]byte("i1"))
	require.NoError(t, err)
	assert.ErrorIs(t, acceptor.VerifyMIC([]byte("i1"), i1), ErrGapToken)
	require.NoError(t, acceptor.VerifyMIC([]byte("i0"), i0))
	require.NoError(t, acceptor.VerifyMIC([]byte("i1"), i1))

	require.NoError(t, initiator.Close())
	cleared, ok := initiator.SessionKey()
	assert.False(t, ok)
	assert.Empty(t, cleared.KeyValue)
	assert.Zero(t, cleared.KeyType)
	_, err = initiator.Wrap([]byte("after close"), true)
	assert.ErrorIs(t, err, errSecurityContextClosed)
	_, _, err = initiator.WrapSplit([]byte("after close"), true)
	assert.ErrorIs(t, err, errSecurityContextClosed)
	_, err = initiator.WrapEx([]IOVBuffer{{Type: IOVBufferData, Data: []byte("x")}})
	assert.ErrorIs(t, err, errSecurityContextClosed)
	_, err = initiator.GetMIC([]byte("after close"))
	assert.ErrorIs(t, err, errSecurityContextClosed)
}

func TestNilSecurityContextOperationsReturnErrors(t *testing.T) {
	var context *SecurityContext
	if _, err := context.Wrap(nil, false); err == nil {
		t.Fatal("Wrap accepted a nil context")
	}
	if _, _, err := context.Unwrap(nil); err == nil {
		t.Fatal("Unwrap accepted a nil context")
	}
	if _, err := context.GetMIC(nil); err == nil {
		t.Fatal("GetMIC accepted a nil context")
	}
	if err := context.VerifyMIC(nil, nil); err == nil {
		t.Fatal("VerifyMIC accepted a nil context")
	}
	if _, ok := context.NegoExKey(); ok {
		t.Fatal("NegoExKey accepted a nil context")
	}
	if _, ok := context.NegoExVerifyKey(); ok {
		t.Fatal("NegoExVerifyKey accepted a nil context")
	}
}

func TestNewSecurityContextRejectsUnsupportedKeys(t *testing.T) {
	rc4Key := types.EncryptionKey{KeyType: etypeid.RC4_HMAC, KeyValue: make([]byte, 16)}
	_, err := NewSecurityContext(rc4Key, true, 0, 0, false)
	assert.ErrorContains(t, err, "requires an AES key")

	shortKey := types.EncryptionKey{KeyType: etypeid.AES128_CTS_HMAC_SHA1_96, KeyValue: make([]byte, 15)}
	_, err = NewSecurityContext(shortKey, true, 0, 0, false)
	assert.ErrorContains(t, err, "invalid key length")
	_, err = NewSecurityContext(types.EncryptionKey{KeyType: 999, KeyValue: make([]byte, 16)}, true, 0, 0, false)
	assert.ErrorContains(t, err, "select RFC 4121 context enctype:")
	assert.ErrorContains(t, errors.Unwrap(err), "unsupported EType")
}

func TestSecurityContextRejectsMalformedWrapTokens(t *testing.T) {
	key := types.EncryptionKey{KeyType: etypeid.AES128_CTS_HMAC_SHA1_96, KeyValue: []byte("0123456789abcdef")}
	initiator := mustSecurityContext(t, key, true, 0, 0, true)
	valid, err := initiator.Wrap([]byte("message"), false)
	require.NoError(t, err)

	testCases := map[string][]byte{
		"short header":      {0x05, 0x04},
		"empty body":        wrapHeader(MICTokenFlagAcceptorSubkey, 12, 0, 0),
		"short sealed body": append(wrapHeader(MICTokenFlagSealed|MICTokenFlagAcceptorSubkey, 0, 0, 0), 0),
		"zero checksum":     append(wrapHeader(MICTokenFlagAcceptorSubkey, 0, 0, 0), 0),
		"short checksum":    append(wrapHeader(MICTokenFlagAcceptorSubkey, 12, 0, 0), 0),
	}
	badID := append([]byte(nil), valid...)
	badID[0] = 0
	testCases["token id"] = badID
	badFiller := append([]byte(nil), valid...)
	badFiller[3] = 0
	testCases["filler"] = badFiller
	badDirection := append([]byte(nil), valid...)
	badDirection[2] |= MICTokenFlagSentByAcceptor
	testCases["direction"] = badDirection
	badSubkey := append([]byte(nil), valid...)
	badSubkey[2] &^= MICTokenFlagAcceptorSubkey
	testCases["subkey"] = badSubkey
	badSequence := append([]byte(nil), valid...)
	binary.BigEndian.PutUint64(badSequence[8:16], 1)
	testCases["sequence"] = badSequence

	for name, token := range testCases {
		t.Run(name, func(t *testing.T) {
			acceptor, contextErr := NewSecurityContext(key, false, 0, 0, true)
			require.NoError(t, contextErr)
			_, _, unwrapErr := acceptor.Unwrap(token)
			assert.Error(t, unwrapErr)
		})
	}
}

func TestSecurityContextRejectsAuthenticatedHeaderMismatch(t *testing.T) {
	key := types.EncryptionKey{KeyType: etypeid.AES128_CTS_HMAC_SHA1_96, KeyValue: []byte("0123456789abcdef")}
	outerHeader := wrapHeader(MICTokenFlagSealed|MICTokenFlagAcceptorSubkey, 0, 0, 0)
	innerHeader := wrapHeader(MICTokenFlagSealed|MICTokenFlagAcceptorSubkey, 0, 0, 1)
	etype, err := crypto.GetEtype(key.KeyType)
	require.NoError(t, err)
	plaintext := append([]byte("message"), innerHeader...)
	_, body, err := etype.EncryptMessage(key.KeyValue, plaintext, keyusage.GSSAPI_INITIATOR_SEAL)
	require.NoError(t, err)
	acceptor := mustSecurityContext(t, key, false, 0, 0, true)
	_, _, err = acceptor.Unwrap(append(outerHeader, body...))
	assert.ErrorContains(t, err, "encrypted header mismatch")
}

func TestSecurityContextRejectsInvalidConfidentialExtraCount(t *testing.T) {
	key := types.EncryptionKey{KeyType: etypeid.AES128_CTS_HMAC_SHA1_96, KeyValue: []byte("0123456789abcdef")}
	header := wrapHeader(MICTokenFlagSealed|MICTokenFlagAcceptorSubkey, 100, 0, 0)
	etype, err := crypto.GetEtype(key.KeyType)
	require.NoError(t, err)
	plaintext := append([]byte("message"), header...)
	_, body, err := etype.EncryptMessage(key.KeyValue, plaintext, keyusage.GSSAPI_INITIATOR_SEAL)
	require.NoError(t, err)
	acceptor := mustSecurityContext(t, key, false, 0, 0, true)
	_, _, err = acceptor.Unwrap(append(header, body...))
	assert.ErrorContains(t, err, "extra count")
}

func TestSecurityContextPropagatesSendCryptoErrors(t *testing.T) {
	t.Parallel()

	key := types.EncryptionKey{KeyType: etypeid.AES128_CTS_HMAC_SHA1_96, KeyValue: []byte("0123456789abcdef")}

	unknownEtype := mustSecurityContext(t, key, true, 7, 0, true)
	unknownEtype.key.KeyType = 999
	_, err := unknownEtype.Wrap([]byte("message"), false)
	assert.ErrorContains(t, err, "select RFC 4121 wrap enctype:")
	assert.ErrorContains(t, errors.Unwrap(err), "unsupported EType")
	assert.Equal(t, uint64(7), unknownEtype.sendSequence)

	badSealKey := mustSecurityContext(t, key, true, 7, 0, true)
	badSealKey.key.KeyValue = []byte("short")
	_, err = badSealKey.Wrap([]byte("message"), true)
	assert.ErrorContains(t, err, "encrypt RFC 4121 wrap token:")
	assert.ErrorContains(t, errors.Unwrap(err), "incorrect keysize")
	assert.Equal(t, uint64(7), badSealKey.sendSequence)

	badSignKey := mustSecurityContext(t, key, true, 7, 0, true)
	badSignKey.key.KeyValue = []byte("short")
	_, err = badSignKey.Wrap([]byte("message"), false)
	assert.ErrorContains(t, err, "compute RFC 4121 wrap checksum:")
	assert.ErrorContains(t, errors.Unwrap(err), "incorrect keysize")
	assert.Equal(t, uint64(7), badSignKey.sendSequence)
	_, err = badSignKey.GetMIC([]byte("message"))
	assert.ErrorContains(t, err, "compute MIC checksum:")
	assert.ErrorContains(t, errors.Unwrap(err), "incorrect keysize")
	assert.Equal(t, uint64(7), badSignKey.sendSequence)
}

func TestSecurityContextPropagatesReceiveCryptoErrors(t *testing.T) {
	t.Parallel()

	key := getSessionKey()
	initiator := mustSecurityContext(t, key, true, 0, 0, true)
	sealed, err := initiator.Wrap([]byte("message"), true)
	require.NoError(t, err)
	badDecryptKey := mustSecurityContext(t, key, false, 0, 0, true)
	badDecryptKey.key.KeyValue = []byte("short")
	_, _, err = badDecryptKey.Unwrap(sealed)
	assert.ErrorContains(t, err, "decrypt RFC 4121 wrap token:")
	assert.ErrorContains(t, errors.Unwrap(err), "incorrect keysize")
	assert.Zero(t, badDecryptKey.receiveSequence)

	plainInitiator := mustSecurityContext(t, key, true, 0, 0, true)
	plain, err := plainInitiator.Wrap([]byte("message"), false)
	require.NoError(t, err)
	badUnwrapEtype := mustSecurityContext(t, key, false, 0, 0, true)
	badUnwrapEtype.key.KeyType = 999
	_, _, err = badUnwrapEtype.Unwrap(plain)
	assert.ErrorContains(t, err, "select RFC 4121 unwrap enctype:")
	assert.ErrorContains(t, errors.Unwrap(err), "unsupported EType")
	assert.Zero(t, badUnwrapEtype.receiveSequence)
}

func TestSecurityContextUnwrapPreservesChecksumFailure(t *testing.T) {
	t.Parallel()

	const sequence = 7
	key := getSessionKey()
	initiator := mustSecurityContext(t, key, true, sequence, 0, false)
	acceptor := mustSecurityContext(t, key, false, 0, sequence, false)
	message := []byte("integrity-protected payload")
	token, err := initiator.Wrap(message, false)
	require.NoError(t, err)

	acceptor.key.KeyValue = []byte("short")
	decoded, confidential, err := acceptor.Unwrap(token)
	assert.Nil(t, decoded)
	assert.False(t, confidential)
	assert.ErrorContains(t, err, "compute RFC 4121 wrap checksum:")
	assert.ErrorContains(t, errors.Unwrap(err), "incorrect keysize")
	assert.Equal(t, uint64(sequence), acceptor.receiveSequence)

	acceptor.key.KeyValue = key.KeyValue
	decoded, confidential, err = acceptor.Unwrap(token)
	require.NoError(t, err)
	assert.False(t, confidential)
	assert.Equal(t, message, decoded)
}

func TestSecurityContextRejectsMalformedMIC(t *testing.T) {
	key := types.EncryptionKey{KeyType: etypeid.AES128_CTS_HMAC_SHA1_96, KeyValue: []byte("0123456789abcdef")}
	acceptor := mustSecurityContext(t, key, false, 0, 0, true)
	assert.Error(t, acceptor.VerifyMIC([]byte("message"), []byte{0x04}))

	initiator := mustSecurityContext(t, key, true, 0, 0, true)
	token, err := initiator.GetMIC([]byte("message"))
	require.NoError(t, err)
	token[2] |= MICTokenFlagSealed
	assert.Error(t, acceptor.VerifyMIC([]byte("message"), token))
}

func TestRotateRightEmpty(_ *testing.T) {
	rotateRight(nil, 42)
}

func TestSecurityContextNegoExKeysAreCloned(t *testing.T) {
	key := types.EncryptionKey{KeyType: etypeid.AES128_CTS_HMAC_SHA1_96, KeyValue: []byte("0123456789abcdef")}
	context, err := NewSecurityContext(key, true, 0, 0, true)
	require.NoError(t, err)

	localKey, ok := context.NegoExKey()
	assert.True(t, ok)
	verifyKey, ok := context.NegoExVerifyKey()
	assert.True(t, ok)
	assert.Equal(t, key, localKey)
	assert.Equal(t, key, verifyKey)
	localKey.KeyValue[0] ^= 1
	verifyKey.KeyValue[0] ^= 1
	assert.Equal(t, key.KeyValue, context.key.KeyValue)
}

func TestWrapTokenSealedRotationRoundTrip(t *testing.T) {
	original := &WrapToken{
		Flags:     MICTokenFlagSealed | MICTokenFlagAcceptorSubkey,
		EC:        3,
		RRC:       28,
		SndSeqNum: 42,
		Payload:   []byte("encrypted-body"),
		CheckSum:  nil,
	}
	encoded, err := original.Marshal()
	require.NoError(t, err)
	var decoded WrapToken
	require.NoError(t, decoded.Unmarshal(encoded, false))
	assert.Equal(t, original, &decoded)
}

func TestWrapTokenRejectsInvalidSealedState(t *testing.T) {
	token := &WrapToken{
		Flags:     MICTokenFlagSealed,
		EC:        0,
		RRC:       0,
		SndSeqNum: 0,
		Payload:   []byte("ciphertext"),
		CheckSum:  []byte("separate"),
	}
	_, err := token.Marshal()
	assert.ErrorContains(t, err, "separate checksum")
	assert.Error(t, token.SetCheckSum(getSessionKey(), initiatorSeal))
	valid, err := token.Verify(getSessionKey(), initiatorSeal)
	assert.False(t, valid)
	assert.Error(t, err)

	token = &WrapToken{
		Flags:     0,
		EC:        2,
		RRC:       0,
		SndSeqNum: 0,
		Payload:   []byte("message"),
		CheckSum:  []byte{1},
	}
	_, err = token.Marshal()
	assert.ErrorContains(t, err, "does not match EC")
}

func TestSecurityContextAppendWrapAndUnwrap(t *testing.T) {
	t.Parallel()

	key := getSessionKey()
	initiator, err := NewSecurityContext(key, true, 0, 0, false)
	require.NoError(t, err)
	acceptor, err := NewSecurityContext(key, false, 0, 0, false)
	require.NoError(t, err)

	prefix := []byte("prefix:")
	for _, confidential := range []bool{true, false} {
		msg := []byte("hello append wrap")
		dst := make([]byte, len(prefix), 256)
		copy(dst, prefix)

		wrapped, err := initiator.AppendWrap(dst, msg, confidential)
		require.NoError(t, err)
		assert.Equal(t, prefix, wrapped[:len(prefix)])

		outDst := make([]byte, len(prefix), 256)
		copy(outDst, prefix)
		unwrapped, gotConf, err := acceptor.AppendUnwrap(outDst, wrapped[len(prefix):])
		require.NoError(t, err)
		assert.Equal(t, confidential, gotConf)
		assert.Equal(t, prefix, unwrapped[:len(prefix)])
		assert.Equal(t, msg, unwrapped[len(prefix):])
	}
}
