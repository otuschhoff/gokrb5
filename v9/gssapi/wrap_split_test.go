package gssapi

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/otuschhoff/gokrb5/v9/iana/etypeid"
	"github.com/otuschhoff/gokrb5/v9/types"
)

func TestSecurityContextWrapOverheadAllAESEnctypes(t *testing.T) {
	t.Parallel()

	cases := []struct {
		key      types.EncryptionKey
		overhead int
		rrc      int
	}{
		{
			key:      types.EncryptionKey{KeyType: etypeid.AES128_CTS_HMAC_SHA1_96, KeyValue: []byte("0123456789abcdef")},
			overhead: 60,
			rrc:      28,
		},
		{
			key: types.EncryptionKey{
				KeyType:  etypeid.AES256_CTS_HMAC_SHA1_96,
				KeyValue: []byte("0123456789abcdef0123456789abcdef"),
			},
			overhead: 60,
			rrc:      28,
		},
		{
			key:      types.EncryptionKey{KeyType: etypeid.AES128_CTS_HMAC_SHA256_128, KeyValue: []byte("0123456789abcdef")},
			overhead: 64,
			rrc:      32,
		},
		{
			key: types.EncryptionKey{
				KeyType:  etypeid.AES256_CTS_HMAC_SHA384_192,
				KeyValue: []byte("0123456789abcdef0123456789abcdef"),
			},
			overhead: 72,
			rrc:      40,
		},
	}

	for _, tc := range cases {
		t.Run(fmt.Sprintf("etype-%d", tc.key.KeyType), func(t *testing.T) {
			t.Parallel()

			initiator := mustSecurityContext(t, tc.key, true, 10, 20, true)
			acceptor := mustSecurityContext(t, tc.key, false, 20, 10, true)

			assert.Equal(t, tc.overhead, initiator.WrapOverhead())

			payloadSizes := []int{0, 1, 15, 16, 17, 64, 4096}
			for _, size := range payloadSizes {
				msg := bytes.Repeat([]byte{'A'}, size)

				hdr, body, err := initiator.WrapSplit(msg, true)
				require.NoError(t, err)
				assert.Len(t, hdr, tc.overhead)
				assert.Len(t, body, size)
				assert.Equal(t, uint16(0), binary.BigEndian.Uint16(hdr[4:6]), "EC must be 0")
				assert.Equal(t, tc.rrc, int(binary.BigEndian.Uint16(hdr[6:8])), "RRC must equal HdrLen+hmacLen")

				// UnwrapSplit round-trip
				got, conf, err := acceptor.UnwrapSplit(hdr, body)
				require.NoError(t, err)
				assert.True(t, conf)
				assert.Equal(t, msg, got)

				// Acceptor -> Initiator direction
				respHdr, respBody, err := acceptor.WrapSplit(msg, true)
				require.NoError(t, err)
				assert.Len(t, respHdr, tc.overhead)
				assert.Len(t, respBody, size)

				gotResp, confResp, err := initiator.UnwrapSplit(respHdr, respBody)
				require.NoError(t, err)
				assert.True(t, confResp)
				assert.Equal(t, msg, gotResp)

				// Integrity-only split round-trip
				sigHdr, sigBody, err := initiator.WrapSplit(msg, false)
				require.NoError(t, err)
				assert.Len(t, sigBody, size)
				gotSig, confSig, err := acceptor.UnwrapSplit(sigHdr, sigBody)
				require.NoError(t, err)
				assert.False(t, confSig)
				assert.Equal(t, msg, gotSig)
			}
		})
	}
}

func TestSecurityContextWrapSplitMatchesFlatUnwrap(t *testing.T) {
	t.Parallel()

	for _, key := range allAESTestKeys() {
		t.Run(fmt.Sprintf("etype-%d", key.KeyType), func(t *testing.T) {
			t.Parallel()

			initiator := mustSecurityContext(t, key, true, 1, 0, true)
			acceptor := mustSecurityContext(t, key, false, 0, 1, true)

			msg := []byte("WinRM SOAP envelope payload")
			hdr, body, err := initiator.WrapSplit(msg, true)
			require.NoError(t, err)

			combined := append(append([]byte(nil), hdr...), body...)
			got, conf, err := acceptor.Unwrap(combined)
			require.NoError(t, err)
			assert.True(t, conf)
			assert.Equal(t, msg, got)
		})
	}
}

func TestSecurityContextWrapSplitRejectsTamperReplayAndFlagMismatch(t *testing.T) {
	t.Parallel()

	key := allAESTestKeys()[1]
	initiator := mustSecurityContext(t, key, true, 5, 0, true)
	acceptor := mustSecurityContext(t, key, false, 0, 5, true)
	wrongSubkeyAcceptor := mustSecurityContext(t, key, false, 0, 5, false)

	msg := []byte("confidential WinRM payload")
	hdr, body, err := initiator.WrapSplit(msg, true)
	require.NoError(t, err)

	// Acceptor-subkey flag mismatch must fail without advancing sequence.
	_, _, err = wrongSubkeyAcceptor.UnwrapSplit(hdr, body)
	require.Error(t, err)
	assert.Equal(t, uint64(5), wrongSubkeyAcceptor.receiveSequence)

	// Tampered header must fail without advancing sequence.
	badHdr := append([]byte(nil), hdr...)
	badHdr[len(badHdr)-1] ^= 0x01
	_, _, err = acceptor.UnwrapSplit(badHdr, body)
	require.Error(t, err)
	assert.Equal(t, uint64(5), acceptor.receiveSequence)

	// Tampered payload must fail without advancing sequence.
	badBody := append([]byte(nil), body...)
	badBody[0] ^= 0x80
	_, _, err = acceptor.UnwrapSplit(hdr, badBody)
	require.Error(t, err)
	assert.Equal(t, uint64(5), acceptor.receiveSequence)

	// Short header must fail.
	_, _, err = acceptor.UnwrapSplit(hdr[:10], body)
	require.Error(t, err)
	_, _, err = acceptor.UnwrapSplit(hdr[:len(hdr)-1], body)
	require.Error(t, err)

	// Valid unwrap succeeds and advances sequence.
	got, conf, err := acceptor.UnwrapSplit(hdr, body)
	require.NoError(t, err)
	assert.True(t, conf)
	assert.Equal(t, msg, got)
	assert.Equal(t, uint64(6), acceptor.receiveSequence)

	// Replay must fail.
	_, _, err = acceptor.UnwrapSplit(hdr, body)
	require.Error(t, err)
	assert.Equal(t, uint64(6), acceptor.receiveSequence)
}

func TestNilSecurityContextWrapSplit(t *testing.T) {
	t.Parallel()

	var nilCtx *SecurityContext
	assert.Zero(t, nilCtx.WrapOverhead())
	_, _, err := nilCtx.WrapSplit([]byte("x"), true)
	assert.Error(t, err)
	_, _, err = nilCtx.UnwrapSplit(nil, nil)
	assert.Error(t, err)
}
