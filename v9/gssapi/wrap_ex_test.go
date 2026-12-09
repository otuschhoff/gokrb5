package gssapi

import (
	"encoding/binary"
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/otuschhoff/gokrb5/v9/crypto"
	"github.com/otuschhoff/gokrb5/v9/iana/etypeid"
	"github.com/otuschhoff/gokrb5/v9/types"
)

func allAESTestKeys() []types.EncryptionKey {
	return []types.EncryptionKey{
		{KeyType: etypeid.AES128_CTS_HMAC_SHA1_96, KeyValue: []byte("0123456789abcdef")},
		{KeyType: etypeid.AES256_CTS_HMAC_SHA1_96, KeyValue: []byte("0123456789abcdef0123456789abcdef")},
		{KeyType: etypeid.AES128_CTS_HMAC_SHA256_128, KeyValue: []byte("0123456789abcdef")},
		{KeyType: etypeid.AES256_CTS_HMAC_SHA384_192, KeyValue: []byte("0123456789abcdef0123456789abcdef")},
	}
}

func TestSecurityContextWrapExBidirectionalAllAESEnctypes(t *testing.T) {
	t.Parallel()

	for _, key := range allAESTestKeys() {
		t.Run(fmt.Sprintf("etype-%d", key.KeyType), func(t *testing.T) {
			t.Parallel()

			initiator := mustSecurityContext(t, key, true, 10, 20, true)
			acceptor := mustSecurityContext(t, key, false, 20, 10, true)

			enctype, err := crypto.GetEtype(key.KeyType)
			require.NoError(t, err)
			hmacLen := enctype.GetHMACBitLength() / bitsPerByte

			// Initiator -> Acceptor: MS-RPCE layout (RPC Header || Stub || SecTrailer).
			rpcHeader := []byte("RPC-HEADER-24-BYTES-0001")
			stubPlain := []byte("MS-RPCE confidential stub payload for DCOM/WCCE")
			secTrailer := []byte{0x09, 0x06, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00}

			stub := append([]byte(nil), stubPlain...)
			headerCopy := append([]byte(nil), rpcHeader...)
			trailerAADCopy := append([]byte(nil), secTrailer...)

			wrapTrailer, err := initiator.WrapEx([]IOVBuffer{
				{Type: IOVBufferSignOnly, Data: headerCopy},
				{Type: IOVBufferData, Data: stub},
				{Type: IOVBufferSignOnly, Data: trailerAADCopy},
			})
			require.NoError(t, err)
			assert.Equal(t, initiator.WrapExSize(), len(wrapTrailer))
			assert.Equal(t, uint16(wrapExEC), binary.BigEndian.Uint16(wrapTrailer[4:6]))
			assert.Equal(t, uint16(HdrLen+hmacLen), binary.BigEndian.Uint16(wrapTrailer[6:8]))
			assert.Equal(t, rpcHeader, headerCopy, "sign-only header must not be modified")
			assert.Equal(t, secTrailer, trailerAADCopy, "sign-only security trailer must not be modified")
			assert.NotEqual(t, stubPlain, stub, "sealed stub must be encrypted in-place")

			err = acceptor.UnwrapEx([]IOVBuffer{
				{Type: IOVBufferSignOnly, Data: headerCopy},
				{Type: IOVBufferData, Data: stub},
				{Type: IOVBufferSignOnly, Data: trailerAADCopy},
			}, wrapTrailer)
			require.NoError(t, err)
			assert.Equal(t, stubPlain, stub)

			// Acceptor -> Initiator with multiple sealed buffers and surrounding AAD.
			respHeader := []byte("RPC-RESPONSE-HEADER-0002")
			part1Plain := []byte("first stub chunk ")
			part2Plain := []byte("second stub chunk with trailing padding")
			respTrailerAAD := []byte{0x09, 0x06, 0x04, 0x00, 0x01, 0x00, 0x00, 0x00}

			part1 := append([]byte(nil), part1Plain...)
			part2 := append([]byte(nil), part2Plain...)

			respWrapTrailer, err := acceptor.WrapEx([]IOVBuffer{
				{Type: IOVBufferSignOnly, Data: respHeader},
				{Type: IOVBufferData, Data: part1},
				{Type: IOVBufferData, Data: part2},
				{Type: IOVBufferSignOnly, Data: respTrailerAAD},
			})
			require.NoError(t, err)
			assert.Equal(t, acceptor.WrapExSize(), len(respWrapTrailer))
			assert.NotEqual(t, part1Plain, part1)

			err = initiator.UnwrapEx([]IOVBuffer{
				{Type: IOVBufferSignOnly, Data: respHeader},
				{Type: IOVBufferData, Data: part1},
				{Type: IOVBufferData, Data: part2},
				{Type: IOVBufferSignOnly, Data: respTrailerAAD},
			}, respWrapTrailer)
			require.NoError(t, err)
			assert.Equal(t, part1Plain, part1)
			assert.Equal(t, part2Plain, part2)
		})
	}
}

func TestSecurityContextWrapExEmptySealedPayload(t *testing.T) {
	t.Parallel()

	for _, key := range allAESTestKeys() {
		t.Run(fmt.Sprintf("etype-%d", key.KeyType), func(t *testing.T) {
			t.Parallel()

			initiator := mustSecurityContext(t, key, true, 0, 0, false)
			acceptor := mustSecurityContext(t, key, false, 0, 0, false)

			aad := []byte("associated-data-only")
			trailer, err := initiator.WrapEx([]IOVBuffer{
				{Type: IOVBufferSignOnly, Data: aad},
				{Type: IOVBufferData, Data: nil},
			})
			require.NoError(t, err)
			assert.Equal(t, initiator.WrapExSize(), len(trailer))

			err = acceptor.UnwrapEx([]IOVBuffer{
				{Type: IOVBufferSignOnly, Data: aad},
				{Type: IOVBufferData, Data: nil},
			}, trailer)
			require.NoError(t, err)
		})
	}
}

func TestSecurityContextWrapExMatchesStandardUnwrapWithoutAAD(t *testing.T) {
	t.Parallel()

	for _, key := range allAESTestKeys() {
		t.Run(fmt.Sprintf("etype-%d", key.KeyType), func(t *testing.T) {
			t.Parallel()

			initiator := mustSecurityContext(t, key, true, 5, 0, true)
			acceptor := mustSecurityContext(t, key, false, 0, 5, true)

			plain := []byte("payload compatible with RFC 4121 Unwrap")
			data := append([]byte(nil), plain...)
			trailer, err := initiator.WrapEx([]IOVBuffer{{Type: IOVBufferData, Data: data}})
			require.NoError(t, err)

			// Convert DCE-style RRC (HdrLen + hmacLen) to strict RFC 4121 RRC (EC + HdrLen + hmacLen)
			// and recombine trailer || ciphertext for standard Unwrap.
			combined := append(append([]byte(nil), trailer...), data...)
			ec := binary.BigEndian.Uint16(combined[4:6])
			rrc := binary.BigEndian.Uint16(combined[6:8])
			binary.BigEndian.PutUint16(combined[6:8], ec+rrc)

			decoded, confidential, err := acceptor.Unwrap(combined)
			require.NoError(t, err)
			assert.True(t, confidential)
			assert.Equal(t, plain, decoded)
		})
	}
}

func TestSecurityContextWrapExAcceptsStrictRFC4121Rotation(t *testing.T) {
	t.Parallel()

	key := allAESTestKeys()[1]
	initiator := mustSecurityContext(t, key, true, 3, 0, true)
	acceptor := mustSecurityContext(t, key, false, 0, 3, true)

	aad := []byte("header")
	plain := []byte("secret stub")
	data := append([]byte(nil), plain...)
	trailer, err := initiator.WrapEx([]IOVBuffer{
		{Type: IOVBufferSignOnly, Data: aad},
		{Type: IOVBufferData, Data: data},
	})
	require.NoError(t, err)

	// Some peers encode RRC = EC + HdrLen + hmacLen directly.
	ec := binary.BigEndian.Uint16(trailer[4:6])
	rrc := binary.BigEndian.Uint16(trailer[6:8])
	binary.BigEndian.PutUint16(trailer[6:8], ec+rrc)

	err = acceptor.UnwrapEx([]IOVBuffer{
		{Type: IOVBufferSignOnly, Data: aad},
		{Type: IOVBufferData, Data: data},
	}, trailer)
	require.NoError(t, err)
	assert.Equal(t, plain, data)
}

func TestSecurityContextWrapExRejectsTamperingAndReplay(t *testing.T) {
	t.Parallel()

	for _, key := range allAESTestKeys() {
		t.Run(fmt.Sprintf("etype-%d", key.KeyType), func(t *testing.T) {
			t.Parallel()

			initiator := mustSecurityContext(t, key, true, 1, 0, true)
			acceptor := mustSecurityContext(t, key, false, 0, 1, true)

			header := []byte("RPC-HEADER")
			plain := []byte("confidential stub body")
			secTrailer := []byte("SEC-TRLR")

			sealed := append([]byte(nil), plain...)
			trailer, err := initiator.WrapEx([]IOVBuffer{
				{Type: IOVBufferSignOnly, Data: header},
				{Type: IOVBufferData, Data: sealed},
				{Type: IOVBufferSignOnly, Data: secTrailer},
			})
			require.NoError(t, err)

			// 1. Tampered header AAD must fail without modifying sealed buffer or sequence.
			badHeader := append([]byte(nil), header...)
			badHeader[0] ^= 0x01
			sealedCopy := append([]byte(nil), sealed...)
			err = acceptor.UnwrapEx([]IOVBuffer{
				{Type: IOVBufferSignOnly, Data: badHeader},
				{Type: IOVBufferData, Data: sealedCopy},
				{Type: IOVBufferSignOnly, Data: secTrailer},
			}, trailer)
			require.Error(t, err)
			assert.Equal(t, sealed, sealedCopy, "failed UnwrapEx must not mutate caller buffer")

			// 2. Tampered security trailer AAD must fail.
			badSecTrailer := append([]byte(nil), secTrailer...)
			badSecTrailer[len(badSecTrailer)-1] ^= 0x80
			sealedCopy = append([]byte(nil), sealed...)
			err = acceptor.UnwrapEx([]IOVBuffer{
				{Type: IOVBufferSignOnly, Data: header},
				{Type: IOVBufferData, Data: sealedCopy},
				{Type: IOVBufferSignOnly, Data: badSecTrailer},
			}, trailer)
			require.Error(t, err)
			assert.Equal(t, sealed, sealedCopy)

			// 3. Tampered sealed ciphertext must fail.
			badSealed := append([]byte(nil), sealed...)
			badSealed[len(badSealed)/2] ^= 0x04
			err = acceptor.UnwrapEx([]IOVBuffer{
				{Type: IOVBufferSignOnly, Data: header},
				{Type: IOVBufferData, Data: badSealed},
				{Type: IOVBufferSignOnly, Data: secTrailer},
			}, trailer)
			require.Error(t, err)

			// 4. Tampered detached wrap trailer must fail.
			badTrailer := append([]byte(nil), trailer...)
			badTrailer[len(badTrailer)-1] ^= 0x01
			sealedCopy = append([]byte(nil), sealed...)
			err = acceptor.UnwrapEx([]IOVBuffer{
				{Type: IOVBufferSignOnly, Data: header},
				{Type: IOVBufferData, Data: sealedCopy},
				{Type: IOVBufferSignOnly, Data: secTrailer},
			}, badTrailer)
			require.Error(t, err)

			// 5. Wrong sequence number must fail.
			badSeqTrailer := append([]byte(nil), trailer...)
			binary.BigEndian.PutUint64(badSeqTrailer[8:16], 999)
			sealedCopy = append([]byte(nil), sealed...)
			err = acceptor.UnwrapEx([]IOVBuffer{
				{Type: IOVBufferSignOnly, Data: header},
				{Type: IOVBufferData, Data: sealedCopy},
				{Type: IOVBufferSignOnly, Data: secTrailer},
			}, badSeqTrailer)
			require.Error(t, err)

			// 6. Valid unwrap still succeeds (sequence was not incremented by failed attempts).
			sealedCopy = append([]byte(nil), sealed...)
			err = acceptor.UnwrapEx([]IOVBuffer{
				{Type: IOVBufferSignOnly, Data: header},
				{Type: IOVBufferData, Data: sealedCopy},
				{Type: IOVBufferSignOnly, Data: secTrailer},
			}, trailer)
			require.NoError(t, err)
			assert.Equal(t, plain, sealedCopy)

			// 7. Replay of the same token must fail (sequence incremented).
			sealedCopy = append([]byte(nil), sealed...)
			err = acceptor.UnwrapEx([]IOVBuffer{
				{Type: IOVBufferSignOnly, Data: header},
				{Type: IOVBufferData, Data: sealedCopy},
				{Type: IOVBufferSignOnly, Data: secTrailer},
			}, trailer)
			require.Error(t, err)
		})
	}
}

func TestSecurityContextSizeHelpersMatchActualOutput(t *testing.T) {
	t.Parallel()

	for _, key := range allAESTestKeys() {
		t.Run(fmt.Sprintf("etype-%d", key.KeyType), func(t *testing.T) {
			t.Parallel()

			ctx := mustSecurityContext(t, key, true, 0, 0, true)

			mic, err := ctx.GetMIC([]byte("rpc header || stub || trailer"))
			require.NoError(t, err)
			assert.Equal(t, len(mic), ctx.MICSize())

			buf := []byte("stub payload")
			trailer, err := ctx.WrapEx([]IOVBuffer{{Type: IOVBufferData, Data: buf}})
			require.NoError(t, err)
			assert.Equal(t, len(trailer), ctx.WrapExSize())
		})
	}
}

func TestSecurityContextSessionKeyAndIdentifyFlag(t *testing.T) {
	t.Parallel()

	assert.Equal(t, 0x2000, ContextFlagIdentify)

	key := types.EncryptionKey{
		KeyType:  etypeid.AES256_CTS_HMAC_SHA1_96,
		KeyValue: []byte("0123456789abcdef0123456789abcdef"),
	}
	ctx := mustSecurityContext(t, key, true, 0, 0, true)
	got, ok := ctx.SessionKey()
	require.True(t, ok)
	assert.Equal(t, key, got)

	// Mutating the returned key must not affect the context's internal key.
	got.KeyValue[0] ^= 0xff
	gotAgain, ok := ctx.SessionKey()
	require.True(t, ok)
	assert.Equal(t, key.KeyValue, gotAgain.KeyValue)

	var nilCtx *SecurityContext
	_, ok = nilCtx.SessionKey()
	assert.False(t, ok)
	assert.Zero(t, nilCtx.MICSize())
	assert.Zero(t, nilCtx.WrapExSize())
	_, err := nilCtx.WrapEx(nil)
	assert.Error(t, err)
	err = nilCtx.UnwrapEx(nil, nil)
	assert.Error(t, err)
}

func TestSecurityContextWrapExRejectsInvalidInputs(t *testing.T) {
	t.Parallel()

	key := allAESTestKeys()[0]
	initiator := mustSecurityContext(t, key, true, 0, 0, true)
	acceptor := mustSecurityContext(t, key, false, 0, 0, true)

	_, err := initiator.WrapEx([]IOVBuffer{{Type: 0, Data: []byte("bad")}})
	assert.ErrorContains(t, err, "unsupported RFC 4121 IOV buffer type")

	err = acceptor.UnwrapEx([]IOVBuffer{{Type: 99, Data: []byte("bad")}}, make([]byte, initiator.WrapExSize()))
	assert.ErrorContains(t, err, "unsupported RFC 4121 IOV buffer type")

	err = acceptor.UnwrapEx(nil, []byte{0x05, 0x04})
	assert.ErrorContains(t, err, "shorter than its header")

	unsealedHdr := wrapHeader(MICTokenFlagAcceptorSubkey, 16, 28, 0)
	err = acceptor.UnwrapEx(nil, unsealedHdr)
	assert.ErrorContains(t, err, "not sealed")

	shortTrailer := make([]byte, initiator.WrapExSize()-1)
	copy(shortTrailer, wrapHeader(MICTokenFlagSealed|MICTokenFlagAcceptorSubkey, 16, 28, 0))
	err = acceptor.UnwrapEx(nil, shortTrailer)
	assert.ErrorContains(t, err, "invalid RFC 4121 WrapEx trailer length")

	badRRCTrailer := make([]byte, initiator.WrapExSize())
	copy(badRRCTrailer, wrapHeader(MICTokenFlagSealed|MICTokenFlagAcceptorSubkey, 16, 12, 0))
	err = acceptor.UnwrapEx(nil, badRRCTrailer)
	assert.ErrorContains(t, err, "invalid RFC 4121 WrapEx rotation count")
}

func TestSecurityContextWrapExPreservesInterleavedBufferOrder(t *testing.T) {
	t.Parallel()

	for _, key := range allAESTestKeys() {
		t.Run(fmt.Sprintf("etype-%d", key.KeyType), func(t *testing.T) {
			t.Parallel()

			initiator := mustSecurityContext(t, key, true, 0, 0, true)
			acceptor := mustSecurityContext(t, key, false, 0, 0, true)

			aadMid := []byte("INTERLEAVED-AAD")
			part1Plain := []byte("first-sealed-segment")
			part2Plain := []byte("second-sealed-segment")

			part1 := append([]byte(nil), part1Plain...)
			part2 := append([]byte(nil), part2Plain...)
			trailer, err := initiator.WrapEx([]IOVBuffer{
				{Type: IOVBufferData, Data: part1},
				{Type: IOVBufferSignOnly, Data: aadMid},
				{Type: IOVBufferData, Data: part2},
			})
			require.NoError(t, err)

			// Moving aadMid before part1 must fail MAC verification.
			p1Copy := append([]byte(nil), part1...)
			p2Copy := append([]byte(nil), part2...)
			err = acceptor.UnwrapEx([]IOVBuffer{
				{Type: IOVBufferSignOnly, Data: aadMid},
				{Type: IOVBufferData, Data: p1Copy},
				{Type: IOVBufferData, Data: p2Copy},
			}, trailer)
			require.Error(t, err)
			assert.Equal(t, part1, p1Copy)
			assert.Equal(t, part2, p2Copy)

			// Original order succeeds.
			err = acceptor.UnwrapEx([]IOVBuffer{
				{Type: IOVBufferData, Data: part1},
				{Type: IOVBufferSignOnly, Data: aadMid},
				{Type: IOVBufferData, Data: part2},
			}, trailer)
			require.NoError(t, err)
			assert.Equal(t, part1Plain, part1)
			assert.Equal(t, part2Plain, part2)
		})
	}
}

func BenchmarkSecurityContextWrapExUnwrapEx(b *testing.B) {
	for _, key := range allAESTestKeys() {
		b.Run(fmt.Sprintf("etype-%d", key.KeyType), func(b *testing.B) {
			initiator := mustSecurityContext(b, key, true, 0, 0, true)
			acceptor := mustSecurityContext(b, key, false, 0, 0, true)

			header := make([]byte, 24)
			stub := make([]byte, 4096)
			secTrailer := make([]byte, 8)
			bufs := []IOVBuffer{
				{Type: IOVBufferSignOnly, Data: header},
				{Type: IOVBufferData, Data: stub},
				{Type: IOVBufferSignOnly, Data: secTrailer},
			}

			b.ReportAllocs()
			b.ResetTimer()
			for range b.N {
				trailer, err := initiator.WrapEx(bufs)
				if err != nil {
					b.Fatal(err)
				}
				if err := acceptor.UnwrapEx(bufs, trailer); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
