package spnego

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/otuschhoff/gokrb5/v9/gssapi"
	"github.com/otuschhoff/gokrb5/v9/iana/etypeid"
	"github.com/otuschhoff/gokrb5/v9/types"
)

func TestSessionMessageFramerRoundTripAllAESEnctypes(t *testing.T) {
	t.Parallel()

	keys := []types.EncryptionKey{
		{KeyType: etypeid.AES128_CTS_HMAC_SHA1_96, KeyValue: []byte("0123456789abcdef")},
		{KeyType: etypeid.AES256_CTS_HMAC_SHA1_96, KeyValue: []byte("0123456789abcdef0123456789abcdef")},
		{KeyType: etypeid.AES128_CTS_HMAC_SHA256_128, KeyValue: []byte("0123456789abcdef")},
		{KeyType: etypeid.AES256_CTS_HMAC_SHA384_192, KeyValue: []byte("0123456789abcdef0123456789abcdef")},
	}

	const soapCT = "application/soap+xml;charset=UTF-8"
	for _, key := range keys {
		t.Run(fmt.Sprintf("etype-%d", key.KeyType), func(t *testing.T) {
			t.Parallel()

			initiator, err := gssapi.NewSecurityContext(key, true, 1, 2, true)
			require.NoError(t, err)
			acceptor, err := gssapi.NewSecurityContext(key, false, 2, 1, true)
			require.NoError(t, err)

			want := []byte(`<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"><s:Body/></s:Envelope>`)
			ct, body, err := SealHTTPMessage(initiator, soapCT, 1<<20, want)
			require.NoError(t, err)
			assert.Contains(t, ct, "multipart/encrypted")
			assert.Contains(t, ct, SessionEncryptedProtocol)

			got, err := OpenHTTPMessage(acceptor, soapCT, 1<<20, ct, body)
			require.NoError(t, err)
			assert.Equal(t, want, got)

			// Verify WinRM-style tab-indented headers are also accepted by Open.
			ct2, body2, err := SealHTTPMessage(acceptor, soapCT, 1<<20, want)
			require.NoError(t, err)
			body2 = bytes.ReplaceAll(body2, []byte("\r\nContent-Type:"), []byte("\r\n\tContent-Type:"))
			body2 = bytes.ReplaceAll(body2, []byte("\r\nOriginalContent:"), []byte("\r\n\tOriginalContent:"))
			got2, err := OpenHTTPMessage(initiator, soapCT, 1<<20, ct2, body2)
			require.NoError(t, err)
			assert.Equal(t, want, got2)
		})
	}
}

func TestSessionMessageFramerRejectsMalformedAndOversized(t *testing.T) {
	t.Parallel()

	key := types.EncryptionKey{
		KeyType:  etypeid.AES256_CTS_HMAC_SHA1_96,
		KeyValue: []byte("0123456789abcdef0123456789abcdef"),
	}
	initiator, err := gssapi.NewSecurityContext(key, true, 0, 0, true)
	require.NoError(t, err)
	acceptor, err := gssapi.NewSecurityContext(key, false, 0, 0, true)
	require.NoError(t, err)

	const soapCT = "application/soap+xml;charset=UTF-8"
	framer, err := NewSessionMessageFramer(initiator, soapCT, 64)
	require.NoError(t, err)
	openFramer, err := NewSessionMessageFramer(acceptor, soapCT, 64)
	require.NoError(t, err)

	// Oversized plaintext rejected by Seal.
	_, _, err = framer.Seal(bytes.Repeat([]byte("a"), 65))
	require.Error(t, err)
	assert.ErrorContains(t, err, "exceeds maximum")

	ct, body, err := framer.Seal([]byte("<ok/>"))
	require.NoError(t, err)

	// Wrong Content-Type.
	_, err = openFramer.Open("text/plain", body)
	require.Error(t, err)

	// Wrong protocol parameter.
	_, err = openFramer.Open(`multipart/encrypted;protocol="application/other";boundary="Encrypted Boundary"`, body)
	require.Error(t, err)

	// Missing closing boundary.
	truncated := body[:len(body)-10]
	_, err = openFramer.Open(ct, truncated)
	require.Error(t, err)

	// Mismatched declared OriginalContent Length.
	badLen := bytes.Replace(body, []byte("Length=5"), []byte("Length=9"), 1)
	_, err = openFramer.Open(ct, badLen)
	require.Error(t, err)
	assert.ErrorContains(t, err, "does not match declared length")

	// Mismatched OriginalContent type.
	badType := bytes.Replace(body, []byte("application/soap+xml"), []byte("application/json"), 1)
	_, err = openFramer.Open(ct, badType)
	require.Error(t, err)

	// Invalid header length prefix (pointing past end of part).
	idx := bytes.Index(body, []byte("application/octet-stream\r\n"))
	require.Greater(t, idx, 0)
	badPrefix := append([]byte(nil), body...)
	prefixPos := idx + len("application/octet-stream\r\n")
	binary.LittleEndian.PutUint32(badPrefix[prefixPos:prefixPos+4], 999999)
	_, err = openFramer.Open(ct, badPrefix)
	require.Error(t, err)

	// Valid body still opens cleanly on the original acceptor (none of the
	// failed opens consumed a receive sequence number).
	got, err := openFramer.Open(ct, body)
	require.NoError(t, err)
	assert.Equal(t, []byte("<ok/>"), got)

	// Oversized body rejected before parsing.
	_, err = openFramer.Open(ct, []byte(strings.Repeat("x", 10000)))
	require.Error(t, err)
}

func FuzzSessionMessageFramerOpen(f *testing.F) {
	key := types.EncryptionKey{
		KeyType:  etypeid.AES128_CTS_HMAC_SHA1_96,
		KeyValue: []byte("0123456789abcdef"),
	}
	initiator, err := gssapi.NewSecurityContext(key, true, 0, 0, true)
	if err != nil {
		f.Fatal(err)
	}
	const soapCT = "application/soap+xml;charset=UTF-8"
	ct, body, err := SealHTTPMessage(initiator, soapCT, 4096, []byte("<soap/>"))
	if err != nil {
		f.Fatal(err)
	}
	f.Add(ct, body)

	f.Fuzz(func(t *testing.T, contentType string, rawBody []byte) {
		acceptor, ctxErr := gssapi.NewSecurityContext(key, false, 0, 0, true)
		if ctxErr != nil {
			t.Fatal(ctxErr)
		}
		_, _ = OpenHTTPMessage(acceptor, soapCT, 4096, contentType, rawBody)
	})
}
