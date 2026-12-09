package pac

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/otuschhoff/gokrb5/v9/internal/test/testdata"
	"github.com/otuschhoff/gokrb5/v9/pac/internal/ndr"
	"github.com/otuschhoff/gokrb5/v9/pac/mstypes"
)

// claimsSetBytesFromVector decodes the ClaimsSetMetadata of the supplied
// marshaled PAC_CLIENT_CLAIMS_INFO test vector and returns its ClaimsSetBytes.
func claimsSetBytesFromVector(t *testing.T, hexVector string) []byte {
	t.Helper()
	b, err := hex.DecodeString(hexVector)
	require.NoError(t, err, "could not decode test data hex string")
	m := new(mstypes.ClaimsSetMetadata)
	require.NoError(t, ndr.NewDecoder(bytes.NewReader(b)).Decode(m), "could not decode ClaimsSetMetadata")
	require.NotEmpty(t, m.ClaimsSetBytes, "test vector carries no ClaimsSetBytes")
	return m.ClaimsSetBytes
}

func TestDecodeClaimsSetRejectsOversizedConformantCount(t *testing.T) {
	t.Parallel()
	claims := claimsSetBytesFromVector(t, testdata.MarshaledPAC_ClientClaimsInfoStr)
	// The ClaimsArrays conformant max count heads the deferred pointer
	// referent: 16-byte NDR header, 4-byte RPC unique pointer referent, then
	// the 20-byte ClaimsSet body. Inflate it beyond the input size; the
	// bounded decoder must reject it instead of allocating from it.
	binary.LittleEndian.PutUint32(claims[40:], 0xffffffff)
	m := claimsMetadataForTest(claims, mstypes.CompressionFormatNone)
	m.ClaimsSetSize = mustPACUint32(t, len(claims))
	start := time.Now()
	_, err := decodeClaimsSet(m)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "exceeds NDR input size")
	assert.Less(t, time.Since(start), 5*time.Second, "oversized count must be rejected promptly")
}

func TestDecodeClaimsSetNoBytes(t *testing.T) {
	t.Parallel()
	_, err := decodeClaimsSet(claimsMetadataForTest(nil, mstypes.CompressionFormatNone))
	require.EqualError(t, err, "no bytes available for ClaimsSet")
}

func TestDecodeClaimsSetUnsupportedCompression(t *testing.T) {
	t.Parallel()
	claims := []byte{1, 2, 3, 4}
	encoded := hex.EncodeToString(claims)
	for _, format := range []uint16{mstypes.CompressionFormatLZNT1, mstypes.CompressionFormatXPress} {
		name := "LZNT1"
		if format == mstypes.CompressionFormatXPress {
			name = "XPress"
		}
		m := claimsMetadataForTest(claims, format)
		_, err := decodeClaimsSet(m)
		require.EqualError(t, err, "ClaimsSet compressed, format "+name+" not currently supported: "+encoded)
	}
}

func TestDecodeClaimsSetXPressHuffDeflateError(t *testing.T) {
	t.Parallel()
	// Trailing one bits are not valid Huffman coding or padding.
	m := claimsMetadataForTest(bytes.Repeat([]byte{0xff}, 16), mstypes.CompressionFormatXPressHuff)
	_, err := decodeClaimsSet(m)
	require.Error(t, err)
	assert.True(t, strings.HasPrefix(err.Error(), "error deflating: "), "unexpected error: %v", err)
}

func claimsMetadataForTest(claims []byte, compression uint16) *mstypes.ClaimsSetMetadata {
	m := new(mstypes.ClaimsSetMetadata)
	m.ClaimsSetBytes = claims
	m.CompressionFormat = compression
	return m
}

func TestPAC_DeviceClaimsInfoStr_Unmarshal(t *testing.T) {
	t.Parallel()
	b, err := hex.DecodeString(testdata.MarshaledPAC_ClientClaimsInfoStr)
	require.NoError(t, err, "could not decode test data hex string")
	var k DeviceClaimsInfo
	require.NoError(t, k.Unmarshal(b))
	assert.Equal(t, uint32(1), k.ClaimsSet.ClaimsArrayCount, "claims array count not as expected")
	assert.Equal(
		t,
		mstypes.ClaimsSourceTypeAD, k.ClaimsSet.ClaimsArrays[0].ClaimsSourceType,
		"claims source type not as expected",
	)
	assert.Equal(t, uint32(1), k.ClaimsSet.ClaimsArrays[0].ClaimsCount, "claims count not as expected")
	assert.Equal(t, uint16(3), k.ClaimsSet.ClaimsArrays[0].ClaimEntries[0].Type, "claims entry type not as expected")
	assert.Equal(t, ClaimsEntryIDStr, k.ClaimsSet.ClaimsArrays[0].ClaimEntries[0].ID, "claims entry ID not as expected")
	assert.Equal(
		t,
		[]mstypes.LPWSTR{{Value: ClaimsEntryValueStr}}, k.ClaimsSet.ClaimsArrays[0].ClaimEntries[0].TypeString.Value,
		"claims value not as expected",
	)
	assert.Equal(
		t,
		mstypes.CompressionFormatNone, k.ClaimsSetMetadata.CompressionFormat,
		"compression format not as expected",
	)
}

func TestPAC_DeviceClaimsInfoRejectsOversizedClaims(t *testing.T) {
	t.Parallel()
	b, err := hex.DecodeString(testdata.MarshaledPAC_ClientClaimsInfoStr)
	require.NoError(t, err, "could not decode test data hex string")
	// Locate the embedded ClaimsSet stream inside the metadata and inflate its
	// first conformant max count. The metadata carries the ClaimsSetBytes at
	// the tail of the deferred referents, so search for the known valid
	// 20-byte ClaimsSet preamble (NDR header, referent, count of 1) and patch
	// the count that follows it.
	valid := claimsSetBytesFromVector(t, testdata.MarshaledPAC_ClientClaimsInfoStr)
	idx := bytes.Index(b, valid)
	require.NotEqual(t, -1, idx, "ClaimsSet stream not found in test vector")
	patched := append([]byte(nil), b...)
	binary.LittleEndian.PutUint32(patched[idx+40:], 0xffffffff)
	var k DeviceClaimsInfo
	err = k.Unmarshal(patched)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "exceeds NDR input size")
	assert.Contains(t, err.Error(), "error unmarshaling ClientClaimsInfo ClaimsSet")
}

func TestHuffmanDecodeRFC7541VectorsAndErrors(t *testing.T) {
	t.Parallel()

	// RFC 7541 Appendix C.4 / C.6 standard Huffman test vectors.
	vectors := []struct {
		hexEncoded string
		want       string
	}{
		{hexEncoded: "f1e3c2e5f23a6ba0ab90f4ff", want: "www.example.com"},
		{hexEncoded: "a8eb10649cbf", want: "no-cache"},
		{hexEncoded: "25a849e95ba97d7f", want: "custom-key"},
		{hexEncoded: "25a849e95bb8e8b4bf", want: "custom-value"},
		{hexEncoded: "6402", want: "302"},
		{hexEncoded: "aec3771a4b", want: "private"},
		{hexEncoded: "d07abe941054d444a8200595040b8166e082a62d1bff", want: "Mon, 21 Oct 2013 20:13:21 GMT"},
		{hexEncoded: "9d29ad171863c78f0b97c8e9ae82ae43d3", want: "https://www.example.com"},
	}
	for _, tc := range vectors {
		raw, err := hex.DecodeString(tc.hexEncoded)
		require.NoError(t, err)
		got, err := mstypes.HuffmanDecode(raw)
		require.NoError(t, err, tc.hexEncoded)
		assert.Equal(t, tc.want, string(got))
	}

	// Empty input decodes cleanly to empty output.
	got, err := mstypes.HuffmanDecode(nil)
	require.NoError(t, err)
	assert.Empty(t, got)

	// Invalid padding / EOS rejections.
	for _, bad := range [][]byte{
		{0xff},                   // 8 bits of 1-padding (> 7 bits)
		{0x00},                   // '0' (00000) + 000 padding (non-1 padding)
		{0xff, 0xff, 0xff, 0xfc}, // 30-bit EOS prefix / invalid padding
		bytes.Repeat([]byte{0xff}, 4),
	} {
		_, err := mstypes.HuffmanDecode(bad)
		require.ErrorIs(t, err, mstypes.ErrInvalidHuffman)
	}
}
