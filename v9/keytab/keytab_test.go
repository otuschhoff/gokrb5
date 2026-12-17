package keytab

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/otuschhoff/gokrb5/v9/crypto"
	"github.com/otuschhoff/gokrb5/v9/iana/etypeid"
	"github.com/otuschhoff/gokrb5/v9/iana/nametype"
	"github.com/otuschhoff/gokrb5/v9/internal/test/testdata"
	"github.com/otuschhoff/gokrb5/v9/types"
)

const (
	exampleRealm     = "EXAMPLE.ORG"
	exampleUser      = "user"
	testRealm        = "TEST.GOKRB5"
	testUser         = "testuser1"
	testPrincipal    = testUser + "@" + testRealm
	testAES128Key    = "698c4df8e9f60e7eea5a21bf4526ad25"
	testAES256Key    = "bbdc430aab7e2d4622a0b6951481453b0962e9db8e2f168942ad175cda6d9de9"
	bigEndianCase    = "big endian"
	littleEndianCase = "little endian"
)

type keytabTestWriter struct {
	n   int
	err error
}

func (w keytabTestWriter) Write([]byte) (int, error) {
	return w.n, w.err
}

func TestKeytabStreamErrors(t *testing.T) {
	t.Parallel()

	kt := New()
	cause := errors.New("injected stream failure")
	err := kt.Read(io.MultiReader(bytes.NewReader([]byte{5, 2}), iotest.ErrReader(cause)))
	require.ErrorContains(t, err, "read keytab stream:")
	require.ErrorIs(t, err, cause)

	for _, tc := range []struct {
		name     string
		writeErr error
		wantErr  error
	}{
		{name: "short write without error", writeErr: nil, wantErr: io.ErrShortWrite},
		{name: "partial write with error", writeErr: cause, wantErr: cause},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			n, err := kt.Write(keytabTestWriter{n: 1, err: tc.writeErr})
			assert.Equal(t, 1, n)
			require.ErrorContains(t, err, "write keytab stream:")
			require.ErrorIs(t, err, tc.wantErr)
		})
	}
}

func mustKeytabUint32(t *testing.T, name string, value int) uint32 {
	t.Helper()
	result, err := keytabUint32(name, int64(value))
	if err != nil {
		t.Fatal(err)
	}
	return result
}

func mustKeytabUint32NoTest(name string, value int) uint32 {
	result, err := keytabUint32(name, int64(value))
	if err != nil {
		panic(err)
	}
	return result
}

func keytabTestByte(value uint32) byte {
	var encoded [4]byte
	binary.BigEndian.PutUint32(encoded[:], value)
	return encoded[3]
}

func putKeytabTestInt16(t *testing.T, b []byte, endian binary.ByteOrder, value int16) {
	t.Helper()
	var encoded bytes.Buffer
	if err := binary.Write(&encoded, endian, value); err != nil {
		t.Fatal(err)
	}
	copy(b, encoded.Bytes())
}

type expectedEntry struct {
	principal string
	kvno      uint32
	etype     int32
	timestamp int64
	key       string
}

func assertKeytabFixture(t *testing.T, fixtureHex string, version uint8, entries []expectedEntry) {
	t.Helper()
	b, err := hex.DecodeString(fixtureHex)
	require.NoError(t, err)
	kt := New()
	require.NoError(t, kt.Unmarshal(b), "could not unmarshal fixture")
	assert.Equal(t, version, kt.version)
	require.Len(t, kt.Entries, len(entries))
	for i, expected := range entries {
		entry := kt.Entries[i]
		assert.Equal(t, expected.principal, entry.Principal.String())
		assert.Equal(t, expected.kvno, entry.KVNO)
		assert.Equal(t, expected.etype, entry.Key.KeyType)
		assert.Equal(t, time.Unix(expected.timestamp, 0), entry.Timestamp)
		assert.Equal(t, expected.key, hex.EncodeToString(entry.Key.KeyValue))
	}
}

func TestUnmarshalAllFixtures(t *testing.T) {
	const fixtureTimestamp = 1700000000
	aes128 := expectedEntry{testPrincipal, 1, 17, fixtureTimestamp, testAES128Key}
	aes256 := expectedEntry{testPrincipal, 1, 18, fixtureTimestamp, testAES256Key}
	aes128SHA2 := expectedEntry{testPrincipal, 1, 19, fixtureTimestamp, "2eb8501967a7886e1f0c63ac9be8c4a0"}
	aes256SHA2 := expectedEntry{
		testPrincipal, 1, 20, fixtureTimestamp, "8ad66f209bb07daa186f8a229830f5ba06a3a2a33638f4ec66e1d29324e417ee",
	}
	rc4 := expectedEntry{testPrincipal, 1, 23, fixtureTimestamp, "084768c373663b3bef1f6385883cf7ff"}
	des3 := expectedEntry{testPrincipal, 1, 16, fixtureTimestamp, "4580fb91760dabe6f808c22c26494f644cb35d61d32c79e3"}
	v1 := expectedEntry{testPrincipal, 5, 17, fixtureTimestamp, "000102030405060708090a0b0c0d0e0f"}
	adHost := expectedEntry{
		"host/host.test.gokrb5@" + testRealm, 1, 18, fixtureTimestamp,
		"07b6b34bb7a9a1ed7cd964f21c09f7afcf77757dddd29e8e5ab4de2f2a8ea92e",
	}
	enterprise := expectedEntry{
		`user\@corp.example@` + testRealm, 1, 18, fixtureTimestamp,
		"3e1ba322d0872633a3c1c5ea9ea65dd8517d8e8b5ed199cd55e82056cfc81412",
	}
	allETypes := []expectedEntry{aes128, aes256, aes128SHA2, aes256SHA2, rc4, des3}
	tests := map[string]struct {
		hex      string
		version  uint8
		expected []expectedEntry
	}{
		"all etypes": {testdata.KEYTAB_KTUTIL_ALL_ETYPES, 2, allETypes},
		"kvno 300": {testdata.KEYTAB_KTUTIL_KVNO_300, 2, []expectedEntry{
			{testPrincipal, 300, 18, fixtureTimestamp, testAES256Key},
		}},
		"unordered kvnos": {testdata.KEYTAB_KTUTIL_MULTI_KVNO_UNORDERED, 2, []expectedEntry{
			{testPrincipal, 3, 18, 1700000200, testAES256Key},
			{testPrincipal, 4, 18, 1700000100, testAES256Key},
		}},
		"multiple principals": {testdata.KEYTAB_KTUTIL_MULTI_PRINCIPAL, 2, []expectedEntry{
			aes256,
			{"HTTP/host.test.gokrb5@" + testRealm, 2, 17, fixtureTimestamp, "356ad121be81a9dc2887f714f2da50e8"},
			{"host/host.other.example@OTHER.EXAMPLE", 3, 23, fixtureTimestamp, rc4.key},
		}},
		"middle hole": {testdata.KEYTAB_KADMIN_KTREMOVE_HOLES, 2, []expectedEntry{
			aes128, aes128SHA2, aes256SHA2, rc4, des3,
		}},
		"hole at eof": {testdata.KEYTAB_KADMIN_KTREMOVE_HOLE_AT_EOF, 2, []expectedEntry{
			aes128, aes256, aes128SHA2, aes256SHA2, rc4,
		}},
		"v1 little endian":     {testdata.KEYTAB_V1_LITTLE_ENDIAN, 1, []expectedEntry{v1}},
		"v1 big endian":        {testdata.KEYTAB_V1_BIG_ENDIAN, 1, []expectedEntry{v1}},
		"explicit AD salt":     {testdata.KEYTAB_AD_HOST_SALT, 2, []expectedEntry{adHost}},
		"enterprise principal": {testdata.KEYTAB_ENTERPRISE_PRINCIPAL, 2, []expectedEntry{enterprise}},
		"without kvno32": {testdata.KEYTAB_NO_KVNO32_TRAILER, 2, []expectedEntry{
			{testPrincipal, 44, 18, fixtureTimestamp, testAES256Key},
		}},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			assertKeytabFixture(t, test.hex, test.version, test.expected)
		})
	}
}

func TestStringJSONAndWrite(t *testing.T) {
	kt := New()
	require.NoError(t, kt.AddEntry(
		"HTTP/server.example.org",
		exampleRealm,
		[]byte("password"),
		time.Unix(1, 0).UTC(),
		2,
		etypeid.AES256_CTS_HMAC_SHA1_96,
	))
	text := kt.String()
	require.Contains(t, text, "KVNO Timestamp")
	require.Contains(t, text, "HTTP/server.example.org@EXAMPLE.ORG")
	require.Contains(t, text, "[REDACTED]")
	keyHex := hex.EncodeToString(kt.Entries[0].Key.KeyValue)
	require.NotContains(t, text, keyHex)
	require.Contains(t, kt.Entries[0].FormatWithKeys(), keyHex)
	jsonText, err := kt.JSON()
	require.NoError(t, err)
	require.Contains(t, jsonText, exampleRealm)
	require.Contains(t, jsonText, "HTTP")
	require.NotContains(t, jsonText, keyHex)
	var output strings.Builder
	n, err := kt.Write(&output)
	require.NoError(t, err)
	require.Equal(t, output.Len(), n)
	require.NotZero(t, n)
	var decoded Keytab
	require.NoError(t, decoded.Unmarshal([]byte(output.String())))
	require.Len(t, decoded.Entries, 1)

	keyCopy := kt.Entries[0].Key.KeyValue
	kt.Clear()
	require.Empty(t, kt.Entries)
	for _, b := range keyCopy {
		require.Equal(t, byte(0), b, "Clear must zero key bytes in-place")
	}
}

func TestUnmarshal(t *testing.T) {
	t.Parallel()
	b, _ := hex.DecodeString(testdata.KEYTAB_TESTUSER1_TEST_GOKRB5)
	kt := New()
	err := kt.Unmarshal(b)
	if err != nil {
		t.Fatalf("Error parsing keytab data: %v\n", err)
	}
	assert.Equal(t, uint8(2), kt.version, "Keytab version not as expected")
	assert.Equal(t, uint32(1), kt.Entries[0].KVNO, "KVNO not as expected")
	assert.Equal(t, time.Unix(1505669592, 0), kt.Entries[0].Timestamp, "Timestamp not as expected")
	assert.Equal(t, int32(17), kt.Entries[0].Key.KeyType, "Key's EType not as expected")
	assert.Equal(t, testAES128Key, hex.EncodeToString(kt.Entries[0].Key.KeyValue), "Key material not as expected")
	assert.Equal(t, int32(1), kt.Entries[0].Principal.NameType, "Name type of principal not as expected")
	assert.Equal(t, testRealm, kt.Entries[0].Principal.Realm, "Realm of principal not as expected")
	assert.Equal(t, "testuser1", kt.Entries[0].Principal.Components[0], "Component in principal not as expected")
}

func TestMarshal(t *testing.T) {
	t.Parallel()
	b, _ := hex.DecodeString(testdata.KEYTAB_TESTUSER1_TEST_GOKRB5)
	kt := New()
	err := kt.Unmarshal(b)
	if err != nil {
		t.Fatalf("Error parsing keytab data: %v\n", err)
	}
	mb, err := kt.Marshal()
	if err != nil {
		t.Fatalf("Error marshaling: %v", err)
	}
	assert.Equal(t, b, mb, "Marshaled bytes not the same as input bytes")
	err = kt.Unmarshal(mb)
	if err != nil {
		t.Fatalf("Error parsing marshaled bytes: %v", err)
	}
}

func TestMarshalRejectsWireRangeOverflow(t *testing.T) {
	base := testEntry(1)
	tests := []struct {
		name   string
		mutate func(*Entry)
	}{
		{name: "timestamp below int32", mutate: func(entry *Entry) { entry.Timestamp = time.Unix(-1<<31-1, 0) }},
		{name: "timestamp beyond int32", mutate: func(entry *Entry) { entry.Timestamp = time.Unix(1<<31, 0) }},
		{name: "negative enctype", mutate: func(entry *Entry) { entry.Key.KeyType = -1 }},
		{name: "enctype beyond uint16", mutate: func(entry *Entry) { entry.Key.KeyType = 1 << 16 }},
		{name: "key length beyond uint16", mutate: func(entry *Entry) { entry.Key.KeyValue = make([]byte, 1<<16) }},
		{name: "negative name type", mutate: func(entry *Entry) { entry.Principal.NameType = -1 }},
		{
			name:   "realm length beyond uint16",
			mutate: func(entry *Entry) { entry.Principal.Realm = strings.Repeat("x", 1<<16) },
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			entry := base
			entry.Key.KeyValue = append([]byte(nil), base.Key.KeyValue...)
			entry.Principal.Components = append([]string(nil), base.Principal.Components...)
			test.mutate(&entry)
			if _, err := entry.marshal(2, binary.BigEndian); err == nil {
				t.Fatal("entry accepted an out-of-range wire field")
			}
		})
	}
}

func TestMarshalPreservesSignedTimestampBoundary(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name   string
		order  binary.ByteOrder
		prefix []byte
	}{
		{name: bigEndianCase, order: binary.BigEndian, prefix: []byte{0x80, 0, 0, 0}},
		{name: littleEndianCase, order: binary.LittleEndian, prefix: []byte{0, 0, 0, 0x80}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			entry := testEntry(300)
			entry.Timestamp = time.Unix(-1<<31, 0)
			principal, err := entry.Principal.appendMarshal(nil, 1, tc.order)
			require.NoError(t, err)
			src := New()
			src.version, src.byteOrder = 1, tc.order
			src.Entries = []Entry{entry}
			encoded, err := src.Marshal()
			require.NoError(t, err)
			offset := 6 + len(principal)
			assert.Equal(t, tc.prefix, encoded[offset:offset+4])

			decoded := New()
			require.NoError(t, decoded.Unmarshal(encoded))
			require.Len(t, decoded.Entries, 1)
			clear(encoded)
			assert.True(t, decoded.Entries[0].Timestamp.Equal(entry.Timestamp))
			assert.Equal(t, entry.KVNO, decoded.Entries[0].KVNO)
			assert.Equal(t, entry.Key, decoded.Entries[0].Key)
		})
	}
}

func TestKeytabExternalErrorContext(t *testing.T) {
	t.Parallel()

	kt := New()
	ts := time.Unix(0, 0)
	const unsupported = -1
	err := kt.AddEntry(exampleUser, exampleRealm, []byte("test password"), ts, 1, unsupported)
	require.ErrorContains(t, err, "derive keytab entry key:")
	require.NotNil(t, errors.Unwrap(err))

	err = kt.AddEntryWithSalt(exampleUser, exampleRealm, []byte("test password"), "test salt", "", ts, 1, unsupported)
	require.ErrorContains(t, err, "select keytab string-to-key enctype:")
	require.NotNil(t, errors.Unwrap(err))

	entry := testEntry(1)
	entry.Key.KeyType = unsupported
	err = kt.AddKey(entry.Principal, entry.KVNO, entry.Key, ts)
	require.ErrorContains(t, err, "validate keytab key enctype:")
	require.NotNil(t, errors.Unwrap(err))
	assert.Empty(t, kt.Entries)

	entry.Timestamp = time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC)
	kt.Entries = []Entry{entry}
	output, err := kt.JSON()
	assert.Empty(t, output)
	require.ErrorContains(t, err, "encode keytab JSON:")
	_, ok := errors.AsType[*json.MarshalerError](err)
	assert.True(t, ok)
}

func TestGetEncryptionKeyRejectsKVNOOverflow(t *testing.T) {
	if strconv.IntSize == 32 {
		t.Skip("int cannot exceed uint32 on this platform")
	}
	// Parse MaxUint32 + 1 at runtime so the test still compiles on 32-bit systems.
	kvno, err := strconv.Atoi("4294967296")
	if err != nil {
		t.Fatal(err)
	}
	kt := New()
	var principal types.PrincipalName
	_, _, err = kt.GetEncryptionKey(principal, "", kvno, 17)
	if !errors.Is(err, ErrKVNONotFound) {
		t.Fatalf("GetEncryptionKey overflow error = %v", err)
	}
}

func TestMarshalByteExactVsKtutil(t *testing.T) {
	for name, fixture := range map[string]string{
		"all etypes": testdata.KEYTAB_KTUTIL_ALL_ETYPES,
		"kvno 300":   testdata.KEYTAB_KTUTIL_KVNO_300,
	} {
		t.Run(name, func(t *testing.T) {
			b, err := hex.DecodeString(fixture)
			if err != nil {
				t.Fatal(err)
			}
			kt := New()
			if ierr := kt.Unmarshal(b); ierr != nil {
				t.Fatal(ierr)
			}
			marshaled, err := kt.Marshal()
			if err != nil {
				t.Fatal(err)
			}
			assert.Equal(t, b, marshaled)
		})
	}
}

func TestUnmarshalV1RoundTrip(t *testing.T) {
	for name, fixture := range map[string]string{
		littleEndianCase: testdata.KEYTAB_V1_LITTLE_ENDIAN,
		bigEndianCase:    testdata.KEYTAB_V1_BIG_ENDIAN,
	} {
		t.Run(name, func(t *testing.T) {
			b, err := hex.DecodeString(fixture)
			if err != nil {
				t.Fatal(err)
			}
			kt := New()
			if ierr := kt.Unmarshal(b); ierr != nil {
				t.Fatal(ierr)
			}
			assert.False(t, kt.Entries[0].kvno32Present)

			marshaled, err := kt.Marshal()
			if err != nil {
				t.Fatal(err)
			}
			assert.Equal(t, b, marshaled)
		})
	}
}

func TestUnmarshalV1KVNO32(t *testing.T) {
	for name, test := range map[string]struct {
		fixture string
		endian  binary.ByteOrder
	}{
		littleEndianCase: {testdata.KEYTAB_V1_LITTLE_ENDIAN, binary.LittleEndian},
		bigEndianCase:    {testdata.KEYTAB_V1_BIG_ENDIAN, binary.BigEndian},
	} {
		t.Run(name, func(t *testing.T) {
			b, err := hex.DecodeString(test.fixture)
			if err != nil {
				t.Fatal(err)
			}
			kvno := uint32(300)
			b[36] = keytabTestByte(kvno)
			recordLength := test.endian.Uint32(b[2:6])
			test.endian.PutUint32(b[2:6], recordLength+4)
			trailer := make([]byte, 4)
			test.endian.PutUint32(trailer, kvno)
			b = append(b, trailer...)

			kt := New()
			if ierr := kt.Unmarshal(b); ierr != nil {
				t.Fatal(ierr)
			}
			assert.True(t, kt.Entries[0].kvno32Present)
			assert.Equal(t, uint32(300), kt.Entries[0].KVNO)

			marshaled, err := kt.Marshal()
			if err != nil {
				t.Fatal(err)
			}
			assert.Equal(t, b, marshaled)
		})
	}
}

func TestUnmarshalKVNO32Presence(t *testing.T) {
	withTrailer, err := hex.DecodeString(testdata.KEYTAB_KTUTIL_KVNO_300)
	if err != nil {
		t.Fatal(err)
	}
	withoutTrailer, err := hex.DecodeString(testdata.KEYTAB_NO_KVNO32_TRAILER)
	if err != nil {
		t.Fatal(err)
	}

	kt := New()
	if err := kt.Unmarshal(withTrailer); err != nil {
		t.Fatal(err)
	}
	assert.True(t, kt.Entries[0].kvno32Present)
	assert.Equal(t, uint32(300), kt.Entries[0].KVNO)

	if err := kt.Unmarshal(withoutTrailer); err != nil {
		t.Fatal(err)
	}
	assert.False(t, kt.Entries[0].kvno32Present)
	assert.Equal(t, uint32(44), kt.Entries[0].KVNO)

	withoutTrailer = append(withoutTrailer, 0, 0, 0, 0)
	withZeroFill := withoutTrailer
	binary.BigEndian.PutUint32(withZeroFill[2:6], binary.BigEndian.Uint32(withZeroFill[2:6])+4)
	if err := kt.Unmarshal(withZeroFill); err != nil {
		t.Fatal(err)
	}
	assert.False(t, kt.Entries[0].kvno32Present)
	assert.Equal(t, uint32(44), kt.Entries[0].KVNO)
}

func TestUnmarshalResetsEntries(t *testing.T) {
	b, err := hex.DecodeString(testdata.KEYTAB_KTUTIL_KVNO_300)
	if err != nil {
		t.Fatal(err)
	}
	kt := New()
	if err := kt.Unmarshal(b); err != nil {
		t.Fatal(err)
	}
	if err := kt.Unmarshal(b); err != nil {
		t.Fatal(err)
	}
	assert.Len(t, kt.Entries, 1)
	if err := kt.Unmarshal([]byte{5, 2, 0, 0, 0, 2, 0, 1}); err == nil {
		t.Fatal("expected malformed keytab error")
	}
	assert.Empty(t, kt.Entries)

	var nilKT *Keytab
	assert.Zero(t, nilKT.Version())
	assert.Empty(t, nilKT.Principals())
	assert.Empty(t, nilKT.ETypesForPrincipal(Principal{Realm: "R", Components: []string{"u"}}))
	_, getErr := nilKT.GetEntry(Principal{Realm: "R", Components: []string{"u"}}, 0, 0)
	assert.ErrorIs(t, getErr, ErrNotFound)
}

func TestUnmarshalTruncatedPrincipalReturnsError(t *testing.T) {
	kt := New()
	err := kt.Unmarshal([]byte{5, 2, 0, 0, 0, 2, 0, 1})
	if err == nil || !strings.Contains(err.Error(), "invalid principal") {
		t.Fatalf("expected invalid principal error, got %v", err)
	}
	assert.Empty(t, kt.Entries)
}

func TestUnmarshalRejectsInvalidComponentCount(t *testing.T) {
	for name, test := range map[string]struct {
		version uint8
		count   int16
		endian  binary.ByteOrder
	}{
		"v2 zero":       {version: 2, count: 0, endian: binary.BigEndian},
		"v2 negative":   {version: 2, count: -1, endian: binary.BigEndian},
		"v1 realm only": {version: 1, count: 1, endian: binary.NativeEndian},
	} {
		t.Run(name, func(t *testing.T) {
			b := []byte{5, test.version, 0, 0, 0, 2, 0, 0}
			test.endian.PutUint32(b[2:6], 2)
			putKeytabTestInt16(t, b[6:8], test.endian, test.count)
			err := New().Unmarshal(b)
			if err == nil || !strings.Contains(err.Error(), "component count") {
				t.Fatalf("expected component count error, got %v", err)
			}
		})
	}
}

func TestUnmarshalHoles(t *testing.T) {
	for name, fixture := range map[string]string{
		"middle": testdata.KEYTAB_KADMIN_KTREMOVE_HOLES,
		"eof":    testdata.KEYTAB_KADMIN_KTREMOVE_HOLE_AT_EOF,
	} {
		t.Run(name, func(t *testing.T) {
			b, err := hex.DecodeString(fixture)
			if err != nil {
				t.Fatal(err)
			}
			kt := New()
			if err := kt.Unmarshal(b); err != nil {
				t.Fatal(err)
			}
			assert.Len(t, kt.Entries, 5)
		})
	}
}

func TestUnmarshalZeroLengthRecordIsEOF(t *testing.T) {
	first, err := hex.DecodeString(testdata.KEYTAB_KTUTIL_KVNO_300)
	if err != nil {
		t.Fatal(err)
	}
	second, err := hex.DecodeString(testdata.KEYTAB_AD_HOST_SALT)
	if err != nil {
		t.Fatal(err)
	}
	b := append(append(first, 0, 0, 0, 0), second[2:]...)
	kt := New()
	if err := kt.Unmarshal(b); err != nil {
		t.Fatal(err)
	}
	assert.Len(t, kt.Entries, 1)
}

func TestUnmarshalEmptyKeytab(t *testing.T) {
	kt := New()
	if err := kt.Unmarshal([]byte{5, 2}); err != nil {
		t.Fatal(err)
	}
	assert.Empty(t, kt.Entries)
}

func TestErrorsDoNotContainKeyMaterial(t *testing.T) {
	b, err := hex.DecodeString(testdata.KEYTAB_KTUTIL_KVNO_300)
	if err != nil {
		t.Fatal(err)
	}
	keyMaterial := b[len(b)-36 : len(b)-4]
	binary.BigEndian.PutUint32(b[2:6], mustKeytabUint32(t, "record length", len(b)))
	err = New().Unmarshal(b)
	require.Error(t, err, "expected malformed record error")
	assert.False(t, strings.Contains(err.Error(), string(keyMaterial)), "error leaks raw key material")
	assert.False(t, strings.Contains(err.Error(), hex.EncodeToString(keyMaterial)), "error leaks hex key material")
}

func FuzzUnmarshal(f *testing.F) {
	for _, fixture := range []string{
		testdata.KEYTAB_KTUTIL_ALL_ETYPES,
		testdata.KEYTAB_KTUTIL_KVNO_300,
		testdata.KEYTAB_KTUTIL_MULTI_KVNO_UNORDERED,
		testdata.KEYTAB_KTUTIL_MULTI_PRINCIPAL,
		testdata.KEYTAB_KADMIN_KTREMOVE_HOLES,
		testdata.KEYTAB_KADMIN_KTREMOVE_HOLE_AT_EOF,
		testdata.KEYTAB_V1_LITTLE_ENDIAN,
		testdata.KEYTAB_V1_BIG_ENDIAN,
		testdata.KEYTAB_AD_HOST_SALT,
		testdata.KEYTAB_ENTERPRISE_PRINCIPAL,
		testdata.KEYTAB_NO_KVNO32_TRAILER,
	} {
		b, err := hex.DecodeString(fixture)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(b)
	}

	f.Fuzz(func(t *testing.T, b []byte) {
		kt := New()
		if err := kt.Unmarshal(b); err != nil {
			return
		}
		marshaled, err := kt.Marshal()
		if err != nil {
			t.Fatalf("could not marshal accepted keytab: %v", err)
		}
		roundTripped := New()
		if err := roundTripped.Unmarshal(marshaled); err != nil {
			t.Fatalf("could not reparse marshaled keytab: %v", err)
		}
		if len(kt.Entries) != len(roundTripped.Entries) {
			t.Fatalf("entry count changed from %d to %d", len(kt.Entries), len(roundTripped.Entries))
		}
		if kt.version != roundTripped.version {
			t.Fatal("keytab version changed after round trip")
		}
		for i := range kt.Entries {
			before := kt.Entries[i]
			after := roundTripped.Entries[i]
			before.kvno32Present = false
			after.kvno32Present = false
			if !reflect.DeepEqual(before, after) {
				t.Fatalf("entry %d changed after round trip", i)
			}
		}
	})
}

func TestLoad(t *testing.T) {
	t.Parallel()
	f := "internal/test/testdata/testuser1.testtab"
	cwd, _ := os.Getwd()
	dir := os.Getenv("TRAVIS_BUILD_DIR")
	if dir != "" {
		f = dir + "/" + f
	} else if filepath.Base(cwd) == "keytab" {
		f = "../" + f
	}
	kt, err := Load(f)
	require.NoError(t, err, "could not load keytab")
	assert.Equal(t, uint8(2), kt.version, "keytab version not as expected")
	assert.Equal(t, 12, len(kt.Entries), "keytab entry count not as expected: %+v", *kt)
	for _, e := range kt.Entries {
		assert.Equal(t, testRealm, e.Principal.Realm, "principal realm not as expected")
		assert.Equal(t, int32(1), e.Principal.NameType, "name type not as expected")
		if assert.Len(t, e.Principal.Components, 1, "number of components not as expected") {
			assert.Equal(t, testUser, e.Principal.Components[0], "principal component not as expected")
		}
		assert.False(t, e.Timestamp.IsZero(), "entry timestamp incorrect")
		assert.NotZero(t, e.KVNO, "entry kvno not as expected")
	}
}

// This test provides inputs to readBytes that previously
// caused a panic.
func TestReadBytes(t *testing.T) {
	p := 0

	if _, err := readBytes(nil, &p, 1); err == nil {
		t.Fatal("err should be populated because s was given that exceeds array length")
	}
	if _, err := readBytes(nil, &p, -1); err == nil {
		t.Fatal("err should be given because negative s was given")
	}
}

func TestUnmarshalPotentialPanics(t *testing.T) {
	kt := New()

	// Test a good keytab with bad bytes to unmarshal. These should
	// return errors, but not panic.
	if err := kt.Unmarshal(nil); err == nil {
		t.Fatal("should have errored, input is absent")
	}
	if err := kt.Unmarshal([]byte{}); err == nil {
		t.Fatal("should have errored, input is empty")
	}
	// Incorrect first byte.
	if err := kt.Unmarshal([]byte{4}); err == nil {
		t.Fatal("should have errored, input isn't long enough")
	}
	// First byte, but no further content.
	if err := kt.Unmarshal([]byte{5}); err == nil {
		t.Fatal("should have errored, input isn't long enough")
	}
}

// cxf testing stuff
func TestBadKeytabs(_ *testing.T) {
	badPayloads := make([]string, 3, 6)
	badPayloads = append(badPayloads, "BQIwMDAwMDA=")
	badPayloads = append(badPayloads, "BQIAAAAwAAEACjAwMDAwMDAwMDAAIDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAw")
	badPayloads = append(badPayloads, "BQKAAAAA")
	for _, v := range badPayloads {
		decodedKt, _ := base64.StdEncoding.DecodeString(v)
		parsedKt := new(Keytab)
		_ = parsedKt.Unmarshal(decodedKt)

	}
}

func TestKeytabEntriesUser(t *testing.T) {
	// Load known-good keytab generated with ktutil
	const ktutilb64 = "BQIAAABGAAEAC0VYQU1QTEUuT1JHAAR1c2VyAAAAAV5ePQAfABIAIG6I6ys5Me8XyS54Ck7kIfFBH/WxBOP3W1DdE/ntBPnG" +
		"AAAAHwAAADYAAQALRVhBTVBMRS5PUkcABHVzZXIAAAABXl49AB8AEQAQm7fVug9VRBJVhEGjHyN3EgAAAB8AAAA2AAEAC0VYQU1Q" +
		"TEUuT1JHAAR1c2VyAAAAAV5ePQAfABcAEBENDFHhRNNvt+T54BL7uIgAAAAf"
	ktutilbytes, err := base64.StdEncoding.DecodeString(ktutilb64)
	if err != nil {
		t.Errorf("Could not parse b64 ktutil keytab: %s", err)
	}
	ktutil := new(Keytab)
	err = ktutil.Unmarshal(ktutilbytes)
	if err != nil {
		t.Fatalf("Could not load ktutil-generated keytab: %s", err)
	}

	// Generate the same keytab with gokrb5
	ts := ktutil.Entries[0].Timestamp
	encTypes := []int32{
		etypeid.AES256_CTS_HMAC_SHA1_96,
		etypeid.AES128_CTS_HMAC_SHA1_96,
		etypeid.RC4_HMAC,
	}

	kt := New()
	for _, et := range encTypes {
		err = kt.AddEntry(exampleUser, exampleRealm, []byte("hello123"), ts, 31, et)
		if err != nil {
			t.Errorf("Error adding entry to keytab: %s", err)
		}
	}
	generated, err := kt.Marshal()
	if err != nil {
		t.Errorf("Error marshalling generated keytab: %s", err)
	}

	// Compare content
	assert.Equal(t, generated, ktutilbytes, "Service keytab doesn't match ktutil keytab")
}

func TestKeytabEntriesService(t *testing.T) {
	// Load known-good keytab generated with ktutil
	const ktutilb64 = "BQIAAABXAAIAC0VYQU1QTEUuT1JHAARIVFRQAA93d3cuZXhhbXBsZS5vcmcAAAABXl49ggoAEgAgOCSpM5CdiZQn1+rUtLtt" +
		"6sTrg5Saw1DXJMai7vDWJ0QAAAAKAAAARwACAAtFWEFNUExFLk9SRwAESFRUUAAPd3d3LmV4YW1wbGUub3JnAAAAAV5ePYIKABEA" +
		"EDpczoDyER1jscz0RWkThCMAAAAKAAAARwACAAtFWEFNUExFLk9SRwAESFRUUAAPd3d3LmV4YW1wbGUub3JnAAAAAV5ePYIKABcA" +
		"ELP27YfH0Th5rD+GtJkQmXQAAAAK"
	ktutilbytes, err := base64.StdEncoding.DecodeString(ktutilb64)
	if err != nil {
		t.Errorf("Could not parse b64 ktutil keytab: %s", err)
	}
	ktutil := new(Keytab)
	err = ktutil.Unmarshal(ktutilbytes)
	if err != nil {
		t.Errorf("Could not load ktutil-generated keytab: %s", err)
	}

	// Generate the same keytab with gokrb5
	ts := ktutil.Entries[0].Timestamp
	encTypes := []int32{
		etypeid.AES256_CTS_HMAC_SHA1_96,
		etypeid.AES128_CTS_HMAC_SHA1_96,
		etypeid.RC4_HMAC,
	}

	kt := New()
	for _, et := range encTypes {
		err = kt.AddEntry("HTTP/www.example.org", exampleRealm, []byte("hello456"), ts, 10, et)
		if err != nil {
			t.Errorf("Error adding entry to keytab: %s", err)
		}
	}
	generated, err := kt.Marshal()
	if err != nil {
		t.Errorf("Error marshalling generated keytab: %s", err)
	}

	// Compare content
	assert.Equal(t, generated, ktutilbytes, "Service keytab doesn't match ktutil keytab")
}

func TestKeytab_GetEncryptionKey(t *testing.T) {
	princ := "HTTP/princ.test.gokrb5"
	realm := testRealm

	kt := New()
	if err := kt.AddEntry(princ, realm, []byte("abcdefg"), time.Unix(100, 0), 1, 18); err != nil {
		t.Fatal(err)
	}
	if err := kt.AddEntry(princ, realm, []byte("abcdefg"), time.Unix(200, 0), 2, 18); err != nil {
		t.Fatal(err)
	}
	if err := kt.AddEntry(princ, realm, []byte("abcdefg"), time.Unix(300, 0), 3, 18); err != nil {
		t.Fatal(err)
	}
	if err := kt.AddEntry(princ, realm, []byte("abcdefg"), time.Unix(400, 0), 4, 18); err != nil {
		t.Fatal(err)
	}
	if err := kt.AddEntry(princ, realm, []byte("abcdefg"), time.Unix(350, 0), 5, 18); err != nil {
		t.Fatal(err)
	}
	if err := kt.AddEntry("HTTP/other.test.gokrb5", realm, []byte("abcdefg"), time.Unix(500, 0), 5, 18); err != nil {
		t.Fatal(err)
	}

	pn := types.NewPrincipalName(nametype.KRB_NT_PRINCIPAL, princ)

	_, kvno, err := kt.GetEncryptionKey(pn, realm, 0, 18)
	if err != nil {
		t.Error(err)
	}
	assert.Equal(t, 5, kvno)
	_, kvno, err = kt.GetEncryptionKey(pn, realm, 3, 18)
	if err != nil {
		t.Error(err)
	}
	assert.Equal(t, 3, kvno)
}

func TestGetEntryMITSemantics(t *testing.T) {
	p := Principal{
		Realm:      exampleRealm,
		Components: []string{"HTTP", "host.example.org"},
		NameType:   nametype.KRB_NT_SRV_HST,
	}
	otherType := p
	otherType.NameType = nametype.KRB_NT_PRINCIPAL
	otherRealm := Principal{Realm: "OTHER.ORG", Components: p.Components, NameType: 0}
	entryAt := func(principal Principal, ts int64, kvno uint32, key types.EncryptionKey) Entry {
		return Entry{
			Principal:     principal,
			Timestamp:     time.Unix(ts, 0),
			KVNO:          kvno,
			Key:           key,
			kvno32Present: false,
		}
	}
	kt := New()
	kt.Entries = []Entry{
		entryAt(otherType, 400, 4, types.EncryptionKey{KeyType: 17, KeyValue: []byte{4}}),
		entryAt(otherType, 300, 5, types.EncryptionKey{KeyType: 18, KeyValue: []byte{5}}),
		entryAt(p, 500, 5, types.EncryptionKey{KeyType: 18, KeyValue: []byte{6}}),
		entryAt(otherRealm, 600, 6, types.EncryptionKey{KeyType: 18, KeyValue: []byte{7}}),
	}

	entry, err := kt.GetEntry(p, 0, 18)
	if err != nil {
		t.Fatal(err)
	}
	assert.Equal(t, uint32(5), entry.KVNO, "highest KVNO should win over timestamp")
	assert.Equal(t, []byte{6}, entry.Key.KeyValue, "newest timestamp should break a KVNO tie")

	entry, err = kt.GetEntry(p, 4, 17)
	if err != nil {
		t.Fatal(err)
	}
	assert.Equal(t, otherType.NameType, entry.Principal.NameType, "principal name type should be ignored")

	entry, err = kt.GetEntry(p, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	assert.Equal(t, uint32(5), entry.KVNO, "etype zero should match any enctype")

	anyRealm := p
	anyRealm.Realm = ""
	entry, err = kt.GetEntry(anyRealm, 0, 18)
	if err != nil {
		t.Fatal(err)
	}
	assert.Equal(t, "OTHER.ORG", entry.Principal.Realm)
	assert.Equal(t, uint32(6), entry.KVNO)
}

func TestGetEntryKVNO8Fallback(t *testing.T) {
	b, err := hex.DecodeString(testdata.KEYTAB_NO_KVNO32_TRAILER)
	if err != nil {
		t.Fatal(err)
	}
	kt := New()
	if ierr := kt.Unmarshal(b); ierr != nil {
		t.Fatal(ierr)
	}
	p := kt.Entries[0].Principal

	entry, err := kt.GetEntry(p, 300, 18)
	if err != nil {
		t.Fatal(err)
	}
	assert.Equal(t, uint32(44), entry.KVNO)

	kt.Entries[0].kvno32Present = true
	entry, err = kt.GetEntry(p, 300, 18)
	if err != nil {
		t.Fatal(err)
	}
	assert.Equal(t, uint32(44), entry.KVNO,
		"MIT applies low-byte fallback to the parsed KVNO regardless of trailer presence")

	kt.Entries = append(kt.Entries, Entry{
		Principal:     p,
		Timestamp:     time.Unix(1, 0),
		KVNO:          300,
		Key:           types.EncryptionKey{KeyType: 18, KeyValue: []byte{1}},
		kvno32Present: true,
	})
	entry, err = kt.GetEntry(p, 300, 18)
	if err != nil {
		t.Fatal(err)
	}
	assert.Equal(t, uint32(300), entry.KVNO, "exact KVNO should take precedence over fallback")
}

func TestGetEntryErrors(t *testing.T) {
	p := Principal{Realm: exampleRealm, Components: []string{exampleUser}, NameType: 0}
	kt := New()
	kt.Entries = []Entry{{
		Principal:     p,
		Timestamp:     time.Time{},
		KVNO:          1,
		Key:           types.EncryptionKey{KeyType: 18, KeyValue: []byte{1}},
		kvno32Present: false,
	}}

	_, err := kt.GetEntry(Principal{Realm: p.Realm, Components: []string{"missing"}, NameType: 0}, 0, 18)
	assert.ErrorIs(t, err, ErrNotFound)
	assert.False(t, errors.Is(err, ErrKVNONotFound))

	_, err = kt.GetEntry(p, 2, 18)
	assert.ErrorIs(t, err, ErrKVNONotFound)

	_, err = kt.GetEntry(p, 0, 17)
	assert.ErrorIs(t, err, ErrNotFound)
}

func TestAddEntryHighKVNO(t *testing.T) {
	kt := New()
	require.NoError(t, kt.AddEntry(
		exampleUser,
		exampleRealm,
		[]byte("password"),
		time.Unix(1700000000, 0),
		300,
		etypeid.AES128_CTS_HMAC_SHA1_96,
	))
	b, err := kt.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	reparsed := New()
	if err := reparsed.Unmarshal(b); err != nil {
		t.Fatal(err)
	}
	assert.Equal(t, uint32(300), reparsed.Entries[0].KVNO)
	kvno8Offset := 6 + 2 + 2 + len(kt.Entries[0].Principal.Realm) + 4 + 4
	for _, component := range kt.Entries[0].Principal.Components {
		kvno8Offset += 2 + len(component)
	}
	assert.Equal(t, byte(44), b[kvno8Offset], "the 8-bit field should contain the low KVNO byte")
	assert.Contains(t, reparsed.Entries[0].String(), " 300 ")
}

func TestPrincipalParseAndString(t *testing.T) {
	tests := map[string]struct {
		expected Principal
		output   string
	}{
		`HTTP/host.example.org@EXAMPLE.ORG`: {
			expected: Principal{
				Realm:      exampleRealm,
				Components: []string{"HTTP", "host.example.org"},
				NameType:   nametype.KRB_NT_PRINCIPAL,
			},
			output: `HTTP/host.example.org@EXAMPLE.ORG`,
		},
		`svc\/name/host\@name@REALM\/NAME`: {
			expected: Principal{
				Realm:      "REALM/NAME",
				Components: []string{"svc/name", "host@name"},
				NameType:   nametype.KRB_NT_PRINCIPAL,
			},
			output: `svc\/name/host\@name@REALM\/NAME`,
		},
		`user@corp.example@EXAMPLE.ORG`: {
			expected: Principal{
				Realm:      exampleRealm,
				Components: []string{"user@corp.example"},
				NameType:   nametype.KRB_NT_ENTERPRISE,
			},
			output: `user\@corp.example@EXAMPLE.ORG`,
		},
		"line\\n/tab\\t/back\\b/nul\\0@REALM": {
			expected: Principal{
				Realm:      "REALM",
				Components: []string{"line\n", "tab\t", "back\b", "nul\x00"},
				NameType:   nametype.KRB_NT_PRINCIPAL,
			},
			output: "line\\n/tab\\t/back\\b/nul\\0@REALM",
		},
	}
	for input, test := range tests {
		t.Run(input, func(t *testing.T) {
			parsed, err := ParsePrincipal(input)
			if err != nil {
				t.Fatal(err)
			}
			assert.Equal(t, test.expected, parsed)
			assert.Equal(t, test.output, parsed.String())
		})
	}

	for _, input := range []string{"", "/host@REALM", "user@", `user\`, "user@ONE@TWO@THREE", "user@REALM/EXTRA"} {
		t.Run("invalid "+input, func(t *testing.T) {
			_, err := ParsePrincipal(input)
			assert.Error(t, err)
		})
	}
}

func TestVersionAndPrincipals(t *testing.T) {
	p1 := Principal{Realm: exampleRealm, Components: []string{"one"}, NameType: 1}
	p1OtherType := p1
	p1OtherType.NameType = 10
	p2 := Principal{Realm: exampleRealm, Components: []string{"two"}, NameType: 1}
	kt := New()
	for _, principal := range []Principal{p1, p1OtherType, p2} {
		var entry Entry
		entry.Principal = principal
		kt.Entries = append(kt.Entries, entry)
	}

	assert.Equal(t, uint8(2), kt.Version())
	principals := kt.Principals()
	assert.Equal(t, []Principal{p1, p2}, principals)
	principals[0].Components[0] = "changed"
	assert.Equal(t, "one", kt.Entries[0].Principal.Components[0], "Principals should return defensive component copies")
}

func TestETypesForPrincipal(t *testing.T) {
	kt := New()
	p := Principal{Realm: exampleRealm, Components: []string{exampleUser}, NameType: nametype.KRB_NT_PRINCIPAL}
	other := Principal{Realm: "OTHER.ORG", Components: []string{exampleUser}, NameType: nametype.KRB_NT_PRINCIPAL}
	assert.NoError(t, kt.AddKey(p, 1, types.EncryptionKey{KeyType: 17, KeyValue: make([]byte, 16)}, time.Now()))
	assert.NoError(t, kt.AddKey(p, 2, types.EncryptionKey{KeyType: 18, KeyValue: make([]byte, 32)}, time.Now()))
	assert.NoError(t, kt.AddKey(p, 3, types.EncryptionKey{KeyType: 17, KeyValue: make([]byte, 16)}, time.Now()))
	assert.NoError(t, kt.AddKey(other, 1, types.EncryptionKey{KeyType: 18, KeyValue: make([]byte, 32)}, time.Now()))
	assert.Equal(t, []int32{17, 18}, kt.ETypesForPrincipal(p))
}

func TestAddKeyAndEntryWithSalt(t *testing.T) {
	p := Principal{Realm: testRealm, Components: []string{"host", "host.test.gokrb5"}, NameType: nametype.KRB_NT_SRV_HST}
	key, err := hex.DecodeString("07b6b34bb7a9a1ed7cd964f21c09f7afcf77757dddd29e8e5ab4de2f2a8ea92e")
	if err != nil {
		t.Fatal(err)
	}
	kt := New()
	if ierr := kt.AddKey(p, 1, types.EncryptionKey{KeyType: 18, KeyValue: key}, time.Unix(1700000000, 0)); ierr != nil {
		t.Fatal(ierr)
	}
	p.Components[0] = "changed"
	key[0] = 0
	assert.Equal(t, "host", kt.Entries[0].Principal.Components[0])
	assert.Equal(t, byte(0x07), kt.Entries[0].Key.KeyValue[0])

	derived := New()
	err = derived.AddEntryWithSalt(
		"host/host.test.gokrb5",
		testRealm,
		[]byte("passwordvalue"),
		"TEST.GOKRB5hosthost.test.gokrb5",
		"",
		time.Unix(1700000000, 0),
		1,
		18,
	)
	if err != nil {
		t.Fatal(err)
	}
	etype, err := crypto.GetEtype(18)
	if err != nil {
		t.Fatal(err)
	}
	expected, err := etype.StringToKey([]byte("passwordvalue"), "TEST.GOKRB5hosthost.test.gokrb5", "00001000")
	if err != nil {
		t.Fatal(err)
	}
	assert.Equal(t, expected, derived.Entries[0].Key.KeyValue)
	assert.Equal(t, kt.Entries[0].Key.KeyValue, derived.Entries[0].Key.KeyValue,
		"explicit salt derivation should match the MIT fixture")
	marshaled, err := derived.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	fixture, err := hex.DecodeString(testdata.KEYTAB_AD_HOST_SALT)
	if err != nil {
		t.Fatal(err)
	}
	assert.Equal(t, fixture, marshaled)

	assertAddKeyValidation(t, kt, p)
	assert.Error(t, derived.AddEntryWithSalt(exampleUser, exampleRealm, []byte("password"), "salt", "invalid", time.Time{}, 1, 18))
}

func assertAddKeyValidation(t *testing.T, kt *Keytab, p Principal) {
	t.Helper()
	var emptyPrincipal Principal
	assert.Error(t, kt.AddKey(
		emptyPrincipal,
		1,
		types.EncryptionKey{KeyType: 18, KeyValue: make([]byte, 32)},
		time.Time{},
	))
	emptyComponent := Principal{Realm: exampleRealm, Components: []string{""}, NameType: 0}
	assert.Error(t, kt.AddKey(
		emptyComponent,
		1,
		types.EncryptionKey{KeyType: 18, KeyValue: make([]byte, 32)},
		time.Time{},
	))
	assert.Error(t, kt.AddKey(p, 1, types.EncryptionKey{KeyType: 999, KeyValue: make([]byte, 32)}, time.Time{}))
	assert.Error(t, kt.AddKey(p, 1, types.EncryptionKey{KeyType: 18, KeyValue: make([]byte, 16)}, time.Time{}))
	assert.NoError(t, kt.AddKey(p, 1, types.EncryptionKey{KeyType: 20, KeyValue: make([]byte, 32)}, time.Time{}))
	assert.Error(t, kt.AddKey(p, 1, types.EncryptionKey{KeyType: 20, KeyValue: make([]byte, 24)}, time.Time{}))
}

func TestRemoveAndMerge(t *testing.T) {
	p := Principal{Realm: exampleRealm, Components: []string{exampleUser}, NameType: nametype.KRB_NT_PRINCIPAL}
	other := Principal{Realm: exampleRealm, Components: []string{"other"}, NameType: nametype.KRB_NT_PRINCIPAL}
	entry := func(principal Principal, kvno uint32, etype int32, value byte) Entry {
		return Entry{
			Principal:     principal,
			Timestamp:     time.Time{},
			KVNO:          kvno,
			Key:           types.EncryptionKey{KeyType: etype, KeyValue: []byte{value}},
			kvno32Present: false,
		}
	}

	kt := New()
	kt.Entries = []Entry{
		entry(p, 1, 17, 1),
		entry(p, 1, 18, 2),
		entry(p, 2, 17, 3),
		entry(p, 3, 17, 4),
		entry(other, 1, 17, 5),
	}
	assert.Equal(t, 1, kt.RemoveEntry(p, 1, 17))
	assert.Equal(t, 2, kt.RemoveOldKVNO(p, 1))
	assert.Equal(t, []Entry{entry(p, 3, 17, 4), entry(other, 1, 17, 5)}, kt.Entries)
	assert.Equal(t, 1, kt.RemovePrincipal(other))

	otherKT := New()
	pOtherType := p
	pOtherType.NameType = nametype.KRB_NT_ENTERPRISE
	otherKT.Entries = []Entry{entry(p, 3, 17, 4), entry(pOtherType, 3, 17, 4), entry(p, 4, 18, 6)}
	assert.Equal(t, 2, kt.Merge(otherKT))
	assert.Len(t, kt.Entries, 3)
	otherKT.Entries[2].Key.KeyValue[0] = 9
	assert.Equal(t, byte(6), kt.Entries[2].Key.KeyValue[0])
	assert.Equal(t, 3, kt.RemoveEntry(p, 0, 0), "zero kvno and enctype should remove every matching entry")
	assert.Empty(t, kt.Entries)
}
