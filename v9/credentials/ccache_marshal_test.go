package credentials

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"

	"github.com/otuschhoff/gokrb5/v9/config"
	"github.com/otuschhoff/gokrb5/v9/iana/nametype"
	"github.com/otuschhoff/gokrb5/v9/internal/test/testdata"
	"github.com/otuschhoff/gokrb5/v9/types"
)

const (
	phase4CCacheRealm = "EXAMPLE.ORG"
	phase4CCacheUser  = "user"
)

func ccacheFixtures() map[string]string {
	return map[string]string{
		"v4 password":       testdata.CCACHE_V4_KINIT_PASSWORD,
		"v4 service ticket": testdata.CCACHE_V4_WITH_SERVICE_TICKET,
		"v3":                testdata.CCACHE_V3,
	}
}

func TestCCacheReadHelpersBoundsAndValues(t *testing.T) {
	data := []byte{0x7f, 0x12, 0x34, 0xff, 0xff, 0xff, 0xfe}
	position := 0
	if value, err := readUint8(data, &position); err != nil || value != 0x7f {
		t.Fatalf("readUint8 = %#x, %v", value, err)
	}
	if value, err := readUint16(data, &position, binary.BigEndian); err != nil || value != 0x1234 {
		t.Fatalf("readUint16 = %#x, %v", value, err)
	}
	if value, err := readInt32(data, &position, binary.BigEndian); err != nil || value != -2 {
		t.Fatalf("readInt32 = %d, %v", value, err)
	}
	if position != len(data) {
		t.Fatalf("offset after readInt32 = %d, want %d", position, len(data))
	}
	if _, err := readUint8(data, &position); err == nil {
		t.Fatal("readUint8 accepted EOF")
	}
	checkCCacheInvalidReadBounds(t, data)
	checkCCacheTruncatedReadFields(t)
}

func TestCCacheReadInt32LittleEndian(t *testing.T) {
	t.Parallel()

	data := []byte{0x00, 0x00, 0x00, 0x80}
	position := 0
	value, err := readInt32(data, &position, binary.LittleEndian)
	if err != nil || value != math.MinInt32 {
		t.Fatalf("readInt32 = %d, %v; want MinInt32", value, err)
	}

	position = 1
	_, err = readInt32(data, &position, binary.LittleEndian)
	if !errors.Is(err, io.ErrUnexpectedEOF) || position != 1 {
		t.Fatalf("short read: offset = %d, error = %v; want unchanged offset and unexpected EOF", position, err)
	}
}

func TestCCacheReadDataCursor(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		name string
		data []byte
		pos  int
		err  string
	}{
		{name: "short length", data: []byte{0}, pos: 0, err: "invalid data length"},
		{name: "negative length", data: []byte{0xff, 0xff, 0xff, 0xff}, pos: 4, err: "invalid data length"},
		{name: "short payload", data: []byte{0, 0, 0, 2, 1}, pos: 4, err: io.ErrUnexpectedEOF.Error()},
		{name: "empty payload", data: []byte{0, 0, 0, 0}, pos: 4, err: ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			pos := 0
			got, err := readData(tt.data, &pos, binary.BigEndian)
			assert.Nil(t, got)
			assert.Equal(t, tt.pos, pos)
			if tt.err == "" {
				assert.NoError(t, err)
			} else {
				assert.EqualError(t, err, tt.err)
			}
		})
	}
}

func checkCCacheInvalidReadBounds(t *testing.T, data []byte) {
	t.Helper()
	for _, invalid := range []int{-1, len(data)} {
		position := invalid
		if _, err := readUint16(data, &position, binary.BigEndian); err == nil {
			t.Fatalf("readUint16 accepted position %d", invalid)
		}
		position = invalid
		if _, err := readInt32(data, &position, binary.BigEndian); err == nil {
			t.Fatalf("readInt32 accepted position %d", invalid)
		}
		position = invalid
		if _, err := readBytes(data, &position, 1); err == nil {
			t.Fatalf("readBytes accepted position %d", invalid)
		}
	}
	position := 0
	if _, err := readBytes(data, &position, -1); err == nil {
		t.Fatal("readBytes accepted a negative size")
	}
	position = 0
	if _, err := readBytes(data, &position, len(data)+1); err == nil {
		t.Fatal("readBytes accepted an oversized field")
	}
}

func checkCCacheTruncatedReadFields(t *testing.T) {
	t.Helper()
	for name, read := range map[string]func([]byte, *int) error{
		"data header": func(value []byte, offset *int) error {
			_, err := readData(value, offset, binary.BigEndian)
			return err
		},
		"address type": func(value []byte, offset *int) error {
			_, err := readAddress(value, offset, binary.BigEndian)
			return err
		},
		"authdata type": func(value []byte, offset *int) error {
			_, err := readAuthDataEntry(value, offset, binary.BigEndian)
			return err
		},
		"timestamp": func(value []byte, offset *int) error {
			_, err := readTimestamp(value, offset, binary.BigEndian)
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			offset := 0
			if err := read([]byte{0}, &offset); err == nil {
				t.Fatal("truncated value was accepted")
			}
		})
	}
	position := 0
	if _, err := readData([]byte{0xff, 0xff, 0xff, 0xff}, &position, binary.BigEndian); err == nil {
		t.Fatal("negative data length was accepted")
	}
}

func TestCCacheMarshalByteExactFixtures(t *testing.T) {
	for name, encoded := range ccacheFixtures() {
		t.Run(name, func(t *testing.T) {
			data, err := hex.DecodeString(encoded)
			if err != nil {
				t.Fatal(err)
			}
			cache := new(CCache)
			if ierr := cache.Unmarshal(data); ierr != nil {
				t.Fatal(ierr)
			}
			// The cache owns both decoded principal strings and retained binary fields.
			want := bytes.Clone(data)
			clear(data)
			marshaled, err := cache.Marshal()
			if err != nil {
				t.Fatal(err)
			}
			assert.Equal(t, want, marshaled)
		})
	}
}

func TestCCacheUnmarshalTruncatedInputsReturnError(t *testing.T) {
	data, err := hex.DecodeString(testdata.CCACHE_TEST)
	if err != nil {
		t.Fatal(err)
	}
	lengths := make([]int, 0, 53)
	for length := range 52 {
		lengths = append(lengths, length)
	}
	lengths = append(lengths, len(data)-1)
	for _, length := range lengths {
		cache := new(CCache)
		if err := cache.Unmarshal(data[:length]); err == nil {
			t.Fatalf("expected error for input length %d", length)
		}
	}
}

func TestCCacheUnmarshalResetsState(t *testing.T) {
	data, err := hex.DecodeString(testdata.CCACHE_TEST)
	if err != nil {
		t.Fatal(err)
	}
	cache := new(CCache)
	if err := cache.Unmarshal(data); err != nil {
		t.Fatal(err)
	}
	want := len(cache.Credentials)
	if err := cache.Unmarshal(data); err != nil {
		t.Fatal(err)
	}
	assert.Len(t, cache.Credentials, want)
}

func TestCCacheUnknownHeaderTagPreserved(t *testing.T) {
	v3, err := hex.DecodeString(testdata.CCACHE_V3)
	if err != nil {
		t.Fatal(err)
	}
	data := make([]byte, 0, 11+len(v3)-2)
	data = append(data, 5, 4, 0, 7, 0, 99, 0, 3, 'a', 'b', 'c')
	data = append(data, v3[2:]...)
	cache := new(CCache)
	if ierr := cache.Unmarshal(data); ierr != nil {
		t.Fatal(ierr)
	}
	if assert.Len(t, cache.Header.fields, 1) {
		assert.Equal(t, uint16(99), cache.Header.fields[0].tag)
		assert.Equal(t, []byte("abc"), cache.Header.fields[0].value)
	}
	marshaled, err := cache.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	assert.Equal(t, data, marshaled)
}

func TestCCacheCapturedConfigEntry(t *testing.T) {
	data, err := hex.DecodeString(testdata.CCACHE_TEST)
	if err != nil {
		t.Fatal(err)
	}
	cache := new(CCache)
	if err := cache.Unmarshal(data); err != nil {
		t.Fatal(err)
	}
	value, found := cache.GetConfig("fast_avail", "krbtgt/TEST.GOKRB5@TEST.GOKRB5")
	assert.True(t, found)
	assert.Equal(t, "yes", value)
	_, found = cache.GetConfig("fast_avail", "")
	assert.False(t, found)
	for _, key := range []string{"pa_type", "refresh_time", "start_realm"} {
		_, found = cache.GetConfig(key, "")
		assert.False(t, found, "unexpected global %s entry", key)
		_, found = cache.GetConfig(key, "krbtgt/TEST.GOKRB5@TEST.GOKRB5")
		assert.False(t, found, "unexpected TGT-associated %s entry", key)
	}
	assert.Len(t, cache.GetEntries(), 2)
}

func TestCCacheCapturedKinitPasswordHasNoConfigEntries(t *testing.T) {
	data, err := hex.DecodeString(testdata.CCACHE_V4_KINIT_PASSWORD)
	if err != nil {
		t.Fatal(err)
	}
	cache := new(CCache)
	if err := cache.Unmarshal(data); err != nil {
		t.Fatal(err)
	}
	assert.Len(t, cache.GetEntries(), 1)
	assert.Len(t, cache.Credentials, 1)
}

func TestCCacheConfigEntriesAndOffset(t *testing.T) {
	client := types.PrincipalName{NameType: nametype.KRB_NT_PRINCIPAL, NameString: []string{phase4CCacheUser}}
	cache := NewCCache(client, phase4CCacheRealm)
	cache.SetKDCTimeOffset(-1500*time.Millisecond - 25*time.Microsecond)
	offset, ok := cache.KDCTimeOffset()
	assert.True(t, ok)
	assert.Equal(t, -1500*time.Millisecond-25*time.Microsecond, offset)

	if err := cache.SetConfig("fast_avail", "", "yes"); err != nil {
		t.Fatal(err)
	}
	if err := cache.SetConfig("pa_type", "user@EXAMPLE.ORG", "2"); err != nil {
		t.Fatal(err)
	}
	if err := cache.SetConfig("fast_avail", "", "updated"); err != nil {
		t.Fatal(err)
	}
	value, found := cache.GetConfig("fast_avail", "")
	assert.True(t, found)
	assert.Equal(t, "updated", value)
	assert.Empty(t, cache.GetEntries())
	assert.Len(t, cache.Credentials, 2)
	assert.Error(t, cache.SetConfig("", "", "value"))

	data, err := cache.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	reparsed := new(CCache)
	if err := reparsed.Unmarshal(data); err != nil {
		t.Fatal(err)
	}
	assert.Equal(t, cache.DefaultPrincipal, reparsed.DefaultPrincipal)
	assert.Equal(t, cache.Credentials[0].Ticket, reparsed.Credentials[0].Ticket)
	assert.Equal(t, cache.Credentials[1].Ticket, reparsed.Credentials[1].Ticket)
	offset, ok = reparsed.KDCTimeOffset()
	assert.True(t, ok)
	assert.Equal(t, -1500*time.Millisecond-25*time.Microsecond, offset)
}

func TestCCacheCrossRealmTGTRecordsStartRealm(t *testing.T) {
	client := Principal{
		Realm:         "CLIENT.EXAMPLE",
		PrincipalName: types.NewPrincipalName(nametype.KRB_NT_PRINCIPAL, phase4CCacheUser),
	}
	cache := NewCCache(client.PrincipalName, client.Realm)
	tgt := new(Credential)
	tgt.Client = client
	tgt.Server = Principal{
		Realm:         client.Realm,
		PrincipalName: types.NewPrincipalName(nametype.KRB_NT_SRV_INST, "krbtgt/SOURCE.EXAMPLE"),
	}
	cache.AddCredential(tgt)

	value, found := cache.GetConfig("start_realm", "")
	assert.True(t, found)
	assert.Equal(t, "SOURCE.EXAMPLE", value)
	_, associated := cache.GetConfig("start_realm", "krbtgt/SOURCE.EXAMPLE@CLIENT.EXAMPLE")
	assert.False(t, associated)
	if assert.Len(t, cache.Credentials, 2) {
		assert.Equal(t, configRealm, cache.Credentials[0].Server.Realm, "MIT stores start_realm before the cross-realm TGT")
		assert.Equal(t, "CLIENT.EXAMPLE", cache.Credentials[1].Server.Realm)
	}
}

func TestCCacheSameRealmTGTOmitsStartRealm(t *testing.T) {
	client := Principal{
		Realm:         phase4CCacheRealm,
		PrincipalName: types.NewPrincipalName(nametype.KRB_NT_PRINCIPAL, phase4CCacheUser),
	}
	cache := NewCCache(client.PrincipalName, client.Realm)
	tgt := new(Credential)
	tgt.Client = client
	tgt.Server = phase4CCacheTGT()
	cache.AddCredential(tgt)

	_, found := cache.GetConfig("start_realm", "")
	assert.False(t, found)
}

func phase4CCacheTGT() Principal {
	return Principal{
		Realm:         phase4CCacheRealm,
		PrincipalName: types.NewPrincipalName(nametype.KRB_NT_SRV_INST, "krbtgt/"+phase4CCacheRealm),
	}
}

func TestCCacheV3WritesRepeatedEnctype(t *testing.T) {
	cache := NewCCache(types.PrincipalName{NameType: 1, NameString: []string{phase4CCacheUser}}, phase4CCacheRealm)
	cache.Version = 3
	cache.Credentials = []*Credential{{
		Client:       clonePrincipal(cache.DefaultPrincipal),
		Server:       phase4CCacheTGT(),
		Key:          types.EncryptionKey{KeyType: 18, KeyValue: make([]byte, 32)},
		AuthTime:     time.Unix(1, 0),
		StartTime:    time.Unix(2, 0),
		EndTime:      time.Unix(3, 0),
		RenewTill:    time.Unix(4, 0),
		IsSKey:       false,
		TicketFlags:  types.NewKrbFlags(),
		Addresses:    nil,
		AuthData:     nil,
		Ticket:       nil,
		SecondTicket: nil,
	}}
	data, err := cache.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	needle := []byte{0, 18, 0, 18, 0, 0, 0, 32}
	assert.True(t, bytes.Contains(data, needle))
	reparsed := new(CCache)
	if err := reparsed.Unmarshal(data); err != nil {
		t.Fatal(err)
	}
	assert.Equal(t, cache.Credentials[0].Key, reparsed.Credentials[0].Key)
	index := bytes.Index(data, needle)
	if index < 0 {
		t.Fatal("version 3 key header not found")
	}
	data[index+3]++
	assert.Error(t, reparsed.Unmarshal(data))
}

func TestCCacheMarshalWritesZeroTimeAsUnixEpoch(t *testing.T) {
	cache := NewCCache(types.NewPrincipalName(nametype.KRB_NT_PRINCIPAL, phase4CCacheUser), phase4CCacheRealm)
	cache.Credentials = []*Credential{{
		Client:       clonePrincipal(cache.DefaultPrincipal),
		Server:       phase4CCacheTGT(),
		Key:          types.EncryptionKey{KeyType: 18, KeyValue: make([]byte, 32)},
		AuthTime:     time.Time{},
		StartTime:    time.Time{},
		EndTime:      time.Unix(3, 0),
		RenewTill:    time.Time{},
		IsSKey:       false,
		TicketFlags:  types.NewKrbFlags(),
		Addresses:    nil,
		AuthData:     nil,
		Ticket:       nil,
		SecondTicket: nil,
	}}

	data, err := cache.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	reparsed := new(CCache)
	if err := reparsed.Unmarshal(data); err != nil {
		t.Fatal(err)
	}
	credential := reparsed.Credentials[0]
	assert.Equal(t, int64(0), credential.AuthTime.Unix())
	assert.Equal(t, int64(0), credential.StartTime.Unix())
	assert.Equal(t, int64(0), credential.RenewTill.Unix())
}

func TestCCacheAddressAndAuthDataRoundTrip(t *testing.T) {
	cache := NewCCache(types.NewPrincipalName(nametype.KRB_NT_PRINCIPAL, phase4CCacheUser), phase4CCacheRealm)
	credential := &Credential{
		Client: clonePrincipal(cache.DefaultPrincipal),
		Server: Principal{
			Realm:         phase4CCacheRealm,
			PrincipalName: types.NewPrincipalName(nametype.KRB_NT_SRV_HST, "host/server.example.org"),
		},
		Key:          types.EncryptionKey{KeyType: 18, KeyValue: bytes.Repeat([]byte{1}, 32)},
		AuthTime:     time.Unix(1, 0),
		StartTime:    time.Unix(2, 0),
		EndTime:      time.Unix(3, 0),
		RenewTill:    time.Unix(4, 0),
		IsSKey:       false,
		TicketFlags:  types.NewKrbFlags(),
		Addresses:    []types.HostAddress{{AddrType: 2, Address: []byte{127, 0, 0, 1}}},
		AuthData:     []types.AuthorizationDataEntry{{ADType: 1, ADData: []byte("authorization-data")}},
		Ticket:       []byte("ticket"),
		SecondTicket: []byte("second-ticket"),
	}
	cache.AddCredential(credential)

	encoded, err := cache.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	decoded := new(CCache)
	if err := decoded.Unmarshal(encoded); err != nil {
		t.Fatal(err)
	}
	if assert.Len(t, decoded.Credentials, 1) {
		assert.Equal(t, credential.Addresses, decoded.Credentials[0].Addresses)
		assert.Equal(t, credential.AuthData, decoded.Credentials[0].AuthData)
		assert.Equal(t, credential.Ticket, decoded.Credentials[0].Ticket)
		assert.Equal(t, credential.SecondTicket, decoded.Credentials[0].SecondTicket)
	}
}

func TestCCacheAddressAndAuthDataRejectMalformedLengths(t *testing.T) {
	tests := []struct {
		name string
		read func([]byte, *int, binary.ByteOrder) error
	}{
		{name: "address", read: func(data []byte, offset *int, order binary.ByteOrder) error {
			_, err := readAddress(data, offset, order)
			return err
		}},
		{name: "authorization data", read: func(data []byte, offset *int, order binary.ByteOrder) error {
			_, err := readAuthDataEntry(data, offset, order)
			return err
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			for _, data := range [][]byte{
				{0},
				{0, 1, 0, 0, 0, 2, 1},
				{0, 1, 0xff, 0xff, 0xff, 0xff},
			} {
				offset := 0
				if err := test.read(data, &offset, binary.BigEndian); err == nil {
					t.Fatalf("malformed field %x was accepted", data)
				}
			}
		})
	}
}

func TestCCacheMarshalRejectsInvalidState(t *testing.T) {
	client := types.PrincipalName{NameType: nametype.KRB_NT_UNKNOWN, NameString: []string{phase4CCacheUser}}
	cache := NewCCache(client, phase4CCacheRealm)
	cache.Version = 2
	_, err := cache.Marshal()
	assert.Error(t, err)
	cache.Version = 4
	cache.Credentials = append(cache.Credentials, nil)
	_, err = cache.Marshal()
	assert.Error(t, err)

	invalidHeader := NewCCache(client, phase4CCacheRealm)
	invalidHeader.Header.fields[0].value = []byte{1}
	_, err = invalidHeader.Marshal()
	assert.ErrorContains(t, err, "KDC offset")

	tests := map[string]func(*Credential){
		"negative enctype": func(credential *Credential) { credential.Key.KeyType = -1 },
		"large enctype":    func(credential *Credential) { credential.Key.KeyType = 1 << 16 },
		"early timestamp":  func(credential *Credential) { credential.AuthTime = time.Unix(-1<<31-1, 0) },
		"late timestamp":   func(credential *Credential) { credential.AuthTime = time.Unix(1<<31, 0) },
		"ticket flags":     func(credential *Credential) { credential.TicketFlags.Bytes = []byte{1} },
		"negative address": func(credential *Credential) {
			credential.Addresses = []types.HostAddress{{AddrType: -1, Address: nil}}
		},
		"large address": func(credential *Credential) {
			credential.Addresses = []types.HostAddress{{AddrType: 1 << 16, Address: nil}}
		},
		"negative authdata": func(credential *Credential) {
			credential.AuthData = []types.AuthorizationDataEntry{{ADType: -1, ADData: nil}}
		},
		"large authdata": func(credential *Credential) {
			credential.AuthData = []types.AuthorizationDataEntry{{ADType: 1 << 16, ADData: nil}}
		},
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			value := NewCCache(client, phase4CCacheRealm)
			credential := phase4MarshalTestCredential()
			mutate(credential)
			value.Credentials = []*Credential{credential}
			if _, err := value.Marshal(); err == nil {
				t.Fatal("invalid credential was accepted")
			}
		})
	}
}

func phase4MarshalTestCredential() *Credential {
	return &Credential{
		Client: Principal{
			Realm:         phase4CCacheRealm,
			PrincipalName: types.NewPrincipalName(nametype.KRB_NT_PRINCIPAL, phase4CCacheUser),
		},
		Server:       phase4CCacheTGT(),
		Key:          types.EncryptionKey{KeyType: 18, KeyValue: make([]byte, 32)},
		AuthTime:     time.Time{},
		StartTime:    time.Time{},
		EndTime:      time.Unix(1, 0),
		RenewTill:    time.Time{},
		IsSKey:       false,
		TicketFlags:  types.NewKrbFlags(),
		Addresses:    nil,
		AuthData:     nil,
		Ticket:       nil,
		SecondTicket: nil,
	}
}

func TestCCacheWriteFileAtomicAndMode0600(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cache")
	cache := NewCCache(types.PrincipalName{NameType: 1, NameString: []string{phase4CCacheUser}}, phase4CCacheRealm)
	if err := cache.WriteFile("FILE:" + path); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())
	}
	assert.Equal(t, path, cache.Path)
	loaded, err := LoadCCache("FILE:" + path)
	if err != nil {
		t.Fatal(err)
	}
	assert.Equal(t, path, loaded.Path)
	assert.Equal(t, cache.DefaultPrincipal, loaded.DefaultPrincipal)

	original := []byte("existing cache remains intact")
	if ierr := os.WriteFile(path, original, 0o600); ierr != nil {
		t.Fatal(ierr)
	}
	cache.Credentials = append(cache.Credentials, nil)
	assert.Error(t, cache.WriteFile(path))
	written, err := os.ReadFile(path) // #nosec G304 -- path is a test fixture, not request-derived input.
	if err != nil {
		t.Fatal(err)
	}
	assert.Equal(t, original, written)
}

func TestDefaultCCacheNameResolution(t *testing.T) {
	previous, present := os.LookupEnv("KRB5CCNAME")
	t.Cleanup(func() {
		if present {
			_ = os.Setenv("KRB5CCNAME", previous)
		} else {
			_ = os.Unsetenv("KRB5CCNAME")
		}
	})
	cfg := config.New()
	cfg.LibDefaults.DefaultCCacheName = "FILE:" + filepath.Join(t.TempDir(), "config-%{uid}-%{euid}-%{username}-%{TEMP}")
	if err := os.Setenv("KRB5CCNAME", ""); err != nil {
		t.Fatal(err)
	}
	path, err := DefaultCCacheName(cfg)
	if err != nil {
		t.Fatal(err)
	}
	assert.NotContains(t, path, "%{")
	if ierr := os.Setenv("KRB5CCNAME", "FILE:/tmp/environment-cache"); ierr != nil {
		t.Fatal(ierr)
	}
	path, err = DefaultCCacheName(cfg)
	assert.NoError(t, err)
	assert.Equal(t, "/tmp/environment-cache", path)
	if ierr := os.Setenv("KRB5CCNAME", "DIR:/tmp/cache"); ierr != nil {
		t.Fatal(ierr)
	}
	path, err = DefaultCCacheName(cfg)
	assert.NoError(t, err)
	assert.Equal(t, "DIR:/tmp/cache", path)
	if ierr := os.Setenv("KRB5CCNAME", "API:unsupported-cache"); ierr != nil {
		t.Fatal(ierr)
	}
	_, err = DefaultCCacheName(cfg)
	assert.Error(t, err)
}

func TestNilCCacheAccessors(t *testing.T) {
	var cache *CCache
	assert.Empty(t, cache.GetClientPrincipalName().NameString)
	assert.Empty(t, cache.GetClientRealm())
	assert.NotNil(t, cache.GetClientCredentials())
	assert.False(t, cache.Contains(types.NewPrincipalName(nametype.KRB_NT_PRINCIPAL, phase4CCacheUser)))
	entry, ok := cache.GetEntry(types.NewPrincipalName(nametype.KRB_NT_PRINCIPAL, phase4CCacheUser))
	assert.NotNil(t, entry)
	assert.False(t, ok)
	assert.Empty(t, cache.GetEntries())

	cache = new(CCache)
	configEntry := new(Credential)
	configEntry.Server.Realm = "X-CACHECONF:test"
	cache.Credentials = []*Credential{nil, configEntry}
	assert.Empty(t, cache.GetEntries())
	assert.False(t, cache.Contains(types.NewPrincipalName(nametype.KRB_NT_PRINCIPAL, phase4CCacheUser)))
}

func FuzzCCacheUnmarshal(f *testing.F) {
	for _, encoded := range ccacheFixtures() {
		data, err := hex.DecodeString(encoded)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(data)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		cache := new(CCache)
		if err := cache.Unmarshal(data); err != nil {
			return
		}
		if cache.Version < 3 {
			return
		}
		marshaled, err := cache.Marshal()
		if err != nil {
			t.Fatal(err)
		}
		reparsed := new(CCache)
		if err := reparsed.Unmarshal(marshaled); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(cache, reparsed) {
			t.Fatal("semantic ccache round trip changed parsed data")
		}
	})
}

func TestKDCTimeOffsetWireEncoding(t *testing.T) {
	cache := NewCCache(types.PrincipalName{NameType: 1, NameString: []string{phase4CCacheUser}}, phase4CCacheRealm)
	cache.SetKDCTimeOffset(6*time.Second + 25*time.Microsecond)
	if assert.Len(t, cache.Header.fields, 1) {
		assert.Equal(t, uint32(6), binary.BigEndian.Uint32(cache.Header.fields[0].value[:4]))
		assert.Equal(t, uint32(25), binary.BigEndian.Uint32(cache.Header.fields[0].value[4:]))
	}

	cache.SetKDCTimeOffset(time.Duration(math.MaxInt64))
	offset, ok := cache.KDCTimeOffset()
	positiveWant := time.Duration(math.MaxInt32)*time.Second + 854775*time.Microsecond
	if !ok || offset != positiveWant {
		t.Fatalf("positive KDC offset saturation = %v, %t", offset, ok)
	}
	cache.SetKDCTimeOffset(time.Duration(math.MinInt64))
	offset, ok = cache.KDCTimeOffset()
	negativeWant := time.Duration(math.MinInt32)*time.Second - 854775*time.Microsecond
	if !ok || offset != negativeWant {
		t.Fatalf("negative KDC offset saturation = %v, %t", offset, ok)
	}
}
