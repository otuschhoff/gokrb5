package pac

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/otuschhoff/gokrb5/v9/internal/test/testdata"
	"github.com/otuschhoff/gokrb5/v9/keytab"
	"github.com/otuschhoff/gokrb5/v9/types"
)

func mustPACUint32(t *testing.T, value int) uint32 {
	t.Helper()
	result, err := pacUint32FromInt("test value", value)
	if err != nil {
		t.Fatal(err)
	}
	return result
}

func noEncryptionKey() types.EncryptionKey {
	var key types.EncryptionKey
	return key
}

func mustPACInt(t *testing.T, value uint64) int {
	t.Helper()
	result, err := pacIntFromUint64("test value", value)
	if err != nil {
		t.Fatal(err)
	}
	return result
}

func mustPACInt32(t *testing.T, value uint32) int32 {
	t.Helper()
	result, err := pacUint32ToInt32("test value", value)
	if err != nil {
		t.Fatal(err)
	}
	return result
}

func TestPACBoundsChecks(t *testing.T) {
	t.Run("unsupported version", func(t *testing.T) {
		b := make([]byte, 8)
		binary.LittleEndian.PutUint32(b[4:], 1)
		var pac PACType
		if err := pac.Unmarshal(b); !errors.Is(err, ErrPACMalformed) {
			t.Fatalf("Unmarshal error = %v, want ErrPACMalformed", err)
		}
	})

	t.Run("impossible buffer count", func(t *testing.T) {
		b := make([]byte, 8)
		binary.LittleEndian.PutUint32(b, 1)
		var pac PACType
		if err := pac.Unmarshal(b); !errors.Is(err, ErrPACMalformed) {
			t.Fatalf("Unmarshal error = %v, want ErrPACMalformed", err)
		}
	})

	tests := []struct {
		name   string
		data   []byte
		buffer []InfoBuffer
	}{
		{"count mismatch", make([]byte, 40), []InfoBuffer{{ULType: 0, Offset: 24, CBBufferSize: 1}}},
		{"misaligned", make([]byte, 40), []InfoBuffer{{ULType: 0, Offset: 25, CBBufferSize: 1}}},
		{"inside header", make([]byte, 40), []InfoBuffer{{ULType: 0, Offset: 16, CBBufferSize: 1}}},
		{"past end", make([]byte, 40), []InfoBuffer{{ULType: 0, Offset: 32, CBBufferSize: 9}}},
		{"range overflow", make([]byte, 40), []InfoBuffer{{ULType: 0, Offset: ^uint64(0) - 7, CBBufferSize: 16}}},
		{"overlap", make([]byte, 64), []InfoBuffer{
			{ULType: 0, Offset: 40, CBBufferSize: 16}, {ULType: 0, Offset: 48, CBBufferSize: 8},
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var pac PACType
			pac.CBuffers = mustPACUint32(t, len(tt.buffer))
			pac.Buffers = tt.buffer
			pac.Data = tt.data
			if tt.name == "count mismatch" {
				pac.CBuffers++
			}
			err := pac.ProcessPACInfoBuffers(noEncryptionKey(), log.New(&bytes.Buffer{}, "", 0))
			if !errors.Is(err, ErrPACMalformed) {
				t.Fatalf("ProcessPACInfoBuffers error = %v, want ErrPACMalformed", err)
			}
		})
	}
}

func TestPACRejectsDuplicateValidationInfo(t *testing.T) {
	b, err := hex.DecodeString(testdata.MarshaledPAC_AD_WIN2K_PAC)
	if err != nil {
		t.Fatal(err)
	}
	var original PACType
	if ierr := original.Unmarshal(b); ierr != nil {
		t.Fatal(ierr)
	}
	buffers := make([]pacBuffer, 0, len(original.Buffers)+1)
	var validation pacBuffer
	for _, info := range original.Buffers {
		start := mustPACInt(t, info.Offset)
		payload := append([]byte(nil), original.Data[start:start+int(info.CBBufferSize)]...)
		buffer := pacBuffer{typeID: info.ULType, data: payload}
		buffers = append(buffers, buffer)
		if info.ULType == infoTypeKerbValidationInfo {
			validation = buffer
		}
	}
	data, err := marshalPACBuffers(0, append(buffers, validation))
	if err != nil {
		t.Fatal(err)
	}
	var duplicate PACType
	if ierr := duplicate.Unmarshal(data); ierr != nil {
		t.Fatal(ierr)
	}
	err = duplicate.ProcessPACInfoBuffers(noEncryptionKey(), log.New(&bytes.Buffer{}, "", 0))
	if !errors.Is(err, ErrPACMalformed) {
		t.Fatalf("ProcessPACInfoBuffers error = %v, want ErrPACMalformed", err)
	}
}

func TestPACAllowsEmptyClientClaimsInfo(t *testing.T) {
	var pac PACType
	pac.CBuffers = 1
	pac.Buffers = []InfoBuffer{{ULType: infoTypePACClientClaimsInfo, CBBufferSize: 0, Offset: 24}}
	pac.Data = make([]byte, 24)
	err := pac.ProcessPACInfoBuffers(noEncryptionKey(), log.New(&bytes.Buffer{}, "", 0))
	if err == nil || strings.Contains(err.Error(), "ClientClaimsInfo is empty") {
		t.Fatalf("ProcessPACInfoBuffers error = %v; want normal PAC verification error", err)
	}
	if pac.ClientClaimsInfo != nil {
		t.Fatal("empty client claims buffer produced claims")
	}
}

func TestPACInfoBufferDecoderFailures(t *testing.T) {
	typesToDecode := []uint32{
		infoTypeKerbValidationInfo,
		infoTypeCredentials,
		infoTypePACServerSignatureData,
		infoTypePACKDCSignatureData,
		infoTypePACClientInfo,
		infoTypeS4UDelegationInfo,
		infoTypeUPNDNSInfo,
		infoTypePACClientClaimsInfo,
		infoTypePACDeviceInfo,
		infoTypePACDeviceClaimsInfo,
		infoTypePACTicketChecksum,
		infoTypePACAttributesInfo,
		infoTypePACRequestor,
		infoTypePACFullChecksum,
	}
	credentialKey := types.EncryptionKey{KeyType: 17, KeyValue: bytes.Repeat([]byte{1}, 16)}
	for _, typeID := range typesToDecode {
		t.Run(strconv.FormatUint(uint64(typeID), 10), func(t *testing.T) {
			data, err := marshalPACBuffers(0, []pacBuffer{{typeID: typeID, data: []byte{1}}})
			if err != nil {
				t.Fatal(err)
			}
			var value PACType
			if err := value.Unmarshal(data); err != nil {
				t.Fatal(err)
			}
			logger := log.New(io.Discard, "", 0)
			if err := value.ProcessPACInfoBuffersWithCredentialKey(noEncryptionKey(), credentialKey, logger); err == nil {
				t.Fatalf("malformed PAC buffer type %d was accepted", typeID)
			}
		})
	}
}

func TestPACTypeVerify(t *testing.T) {
	t.Parallel()
	b, err := hex.DecodeString(testdata.MarshaledPAC_AD_WIN2K_PAC)
	if err != nil {
		t.Fatalf("Test vector read error: %v", err)
	}
	var pac PACType
	err = pac.Unmarshal(b)
	if err != nil {
		t.Fatalf("Error unmarshaling test data: %v", err)
	}

	b, _ = hex.DecodeString(testdata.KEYTAB_SYSHTTP_TEST_GOKRB5)
	kt := keytab.New()
	if unmarshalErr := kt.Unmarshal(b); unmarshalErr != nil {
		t.Fatal(unmarshalErr)
	}

	pn, _ := types.ParseSPNString("sysHTTP")
	key, _, err := kt.GetEncryptionKey(pn, "TEST.GOKRB5", 2, 18)
	if err != nil {
		t.Fatalf("Error getting key: %v", err)
	}
	w := bytes.NewBufferString("")
	l := log.New(w, "", 0)
	err = pac.ProcessPACInfoBuffers(key, l)
	if err != nil {
		t.Fatalf("Processing reference pac error: %v", err)
	}

	pacInvalidServerSig := pac
	// Check the signature to force failure
	pacInvalidServerSig.ServerChecksum.Signature[0] ^= 0xFF
	pacInvalidNilKerbValidationInfo := pac
	pacInvalidNilKerbValidationInfo.KerbValidationInfo = nil
	pacInvalidNilServerSig := pac
	pacInvalidNilServerSig.ServerChecksum = nil
	pacInvalidNilKdcSig := pac
	pacInvalidNilKdcSig.KDCChecksum = nil
	pacInvalidClientInfo := pac
	pacInvalidClientInfo.ClientInfo = nil

	pacs := []struct {
		pac PACType
	}{
		{pacInvalidServerSig},
		{pacInvalidNilKerbValidationInfo},
		{pacInvalidNilServerSig},
		{pacInvalidNilKdcSig},
		{pacInvalidClientInfo},
	}
	for i, s := range pacs {
		v, _ := s.pac.verify(key)
		assert.False(t, v, fmt.Sprintf("Validation should have failed for test %v", i))
	}
}
