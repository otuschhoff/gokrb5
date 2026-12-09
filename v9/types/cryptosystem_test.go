package types

import (
	"encoding/hex"
	"math"
	"testing"

	"github.com/jcmturner/gofork/encoding/asn1"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/otuschhoff/gokrb5/v9/iana"
	"github.com/otuschhoff/gokrb5/v9/internal/test/testdata"
)

func TestUnmarshalEncryptedData(t *testing.T) {
	t.Parallel()
	var a EncryptedData
	b, err := hex.DecodeString(testdata.MarshaledKRB5enc_data)
	if err != nil {
		t.Fatalf("Test vector read error: %v", err)
	}
	err = a.Unmarshal(b)
	if err != nil {
		t.Fatalf("Unmarshal error: %v", err)
	}
	assert.Equal(t, testdata.TEST_ETYPE, a.EType, "Encrypted data Etype not as expected")
	assert.Equal(t, iana.PVNO, a.KVNO, "Encrypted data KVNO not as expected")
	assert.Equal(t, []byte(testdata.TEST_CIPHERTEXT), a.Cipher, "Ecrypted data ciphertext not as expected")
}

func TestUnmarshalEncryptedData_MSBsetkvno(t *testing.T) {
	t.Parallel()
	var a EncryptedData
	b, err := hex.DecodeString(testdata.MarshaledKRB5enc_dataMSBSetkvno)
	if err != nil {
		t.Fatalf("Test vector read error: %v", err)
	}
	err = a.Unmarshal(b)
	if err != nil {
		t.Fatalf("Unmarshal error: %v", err)
	}
	assert.Equal(t, testdata.TEST_ETYPE, a.EType, "Encrypted data Etype not as expected")
	assert.Equal(t, -16777216, a.KVNO, "Encrypted data KVNO not as expected")
	assert.Equal(t, []byte(testdata.TEST_CIPHERTEXT), a.Cipher, "Ecrypted data ciphertext not as expected")
}

func TestUnmarshalEncryptedData_kvno_neg1(t *testing.T) {
	t.Parallel()
	var a EncryptedData
	b, err := hex.DecodeString(testdata.MarshaledKRB5enc_dataKVNONegOne)
	if err != nil {
		t.Fatalf("Test vector read error: %v", err)
	}
	err = a.Unmarshal(b)
	if err != nil {
		t.Fatalf("Unmarshal error: %v", err)
	}
	assert.Equal(t, testdata.TEST_ETYPE, a.EType, "Encrypted data Etype not as expected")
	assert.Equal(t, -1, a.KVNO, "Encrypted data KVNO not as expected")
	assert.Equal(t, []byte(testdata.TEST_CIPHERTEXT), a.Cipher, "Ecrypted data ciphertext not as expected")
}

func TestUnmarshalEncryptionKey(t *testing.T) {
	t.Parallel()
	var a EncryptionKey
	b, err := hex.DecodeString(testdata.MarshaledKRB5keyblock)
	if err != nil {
		t.Fatalf("Test vector read error: %v", err)
	}
	err = a.Unmarshal(b)
	if err != nil {
		t.Fatalf("Unmarshal error: %v", err)
	}
	assert.Equal(t, int32(1), a.KeyType, "Key type not as expected")
	assert.Equal(t, []byte("12345678"), a.KeyValue, "Key value not as expected")
}

func TestMarshalEncryptedData(t *testing.T) {
	t.Parallel()
	var a EncryptedData
	b, err := hex.DecodeString(testdata.MarshaledKRB5enc_data)
	if err != nil {
		t.Fatalf("Test vector read error: %v", err)
	}
	err = a.Unmarshal(b)
	if err != nil {
		t.Fatalf("Unmarshal error: %v", err)
	}
	mb, err := a.Marshal()
	if err != nil {
		t.Fatalf("Marshal of ticket errored: %v", err)
	}
	assert.Equal(t, b, mb, "Marshal bytes of Encrypted Data not as expected")
}

func TestMarshalEncryptedDataDERCompatibility(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name string
		data EncryptedData
	}{
		{name: "omitted KVNO and nil cipher", data: EncryptedData{EType: 18, KVNO: 0, Cipher: nil}},
		{name: "negative KVNO and empty cipher", data: EncryptedData{EType: -1, KVNO: -1, Cipher: []byte{}}},
		{name: "large KVNO and long cipher", data: EncryptedData{EType: 18, KVNO: math.MaxInt, Cipher: make([]byte, 256)}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			want, err := asn1.Marshal(tt.data)
			require.NoError(t, err)
			got, err := tt.data.Marshal()
			require.NoError(t, err)
			require.Equal(t, want, got)
		})
	}
}

func TestChecksumUnmarshal(t *testing.T) {
	want := Checksum{CksumType: 7, Checksum: []byte("checksum")}
	b, err := asn1.Marshal(want)
	if err != nil {
		t.Fatal(err)
	}
	var got Checksum
	if err := got.Unmarshal(b); err != nil {
		t.Fatal(err)
	}
	assert.Equal(t, want, got)
	assert.Error(t, got.Unmarshal([]byte{0x30, 0x01}))
}
