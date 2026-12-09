package types

import (
	"crypto/rand"
	"encoding/asn1"
	"fmt"

	"github.com/otuschhoff/gokrb5/v9/crypto/etype"
)

// Reference: https://www.ietf.org/rfc/rfc4120.txt
// Section: 5.2.9

// EncryptedData implements RFC 4120 type: https://tools.ietf.org/html/rfc4120#section-5.2.9
type EncryptedData struct {
	EType  int32  `asn1:"explicit,tag:0"`
	KVNO   int    `asn1:"explicit,optional,tag:1"`
	Cipher []byte `asn1:"explicit,tag:2"`
}

// EncryptionKey implements RFC 4120 type: https://tools.ietf.org/html/rfc4120#section-5.2.9
// AKA KeyBlock
type EncryptionKey struct {
	KeyType  int32  `asn1:"explicit,tag:0"`
	KeyValue []byte `asn1:"explicit,tag:1" json:"-"`
}

// Clear zeroes the raw key bytes in-place and releases the slice reference.
func (a *EncryptionKey) Clear() {
	if a == nil {
		return
	}
	clear(a.KeyValue)
	a.KeyValue = nil
	a.KeyType = 0
}

// Checksum implements RFC 4120 type: https://tools.ietf.org/html/rfc4120#section-5.2.9
type Checksum struct {
	CksumType int32  `asn1:"explicit,tag:0"`
	Checksum  []byte `asn1:"explicit,tag:1"`
}

// Unmarshal bytes into the EncryptedData.
func (a *EncryptedData) Unmarshal(b []byte) error {
	return unmarshalASN1Prefix(b, a)
}

// Marshal the EncryptedData.
func (a *EncryptedData) Marshal() ([]byte, error) {
	edb, err := asn1.Marshal(*a)
	if err != nil {
		return edb, fmt.Errorf("encode encrypted data: %w", err)
	}
	return edb, nil
}

// Unmarshal bytes into the EncryptionKey.
func (a *EncryptionKey) Unmarshal(b []byte) error {
	return unmarshalASN1Prefix(b, a)
}

// Unmarshal bytes into the Checksum.
func (a *Checksum) Unmarshal(b []byte) error {
	return unmarshalASN1Prefix(b, a)
}

// GenerateEncryptionKey creates a new EncryptionKey with a random key value.
func GenerateEncryptionKey(etype etype.EType) (EncryptionKey, error) {
	k := EncryptionKey{
		KeyType:  etype.GetETypeID(),
		KeyValue: nil,
	}
	b := make([]byte, etype.GetKeyByteSize())
	_, err := rand.Read(b)
	if err != nil {
		return k, fmt.Errorf("generate encryption key: %w", err)
	}
	k.KeyValue = b
	return k, nil
}
