// Package rfc8009 provides encryption and checksum methods as specified in RFC 8009
package rfc8009

import (
	"crypto/aes"
	"crypto/hmac"
	"crypto/rand"
	"errors"
	"fmt"
	"hash"
	"slices"

	"github.com/otuschhoff/gokrb5/v9/crypto/etype"
	"github.com/otuschhoff/gokrb5/v9/crypto/internal/aescts"
	"github.com/otuschhoff/gokrb5/v9/crypto/internal/common"
	"github.com/otuschhoff/gokrb5/v9/iana/etypeid"
)

const (
	bitsPerByte             = 8
	aes256KeyBytes          = 32
	aes256SHA384HashKeyBits = 192
	aes256SHA384EncKeyBits  = 256
	encryptionKeyMarker     = 0xAA
	kerberosKDFLabel        = "kerberos"
	maxDigestSize           = 64
)

func encryptionKeySize(e etype.EType) int {
	if e.GetETypeID() == etypeid.AES256_CTS_HMAC_SHA384_192 {
		return aes256KeyBytes
	}
	return e.GetKeyByteSize()
}

func truncatedSum(mac hash.Hash, outLen int) []byte {
	var sumBuf [maxDigestSize]byte
	sum := mac.Sum(sumBuf[:0])
	out := make([]byte, outLen)
	copy(out, sum[:outLen])
	return out
}

// EncryptData encrypts the data provided using methods specific to the etype provided as defined in RFC 8009.
func EncryptData(key, data []byte, e etype.EType) ([]byte, []byte, error) {
	kl := encryptionKeySize(e)
	if len(key) != kl {
		return []byte{}, []byte{}, fmt.Errorf("incorrect keysize: expected: %v actual: %v", kl, len(key))
	}
	var ivz [aes.BlockSize]byte
	iv, ciphertext, err := aescts.Encrypt(key, ivz[:], data)
	if err != nil {
		return iv, ciphertext, fmt.Errorf("encrypt aes-cts data: %w", err)
	}
	return iv, ciphertext, nil
}

// EncryptMessage encrypts the message provided using the methods specific to the etype provided as defined in RFC 8009.
// The encrypted data is concatenated with its integrity hash to create an encrypted message.
func EncryptMessage(key, message []byte, usage uint32, e etype.EType) ([]byte, []byte, error) {
	kl := encryptionKeySize(e)
	if len(key) != kl {
		return []byte{}, []byte{}, fmt.Errorf("incorrect keysize: expected: %v actual: %v", kl, len(key))
	}
	// confounder
	confounderSize := e.GetConfounderByteSize()
	plainBytes := make([]byte, confounderSize, confounderSize+len(message))
	_, err := rand.Read(plainBytes)
	if err != nil {
		return []byte{}, []byte{}, fmt.Errorf("could not generate random confounder: %w", err)
	}
	plainBytes = append(plainBytes, message...)
	defer clear(plainBytes)

	// Derive key for encryption from usage
	if usage == 0 {
		return nil, nil, errors.New("invalid key usage: 0")
	}
	k, err := e.DeriveKey(key, common.GetUsageKe(usage))
	if err != nil {
		return []byte{}, []byte{}, fmt.Errorf("error deriving key for encryption: %w", err)
	}
	defer clear(k)

	// Encrypt the data
	iv, b, err := e.EncryptData(k, plainBytes)
	if err != nil {
		return iv, b, fmt.Errorf("error encrypting data: %w", err)
	}

	var ivz [aes.BlockSize]byte
	ih, err := GetIntegrityHash(ivz[:e.GetConfounderByteSize()], b, key, usage, e)
	if err != nil {
		return iv, b, fmt.Errorf("error encrypting data: %w", err)
	}
	return iv, slices.Concat(b, ih), nil
}

// DecryptData decrypts the data provided using the methods specific to the etype provided as defined in RFC 8009.
func DecryptData(key, data []byte, e etype.EType) ([]byte, error) {
	kl := encryptionKeySize(e)
	if len(key) != kl {
		return []byte{}, fmt.Errorf("incorrect keysize: expected: %v actual: %v", kl, len(key))
	}
	var ivz [aes.BlockSize]byte
	plaintext, err := aescts.Decrypt(key, ivz[:], data)
	if err != nil {
		return plaintext, fmt.Errorf("decrypt aes-cts data: %w", err)
	}
	return plaintext, nil
}

// DecryptMessage decrypts the message provided using the methods specific to the etype provided as defined in RFC 8009.
// Integrity is verified before decryption (Encrypt-then-MAC).
func DecryptMessage(key, ciphertext []byte, usage uint32, e etype.EType) ([]byte, error) {
	checksumSize := e.GetHMACBitLength() / bitsPerByte
	if checksumSize <= 0 || len(ciphertext) < checksumSize+e.GetConfounderByteSize() {
		return nil, errors.New("ciphertext is too short")
	}
	// Verify integrity before deriving the encryption key or decrypting (RFC 8009 is EtM).
	if !e.VerifyIntegrity(key, ciphertext, nil, usage) {
		return nil, errors.New("integrity verification failed")
	}
	// Derive the key
	k, err := e.DeriveKey(key, common.GetUsageKe(usage))
	if err != nil {
		return nil, fmt.Errorf("error deriving key: %w", err)
	}
	defer clear(k)
	// Strip off the checksum from the end
	b, err := e.DecryptData(k, ciphertext[:len(ciphertext)-checksumSize])
	if err != nil {
		return nil, fmt.Errorf("decrypt message data: %w", err)
	}
	// Remove the confounder bytes
	if len(b) < e.GetConfounderByteSize() {
		clear(b)
		return nil, errors.New("decrypted plaintext is shorter than the confounder")
	}
	return b[e.GetConfounderByteSize():], nil
}

// GetIntegrityHash returns a keyed integrity hash over iv || c as defined in RFC 8009.
func GetIntegrityHash(iv, c, key []byte, usage uint32, e etype.EType) ([]byte, error) {
	ki, err := e.DeriveKey(key, common.GetUsageKi(usage))
	if err != nil {
		return nil, fmt.Errorf("compute ciphertext integrity hash: %w", err)
	}
	defer clear(ki)
	mac := hmac.New(e.GetHashFunc(), ki)
	mac.Write(iv)
	mac.Write(c)
	return truncatedSum(mac, e.GetHMACBitLength()/bitsPerByte), nil
}

// VerifyIntegrity verifies the integrity of the ciphertext.
func VerifyIntegrity(key, ct []byte, usage uint32, etype etype.EType) bool {
	checksumSize := etype.GetHMACBitLength() / bitsPerByte
	if checksumSize <= 0 || len(ct) < checksumSize {
		return false
	}
	ivSize := etype.GetConfounderByteSize()
	var ivz [aes.BlockSize]byte
	iv := ivz[:ivSize]
	ciphertext := ct[:len(ct)-checksumSize]
	expectedMAC, err := GetIntegrityHash(iv, ciphertext, key, usage, etype)
	if err != nil {
		return false
	}
	return hmac.Equal(ct[len(ct)-checksumSize:], expectedMAC)
}
