// Package rfc8009 provides encryption and checksum methods as specified in RFC 8009
package rfc8009

import (
	"crypto/aes"
	"crypto/hmac"
	"crypto/rand"
	"errors"
	"fmt"

	"github.com/otuschhoff/gokrb5/v9/crypto/etype"
	"github.com/otuschhoff/gokrb5/v9/crypto/internal/aescts"
	"github.com/otuschhoff/gokrb5/v9/crypto/internal/common"
	"github.com/otuschhoff/gokrb5/v9/iana/etypeid"
)

const bitsPerByte = 8

// EncryptData encrypts the data provided using methods specific to the etype provided as defined in RFC 8009.
func EncryptData(key, data []byte, e etype.EType) ([]byte, []byte, error) {
	kl := e.GetKeyByteSize()
	if e.GetETypeID() == etypeid.AES256_CTS_HMAC_SHA384_192 {
		kl = 32
	}
	if len(key) != kl {
		return []byte{}, []byte{}, fmt.Errorf("incorrect keysize: expected: %v actual: %v", e.GetKeyByteSize(), len(key))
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
	kl := e.GetKeyByteSize()
	if e.GetETypeID() == etypeid.AES256_CTS_HMAC_SHA384_192 {
		kl = 32
	}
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

	// Derive key for encryption from usage
	var k []byte
	if usage != 0 {
		k, err = e.DeriveKey(key, common.GetUsageKe(usage))
		if err != nil {
			return []byte{}, []byte{}, fmt.Errorf("error deriving key for encryption: %w", err)
		}
	}

	// Encrypt the data
	iv, b, err := e.EncryptData(k, plainBytes)
	if err != nil {
		return iv, b, fmt.Errorf("error encrypting data: %w", err)
	}

	ivz := make([]byte, e.GetConfounderByteSize())
	ih, err := GetIntegityHash(ivz, b, key, usage, e)
	if err != nil {
		return iv, b, fmt.Errorf("error encrypting data: %w", err)
	}
	b = append(b, ih...)
	return iv, b, nil
}

// DecryptData decrypts the data provided using the methods specific to the etype provided as defined in RFC 8009.
func DecryptData(key, data []byte, e etype.EType) ([]byte, error) {
	kl := e.GetKeyByteSize()
	if e.GetETypeID() == etypeid.AES256_CTS_HMAC_SHA384_192 {
		kl = 32
	}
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
// The integrity of the message is also verified.
func DecryptMessage(key, ciphertext []byte, usage uint32, e etype.EType) ([]byte, error) {
	checksumSize := e.GetHMACBitLength() / bitsPerByte
	if checksumSize <= 0 || len(ciphertext) < checksumSize+e.GetConfounderByteSize() {
		return nil, errors.New("ciphertext is too short")
	}
	// Derive the key
	k, err := e.DeriveKey(key, common.GetUsageKe(usage))
	if err != nil {
		return nil, fmt.Errorf("error deriving key: %w", err)
	}
	// Strip off the checksum from the end
	b, err := e.DecryptData(k, ciphertext[:len(ciphertext)-checksumSize])
	if err != nil {
		return nil, fmt.Errorf("decrypt message data: %w", err)
	}
	// Verify checksum
	if !e.VerifyIntegrity(key, ciphertext, b, usage) {
		return nil, errors.New("integrity verification failed")
	}
	// Remove the confounder bytes
	if len(b) < e.GetConfounderByteSize() {
		return nil, errors.New("decrypted plaintext is shorter than the confounder")
	}
	return b[e.GetConfounderByteSize():], nil
}

// GetIntegityHash returns a keyed integrity hash of the bytes provided as defined in RFC 8009
func GetIntegityHash(iv, c, key []byte, usage uint32, e etype.EType) ([]byte, error) {
	// Generate and append integrity hash
	// Rather than calculating the hash over the confounder and plaintext
	// it is calculated over the iv concatenated with the AES cipher output.
	iv = append(iv, c...)
	digest, err := common.GetIntegrityHash(iv, key, usage, e)
	if err != nil {
		return digest, fmt.Errorf("compute ciphertext integrity hash: %w", err)
	}
	return digest, nil
}

// VerifyIntegrity verifies the integrity of the ciphertext.
func VerifyIntegrity(key, ct []byte, usage uint32, etype etype.EType) bool {
	checksumSize := etype.GetHMACBitLength() / bitsPerByte
	if checksumSize <= 0 || len(ct) < checksumSize {
		return false
	}
	h := make([]byte, checksumSize)
	copy(h, ct[len(ct)-checksumSize:])
	ivSize := etype.GetConfounderByteSize()
	ciphertext := ct[:len(ct)-checksumSize]
	input := make([]byte, ivSize, ivSize+len(ciphertext))
	input = append(input, ciphertext...)
	expectedMAC, err := common.GetIntegrityHash(input, key, usage, etype)
	if err != nil {
		return false
	}
	return hmac.Equal(h, expectedMAC)
}
