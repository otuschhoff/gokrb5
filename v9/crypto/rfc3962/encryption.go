// Package rfc3962 provides encryption and checksum methods as specified in RFC 3962
package rfc3962

import (
	"crypto/aes"
	"crypto/rand"
	"errors"
	"fmt"
	"slices"

	"github.com/otuschhoff/gokrb5/v9/crypto/etype"
	"github.com/otuschhoff/gokrb5/v9/crypto/internal/aescts"
	"github.com/otuschhoff/gokrb5/v9/crypto/internal/common"
)

const bitsPerByte = 8

// EncryptData encrypts the data provided using methods specific to the etype provided as defined in RFC 3962.
func EncryptData(key, data []byte, e etype.EType) ([]byte, []byte, error) {
	if len(key) != e.GetKeyByteSize() {
		return []byte{}, []byte{}, fmt.Errorf("incorrect keysize: expected: %v actual: %v", e.GetKeyByteSize(), len(key))
	}
	var ivz [aes.BlockSize]byte
	iv, ciphertext, err := aescts.Encrypt(key, ivz[:], data)
	if err != nil {
		return iv, ciphertext, fmt.Errorf("encrypt aes-cts data: %w", err)
	}
	return iv, ciphertext, nil
}

// EncryptMessage encrypts the message provided using the methods specific to the etype provided as defined in RFC 3962.
// The encrypted data is concatenated with its integrity hash to create an encrypted message.
func EncryptMessage(key, message []byte, usage uint32, e etype.EType) ([]byte, []byte, error) {
	if len(key) != e.GetKeyByteSize() {
		return []byte{}, []byte{}, fmt.Errorf("incorrect keysize: expected: %v actual: %v", e.GetKeyByteSize(), len(key))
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

	// Generate and append integrity hash
	ih, err := common.GetIntegrityHash(plainBytes, key, usage, e)
	if err != nil {
		return iv, b, fmt.Errorf("error encrypting data: %w", err)
	}
	return iv, slices.Concat(b, ih), nil
}

// DecryptData decrypts the data provided using the methods specific to the etype provided as defined in RFC 3962.
func DecryptData(key, data []byte, e etype.EType) ([]byte, error) {
	if len(key) != e.GetKeyByteSize() {
		return []byte{}, fmt.Errorf("incorrect keysize: expected: %v actual: %v", e.GetKeyByteSize(), len(key))
	}
	var ivz [aes.BlockSize]byte
	plaintext, err := aescts.Decrypt(key, ivz[:], data)
	if err != nil {
		return plaintext, fmt.Errorf("decrypt aes-cts data: %w", err)
	}
	return plaintext, nil
}

// DecryptMessage decrypts the message provided using the methods specific to the etype provided as defined in RFC 3962.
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
	defer clear(k)
	// Strip off the checksum from the end
	b, err := e.DecryptData(k, ciphertext[:len(ciphertext)-checksumSize])
	if err != nil {
		return nil, fmt.Errorf("decrypt message data: %w", err)
	}
	// Verify checksum
	if !e.VerifyIntegrity(key, ciphertext, b, usage) {
		clear(b)
		return nil, errors.New("integrity verification failed")
	}
	// Remove the confounder bytes
	if len(b) < e.GetConfounderByteSize() {
		clear(b)
		return nil, errors.New("decrypted plaintext is shorter than the confounder")
	}
	return b[e.GetConfounderByteSize():], nil
}
