// Package rfc3961 provides encryption and checksum methods as specified in RFC 3961
package rfc3961

import (
	"crypto/cipher"
	"crypto/des" // #nosec G502 -- RFC 3961 DES3 compatibility; RFC 8429 deprecates the enctype.
	"crypto/hmac"
	"crypto/rand"
	"errors"
	"fmt"
	"slices"

	"github.com/otuschhoff/gokrb5/v9/crypto/etype"
	"github.com/otuschhoff/gokrb5/v9/crypto/internal/common"
)

// DES3EncryptData encrypts the data provided using DES3 and methods specific to the etype provided.
func DES3EncryptData(key, data []byte, e etype.EType) ([]byte, []byte, error) {
	if len(key) != e.GetKeyByteSize() {
		return nil, nil, fmt.Errorf("incorrect keysize: expected: %v actual: %v", e.GetKeyByteSize(), len(key))
	}
	data, err := common.ZeroPad(data, e.GetMessageBlockByteSize())
	if err != nil {
		return nil, nil, fmt.Errorf("error padding plaintext: %w", err)
	}

	block, err := des.NewTripleDESCipher(key) // #nosec G405 -- RFC 3961 DES3 wire cipher.
	if err != nil {
		return nil, nil, fmt.Errorf("error creating cipher: %w", err)
	}

	// RFC 3961 sections 5.3 and 6.3 require an all-zero initial cipher state.
	var ivz [des.BlockSize]byte

	ct := make([]byte, len(data))
	// #nosec G407 -- protocol-defined initial state; message encryption adds a random confounder.
	mode := cipher.NewCBCEncrypter(block, ivz[:])
	mode.CryptBlocks(ct, data)
	return ct[len(ct)-e.GetMessageBlockByteSize():], ct, nil
}

// DES3EncryptMessage encrypts the message provided using DES3 and methods specific to the etype provided.
// The encrypted data is concatenated with its integrity hash to create an encrypted message.
func DES3EncryptMessage(key, message []byte, usage uint32, e etype.EType) ([]byte, []byte, error) {
	// confounder
	confounderSize := e.GetConfounderByteSize()
	plainBytes := make([]byte, confounderSize, confounderSize+len(message))
	_, err := rand.Read(plainBytes)
	if err != nil {
		return []byte{}, []byte{}, fmt.Errorf("could not generate random confounder: %w", err)
	}
	plainBytes = append(plainBytes, message...)
	plainBytes, err = common.ZeroPad(plainBytes, e.GetMessageBlockByteSize())
	if err != nil {
		clear(plainBytes)
		return nil, nil, fmt.Errorf("error padding plaintext: %w", err)
	}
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

// DES3DecryptData decrypts the data provided using DES3 and methods specific to the etype provided.
func DES3DecryptData(key, data []byte, e etype.EType) ([]byte, error) {
	if len(key) != e.GetKeyByteSize() {
		return []byte{}, fmt.Errorf("incorrect keysize: expected: %v actual: %v", e.GetKeyByteSize(), len(key))
	}

	if len(data) < des.BlockSize || len(data)%des.BlockSize != 0 {
		return []byte{}, errors.New("ciphertext is not a multiple of the block size")
	}
	block, err := des.NewTripleDESCipher(key) // #nosec G405 -- RFC 3961 DES3 wire cipher.
	if err != nil {
		return []byte{}, fmt.Errorf("error creating cipher: %w", err)
	}
	pt := make([]byte, len(data))
	var ivz [des.BlockSize]byte
	mode := cipher.NewCBCDecrypter(block, ivz[:])
	mode.CryptBlocks(pt, data)
	return pt, nil
}

// DES3DecryptMessage decrypts the message provided using DES3 and methods specific to the etype provided.
// The integrity of the message is also verified.
func DES3DecryptMessage(key, ciphertext []byte, usage uint32, e etype.EType) ([]byte, error) {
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
		return nil, fmt.Errorf("error decrypting: %w", err)
	}
	// Verify checksum
	if !e.VerifyIntegrity(key, ciphertext, b, usage) {
		clear(b)
		return nil, errors.New("error decrypting: integrity verification failed")
	}
	// Remove the confounder bytes
	if len(b) < e.GetConfounderByteSize() {
		clear(b)
		return nil, errors.New("decrypted plaintext is shorter than the confounder")
	}
	return b[e.GetConfounderByteSize():], nil
}

// VerifyIntegrity verifies the integrity of cipertext bytes ct.
func VerifyIntegrity(key, ct, pt []byte, usage uint32, etype etype.EType) bool {
	checksumSize := etype.GetHMACBitLength() / bitsPerByte
	if checksumSize <= 0 || len(ct) < checksumSize {
		return false
	}
	h := make([]byte, checksumSize)
	copy(h, ct[len(ct)-checksumSize:])
	expectedMAC, err := common.GetIntegrityHash(pt, key, usage, etype)
	if err != nil {
		return false
	}
	return hmac.Equal(h, expectedMAC)
}
