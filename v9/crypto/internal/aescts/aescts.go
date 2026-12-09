// Package aescts implements AES-CBC Ciphertext Stealing (CS3) as required by
// RFC 3962 and RFC 8009.
package aescts

import (
	"crypto/aes"
	"crypto/cipher"
	"fmt"
)

// Encrypt encrypts plaintext with key and iv using AES-CBC-CTS (CS3).
// It returns the next IV (the encrypted final block) and the ciphertext bytes
// without mutating plaintext or iv.
func Encrypt(key, iv, plaintext []byte) ([]byte, []byte, error) {
	if len(iv) != aes.BlockSize {
		return []byte{}, []byte{}, fmt.Errorf("invalid IV length %d: want %d", len(iv), aes.BlockSize)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return []byte{}, []byte{}, fmt.Errorf("create AES cipher: %w", err)
	}

	plainLen := len(plaintext)
	if plainLen == 0 {
		return []byte{}, []byte{}, nil
	}

	if plainLen <= aes.BlockSize {
		out := make([]byte, aes.BlockSize)
		copy(out, plaintext)
		for i := range aes.BlockSize {
			out[i] ^= iv[i]
		}
		block.Encrypt(out, out)
		return out, out, nil
	}

	paddedLen := ((plainLen + aes.BlockSize - 1) / aes.BlockSize) * aes.BlockSize
	out := make([]byte, paddedLen)
	copy(out, plaintext)
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(out, out)

	// Swap the last two ciphertext blocks in-place (CS3).
	penultStart := paddedLen - 2*aes.BlockSize
	lastStart := paddedLen - aes.BlockSize
	var tmp [aes.BlockSize]byte
	copy(tmp[:], out[penultStart:lastStart])
	copy(out[penultStart:lastStart], out[lastStart:paddedLen])
	copy(out[lastStart:paddedLen], tmp[:])

	// The next IV is the encrypted form of the last plaintext block (now at penultStart).
	nextIV := make([]byte, aes.BlockSize)
	copy(nextIV, out[penultStart:lastStart])
	return nextIV, out[:plainLen], nil
}

// Decrypt decrypts ciphertext with key and iv using AES-CBC-CTS (CS3)
// without mutating ciphertext or iv.
func Decrypt(key, iv, ciphertext []byte) ([]byte, error) {
	if len(iv) != aes.BlockSize {
		return []byte{}, fmt.Errorf("invalid IV length %d: want %d", len(iv), aes.BlockSize)
	}
	if len(ciphertext) < aes.BlockSize {
		return []byte{}, fmt.Errorf(
			"ciphertext is not large enough: length %d is less than block size %d",
			len(ciphertext), aes.BlockSize,
		)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("create AES cipher: %w", err)
	}

	ctLen := len(ciphertext)
	if ctLen%aes.BlockSize == 0 {
		return decryptAligned(block, iv, ciphertext), nil
	}
	return decryptUnaligned(block, iv, ciphertext), nil
}

func decryptAligned(block cipher.Block, iv, ciphertext []byte) []byte {
	ctLen := len(ciphertext)
	out := make([]byte, ctLen)
	copy(out, ciphertext)
	if ctLen > aes.BlockSize {
		penultStart := ctLen - 2*aes.BlockSize
		lastStart := ctLen - aes.BlockSize
		var tmp [aes.BlockSize]byte
		copy(tmp[:], out[penultStart:lastStart])
		copy(out[penultStart:lastStart], out[lastStart:ctLen])
		copy(out[lastStart:ctLen], tmp[:])
	}
	cipher.NewCBCDecrypter(block, iv).CryptBlocks(out, out)
	return out
}

func decryptUnaligned(block cipher.Block, iv, ciphertext []byte) []byte {
	ctLen := len(ciphertext)
	tailLen := ctLen % aes.BlockSize
	prefixLen := ctLen - tailLen - aes.BlockSize

	out := make([]byte, ctLen)
	prevIV := iv
	if prefixLen > 0 {
		cipher.NewCBCDecrypter(block, iv).CryptBlocks(out[:prefixLen], ciphertext[:prefixLen])
		prevIV = ciphertext[prefixLen-aes.BlockSize : prefixLen]
	}

	cPenult := ciphertext[prefixLen : prefixLen+aes.BlockSize]
	cLast := ciphertext[prefixLen+aes.BlockSize:]

	var dPenult [aes.BlockSize]byte
	block.Decrypt(dPenult[:], cPenult)

	var fullPenult [aes.BlockSize]byte
	copy(fullPenult[:tailLen], cLast)
	copy(fullPenult[tailLen:], dPenult[tailLen:])

	// Recover final partial plaintext block: P_{n-1} = D(C_{n-1}) XOR C_{n-2}.
	lastOut := out[prefixLen+aes.BlockSize:]
	for i := range tailLen {
		lastOut[i] = dPenult[i] ^ cLast[i]
	}

	// Recover penultimate plaintext block: P_{n-2} = D(C_{n-2}) XOR prevIV.
	penultOut := out[prefixLen : prefixLen+aes.BlockSize]
	block.Decrypt(penultOut, fullPenult[:])
	for i := range aes.BlockSize {
		penultOut[i] ^= prevIV[i]
	}
	return out
}
