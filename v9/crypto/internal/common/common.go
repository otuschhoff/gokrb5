// Package common provides encryption methods common across encryption types
package common

import (
	"crypto/hmac"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"slices"

	"github.com/otuschhoff/gokrb5/v9/crypto/etype"
)

const (
	bitsPerByte         = 8
	keyUsageByteSize    = 4
	checksumKeyMarker   = 0x99
	encryptionKeyMarker = 0xAA
	integrityKeyMarker  = 0x55
)

// ZeroPad pads bytes with zeros to nearest multiple of message size m.
func ZeroPad(b []byte, m int) ([]byte, error) {
	if m <= 0 {
		return nil, errors.New("invalid message block size when padding")
	}
	if len(b) == 0 {
		return nil, errors.New("data not valid to pad: zero size")
	}
	if l := len(b) % m; l != 0 {
		n := m - l
		oldLen := len(b)
		b = slices.Grow(b, n)[:oldLen+n]
		clear(b[oldLen:])
	}
	return b, nil
}

// PKCS7Pad pads bytes according to RFC 2315 to nearest multiple of message size m.
func PKCS7Pad(b []byte, m int) ([]byte, error) {
	if m <= 0 {
		return nil, errors.New("invalid message block size when padding")
	}
	if len(b) == 0 {
		return nil, errors.New("data not valid to pad: zero size")
	}
	n := m - (len(b) % m)
	if n > math.MaxUint8 {
		return nil, fmt.Errorf("PKCS7 padding size %d exceeds byte range", n)
	}
	pb := make([]byte, len(b)+n)
	copy(pb, b)
	padByte := byte(n) // #nosec G115 -- bounded by 255 above.
	for i := len(b); i < len(pb); i++ {
		pb[i] = padByte
	}
	return pb, nil
}

// PKCS7Unpad removes RFC 2315 padding from bytes where message size is m.
func PKCS7Unpad(b []byte, m int) ([]byte, error) {
	if m <= 0 {
		return nil, errors.New("invalid message block size when unpadding")
	}
	if len(b) == 0 {
		return nil, errors.New("padded data not valid: Zero size")
	}
	if len(b)%m != 0 {
		return nil, errors.New("padded data not valid: Not multiple of message block size")
	}
	c := b[len(b)-1]
	n := int(c)
	if n == 0 || n > len(b) {
		return nil, errors.New("padded data not valid: Data may not have been padded")
	}
	for i := range n {
		if b[len(b)-n+i] != c {
			return nil, errors.New("padded data not valid")
		}
	}
	return b[:len(b)-n], nil
}

// GetHash generates the keyed hash value according to the etype's hash function.
func GetHash(pt, key []byte, usage []byte, etype etype.EType) ([]byte, error) {
	k, err := etype.DeriveKey(key, usage)
	if err != nil {
		return nil, fmt.Errorf("unable to derive key for checksum: %w", err)
	}
	defer clear(k)
	mac := hmac.New(etype.GetHashFunc(), k)
	mac.Write(pt)
	const maxDigestSize = 64
	var sumBuf [maxDigestSize]byte
	sum := mac.Sum(sumBuf[:0])
	hmacLen := etype.GetHMACBitLength() / bitsPerByte
	out := make([]byte, hmacLen)
	copy(out, sum[:hmacLen])
	return out, nil
}

// GetChecksumHash returns a keyed checksum hash of the bytes provided.
func GetChecksumHash(b, key []byte, usage uint32, etype etype.EType) ([]byte, error) {
	return GetHash(b, key, GetUsageKc(usage), etype)
}

// GetIntegrityHash returns a keyed integrity hash of the bytes provided.
func GetIntegrityHash(b, key []byte, usage uint32, etype etype.EType) ([]byte, error) {
	return GetHash(b, key, GetUsageKi(usage), etype)
}

// VerifyChecksum compares the checksum of the msg bytes is the same as the checksum provided.
func VerifyChecksum(key, chksum, msg []byte, usage uint32, etype etype.EType) bool {
	// The encrypted message is a concatenation of the encrypted output and the hash HMAC.
	expectedMAC, err := GetChecksumHash(msg, key, usage, etype)
	if err != nil {
		return false
	}
	return hmac.Equal(chksum, expectedMAC)
}

// GetUsageKc returns the checksum key usage value for the usage number un.
//
// See RFC 3961 5.3 key-derivation function definition.
func GetUsageKc(un uint32) []byte {
	return getUsage(un, checksumKeyMarker)
}

// GetUsageKe returns the encryption key usage value for the usage number un
//
// See RFC 3961 5.3 key-derivation function definition.
func GetUsageKe(un uint32) []byte {
	return getUsage(un, encryptionKeyMarker)
}

// GetUsageKi returns the integrity key usage value for the usage number un
//
// See RFC 3961 5.3 key-derivation function definition.
func GetUsageKi(un uint32) []byte {
	return getUsage(un, integrityKeyMarker)
}

func getUsage(un uint32, o byte) []byte {
	buf := make([]byte, keyUsageByteSize+1)
	binary.BigEndian.PutUint32(buf, un)
	buf[keyUsageByteSize] = o
	return buf
}

// IterationsToS2Kparams converts the number of iterations as an integer to a string representation.
func IterationsToS2Kparams(i uint32) string {
	b := make([]byte, keyUsageByteSize)
	binary.BigEndian.PutUint32(b, i)
	return hex.EncodeToString(b)
}
