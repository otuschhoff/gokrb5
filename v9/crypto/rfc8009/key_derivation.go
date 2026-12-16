package rfc8009

import (
	"crypto/hmac"
	"crypto/pbkdf2"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math"

	"github.com/otuschhoff/gokrb5/v9/crypto/etype"
	"github.com/otuschhoff/gokrb5/v9/iana/etypeid"
)

const (
	s2kParamsZero = 32768
	uint32Bytes   = 4
)

// DeriveRandom for key derivation as defined in RFC 8009
func DeriveRandom(protocolKey, usage []byte, e etype.EType) ([]byte, error) {
	h := e.GetHashFunc()()
	return KDF_HMAC_SHA2(protocolKey, []byte("prf"), usage, h.Size()*bitsPerByte, e), nil
}

// DeriveKey derives a key from the protocol key based on the usage and the etype's specific methods.
//
// https://tools.ietf.org/html/rfc8009#section-5
func DeriveKey(protocolKey, label []byte, e etype.EType) []byte {
	var context []byte
	kl := e.GetKeySeedBitLength()
	if e.GetETypeID() == etypeid.AES256_CTS_HMAC_SHA384_192 {
		kl = aes256SHA384HashKeyBits
		if string(label) == kerberosKDFLabel || len(label) > 0 && label[len(label)-1] == encryptionKeyMarker {
			kl = aes256SHA384EncKeyBits
		}
	}
	return e.RandomToKey(KDF_HMAC_SHA2(protocolKey, label, context, kl, e))
}

// RandomToKey returns a key from the bytes provided according to the definition in RFC 8009.
func RandomToKey(b []byte) []byte {
	return b
}

// StringToKey returns a key derived from the string provided according to the definition in RFC 8009.
func StringToKey(secret []byte, salt, s2kparams string, e etype.EType) ([]byte, error) {
	i, err := S2KparamsToIterations(s2kparams)
	if err != nil {
		return nil, err
	}
	return StringToKeyIter(secret, salt, i, e)
}

// StringToKeyIter returns a key derived from the string provided according to the definition in RFC 8009.
func StringToKeyIter(secret []byte, salt string, iterations int, e etype.EType) ([]byte, error) {
	seed, err := StringToPBKDF2(secret, salt, iterations, e)
	if err != nil {
		return nil, err
	}
	defer clear(seed)
	tkey := e.RandomToKey(seed)
	defer clear(tkey)
	key, err := e.DeriveKey(tkey, []byte(kerberosKDFLabel))
	if err != nil {
		return key, fmt.Errorf("derive protocol key: %w", err)
	}
	return key, nil
}

// StringToPBKDF2 derives key material from a passphrase and salt using PBKDF2 (PKCS #5 v2.0).
func StringToPBKDF2(secret []byte, salt string, iterations int, e etype.EType) ([]byte, error) {
	if iterations <= 0 {
		return nil, fmt.Errorf("invalid PBKDF2 iteration count %d", iterations)
	}
	kl := encryptionKeySize(e)
	key, err := pbkdf2.Key(e.GetHashFunc(), string(secret), []byte(salt), iterations, kl)
	if err != nil {
		return nil, fmt.Errorf("derive PBKDF2 seed: %w", err)
	}
	return key, nil
}

// KDF_HMAC_SHA2 derives a key according to RFC 8009, section 3.
//
//nolint:revive // Preserve the published function name, which matches RFC 8009 notation.
func KDF_HMAC_SHA2(protocolKey, label, context []byte, kl int, e etype.EType) []byte {
	if kl < 0 || uint64(kl) > math.MaxUint32 {
		return []byte{}
	}
	var counter [uint32Bytes]byte
	binary.BigEndian.PutUint32(counter[:], 1)
	var kBuf [uint32Bytes]byte
	binary.BigEndian.PutUint32(kBuf[:], uint32(kl)) // #nosec G115 -- bounded by uint32 range above.

	mac := hmac.New(e.GetHashFunc(), protocolKey)
	mac.Write(counter[:])
	mac.Write(label)
	var zero [1]byte
	mac.Write(zero[:])
	if len(context) > 0 {
		mac.Write(context)
	}
	mac.Write(kBuf[:])
	return truncatedSum(mac, kl/bitsPerByte)
}

// GetSaltP returns the salt value based on the etype name: https://tools.ietf.org/html/rfc8009#section-4
func GetSaltP(salt, ename string) string {
	b := make([]byte, 0, len(ename)+1+len(salt))
	b = append(b, ename...)
	b = append(b, 0)
	b = append(b, salt...)
	return string(b)
}

// S2KparamsToIterations converts the string representation of iterations to an integer for RFC 8009.
func S2KparamsToIterations(s2kparams string) (int, error) {
	var i uint32
	if len(s2kparams) != hex.EncodedLen(uint32Bytes) {
		return s2kParamsZero, errors.New("invalid s2kparams length")
	}
	b, err := hex.DecodeString(s2kparams)
	if err != nil {
		return s2kParamsZero, fmt.Errorf("invalid s2kparams, cannot decode string to bytes: %w", err)
	}
	i = binary.BigEndian.Uint32(b)
	return int(i), nil
}
