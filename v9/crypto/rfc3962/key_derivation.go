package rfc3962

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"

	"golang.org/x/crypto/pbkdf2"

	"github.com/otuschhoff/gokrb5/v9/crypto/etype"
)

const (
	s2kParamsZero       = 4294967296
	s2kParamsBytes      = 4
	maxPBKDF2Iterations = 10_000_000
)

// StringToKey returns a key derived from the string provided according to the definition in RFC 3961.
func StringToKey(secret []byte, salt, s2kparams string, e etype.EType) ([]byte, error) {
	i, err := S2KparamsToIterations(s2kparams)
	if err != nil {
		return nil, err
	}
	return StringToKeyIter(secret, salt, i, e)
}

// StringToPBKDF2 derives key material from a passphrase and salt using PBKDF2 (PKCS #5 v2.0).
func StringToPBKDF2(secret []byte, salt string, iterations int64, e etype.EType) ([]byte, error) {
	if iterations <= 0 || iterations > maxPBKDF2Iterations {
		return nil, fmt.Errorf("invalid PBKDF2 iteration count %d", iterations)
	}
	return pbkdf2.Key(secret, []byte(salt), int(iterations), e.GetKeyByteSize(), e.GetHashFunc()), nil
}

// StringToKeyIter returns a key derived from the string provided according to the definition in RFC 3961.
func StringToKeyIter(secret []byte, salt string, iterations int64, e etype.EType) ([]byte, error) {
	seed, err := StringToPBKDF2(secret, salt, iterations, e)
	if err != nil {
		return nil, err
	}
	defer clear(seed)
	tkey := e.RandomToKey(seed)
	defer clear(tkey)
	key, err := e.DeriveKey(tkey, []byte("kerberos"))
	if err != nil {
		return key, fmt.Errorf("derive protocol key: %w", err)
	}
	return key, nil
}

// S2KparamsToIterations converts the string representation of iterations to an integer.
func S2KparamsToIterations(s2kparams string) (int64, error) {
	// The s2kparams string should be hex string representing 4 bytes
	// The 4 bytes represent a number in big endian order
	// If the value is zero then the number of iterations should be 4,294,967,296 (2^32)
	var i uint32
	if len(s2kparams) != hex.EncodedLen(s2kParamsBytes) {
		return int64(s2kParamsZero), errors.New("invalid s2kparams length")
	}
	b, err := hex.DecodeString(s2kparams)
	if err != nil {
		return int64(s2kParamsZero), fmt.Errorf("invalid s2kparams, cannot decode string to bytes: %w", err)
	}
	i = binary.BigEndian.Uint32(b)
	return int64(i), nil
}
