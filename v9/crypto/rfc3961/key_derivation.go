package rfc3961

import (
	"crypto/subtle"
	"fmt"

	"github.com/otuschhoff/gokrb5/v9/crypto/etype"
)

const (
	prfconstant   = "prf"
	des3KeyBytes  = 24
	maxDigestSize = 64
)

// DeriveRandom implements the RFC 3961 function
// DR(Key, Constant) = k-truncate(E(Key, Constant, initial-cipher-state)).
//
// key: base key or protocol key. Likely to be a key from a keytab file.
//
// usage: a constant.
//
// n: block size in bits (not bytes) - note if you use something like aes.BlockSize this is in bytes.
//
// k: key length / key seed length in bits. Eg. for AES256 this value is 256.
//
// e: the encryption etype function to use.
func DeriveRandom(key, usage []byte, e etype.EType) ([]byte, error) {
	n := e.GetCypherBlockBitLength()
	k := e.GetKeySeedBitLength()
	// Fold the usage constant to the cipher block size before encrypting it.
	nFoldUsage := Nfold(usage, n)
	if len(nFoldUsage) == 0 {
		return nil, fmt.Errorf("invalid n-fold input for block size %d", n)
	}
	out := make([]byte, k/bitsPerByte)
	// Keep feeding the output back into the encryption function until it is no longer short than k.
	_, K, err := e.EncryptData(key, nFoldUsage)
	if err != nil {
		return out, fmt.Errorf("encrypt initial derivation block: %w", err)
	}
	for i := copy(out, K); i < len(out); {
		_, K, err = e.EncryptData(key, K)
		if err != nil {
			return nil, fmt.Errorf("encrypt feedback derivation block: %w", err)
		}
		i += copy(out[i:], K)
	}
	return out, nil
}

// DeriveKey derives a key from the protocol key based on the usage and the etype's specific methods.
func DeriveKey(protocolKey, usage []byte, e etype.EType) ([]byte, error) {
	r, err := e.DeriveRandom(protocolKey, usage)
	if err != nil {
		return nil, fmt.Errorf("derive key seed: %w", err)
	}
	return e.RandomToKey(r), nil
}

// RandomToKey returns a key from the bytes provided according to the definition in RFC 3961.
func RandomToKey(b []byte) []byte {
	return b
}

// DES3RandomToKey returns a key from the bytes provided according to the definition in RFC 3961 for DES3 etypes.
func DES3RandomToKey(b []byte) []byte {
	r := make([]byte, 0, des3KeyBytes)
	r = append(r, fixWeakKey(stretch56Bits(b[:7]))...)
	r = append(r, fixWeakKey(stretch56Bits(b[7:14]))...)
	r = append(r, fixWeakKey(stretch56Bits(b[14:21]))...)
	return r
}

// DES3StringToKey derives a DES3 key from the secret and salt as defined by RFC 3961.
func DES3StringToKey(secret []byte, salt string, e etype.EType) ([]byte, error) {
	s := make([]byte, len(secret)+len(salt))
	copy(s, secret)
	copy(s[len(secret):], salt)
	defer clear(s)
	folded := Nfold(s, e.GetKeySeedBitLength())
	if len(folded) == 0 {
		return nil, fmt.Errorf("invalid n-fold input for key seed size %d", e.GetKeySeedBitLength())
	}
	defer clear(folded)
	tkey := e.RandomToKey(folded)
	defer clear(tkey)
	key, err := e.DeriveKey(tkey, []byte("kerberos"))
	if err != nil {
		return key, fmt.Errorf("derive des3 protocol key: %w", err)
	}
	return key, nil
}

// PseudoRandom function as defined in RFC 3961
func PseudoRandom(key, b []byte, e etype.EType) ([]byte, error) {
	h := e.GetHashFunc()()
	h.Write(b)
	blockSize := e.GetCypherBlockBitLength() / bitsPerByte
	if blockSize <= 0 || blockSize > h.Size() {
		return nil, fmt.Errorf("invalid pseudo-random block size %d for enctype %d", blockSize, e.GetETypeID())
	}
	var sumBuf [maxDigestSize]byte
	tmp := h.Sum(sumBuf[:0])[:blockSize]
	k, err := e.DeriveKey(key, []byte(prfconstant))
	if err != nil {
		return []byte{}, fmt.Errorf("derive prf key: %w", err)
	}
	defer clear(k)
	_, prf, err := e.EncryptData(k, tmp)
	if err != nil {
		return []byte{}, fmt.Errorf("encrypt prf block: %w", err)
	}
	return prf, nil
}

func stretch56Bits(b []byte) []byte {
	d := make([]byte, len(b), len(b)+1)
	copy(d, b)
	var lb byte
	for i, v := range d {
		bv, nb := calcEvenParity(v)
		d[i] = nb
		if bv != 0 {
			lb |= (1 << uint(i+1))
		} else {
			lb &^= (1 << uint(i+1))
		}
	}
	_, lb = calcEvenParity(lb)
	d = append(d, lb)
	return d
}

func calcEvenParity(b byte) (uint8, uint8) {
	lowestbit := b & lowBitMask
	// c counter of 1s in the first 7 bits of the byte
	var c int
	// Iterate over the highest 7 bits (hence p starts at 1 not zero) and count the 1s.
	for p := 1; p < bitsPerByte; p++ {
		v := b & (1 << uint(p))
		if v != 0 {
			c++
		}
	}
	if c%2 == 0 {
		// Even number of 1s so set parity to 1
		b |= 1
	} else {
		// Odd number of 1s so set parity to 0
		b &^= 1
	}
	return lowestbit, b
}

func fixWeakKey(b []byte) []byte {
	if weak(b) {
		b[7] ^= 0xF0
	}
	return b
}

func weak(b []byte) bool {
	// weak keys from https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-67r1.pdf
	weakKeys := [4][8]byte{
		{0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01},
		{0xFE, 0xFE, 0xFE, 0xFE, 0xFE, 0xFE, 0xFE, 0xFE},
		{0xE0, 0xE0, 0xE0, 0xE0, 0xF1, 0xF1, 0xF1, 0xF1},
		{0x1F, 0x1F, 0x1F, 0x1F, 0x0E, 0x0E, 0x0E, 0x0E},
	}
	semiWeakKeys := [12][8]byte{
		{0x01, 0x1F, 0x01, 0x1F, 0x01, 0x0E, 0x01, 0x0E},
		{0x1F, 0x01, 0x1F, 0x01, 0x0E, 0x01, 0x0E, 0x01},
		{0x01, 0xE0, 0x01, 0xE0, 0x01, 0xF1, 0x01, 0xF1},
		{0xE0, 0x01, 0xE0, 0x01, 0xF1, 0x01, 0xF1, 0x01},
		{0x01, 0xFE, 0x01, 0xFE, 0x01, 0xFE, 0x01, 0xFE},
		{0xFE, 0x01, 0xFE, 0x01, 0xFE, 0x01, 0xFE, 0x01},
		{0x1F, 0xE0, 0x1F, 0xE0, 0x0E, 0xF1, 0x0E, 0xF1},
		{0xE0, 0x1F, 0xE0, 0x1F, 0xF1, 0x0E, 0xF1, 0x0E},
		{0x1F, 0xFE, 0x1F, 0xFE, 0x0E, 0xFE, 0x0E, 0xFE},
		{0xFE, 0x1F, 0xFE, 0x1F, 0xFE, 0x0E, 0xFE, 0x0E},
		{0xE0, 0xFE, 0xE0, 0xFE, 0xF1, 0xFE, 0xF1, 0xFE},
		{0xFE, 0xE0, 0xFE, 0xE0, 0xFE, 0xF1, 0xFE, 0xF1},
	}
	for i := range weakKeys {
		if subtle.ConstantTimeCompare(b, weakKeys[i][:]) == 1 {
			return true
		}
	}
	for i := range semiWeakKeys {
		if subtle.ConstantTimeCompare(b, semiWeakKeys[i][:]) == 1 {
			return true
		}
	}
	return false
}
