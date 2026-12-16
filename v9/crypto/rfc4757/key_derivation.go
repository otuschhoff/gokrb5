package rfc4757

import (
	"encoding/binary"
	"unicode/utf16"
	"unicode/utf8"

	// #nosec G506 -- RFC 4757 specifies MD4 for legacy string-to-key.
	//nolint:staticcheck // MD4 is required solely for legacy RFC 4757 compatibility.
	"golang.org/x/crypto/md4"
)

const passwordCodeUnitBytes = 2

// StringToKey returns a key derived from the secret provided according to the definition in RFC 4757.
func StringToKey(secret []byte) ([]byte, error) {
	b := make([]byte, 0, len(secret)*passwordCodeUnitBytes)
	defer func() { clear(b[:cap(b)]) }()
	for len(secret) > 0 {
		r, size := utf8.DecodeRune(secret)
		secret = secret[size:]
		if r <= 0xffff {
			b = binary.LittleEndian.AppendUint16(b, uint16(r)) // #nosec G115 -- r is bounded to [0,0xffff].
			continue
		}
		r1, r2 := utf16.EncodeRune(r)
		b = binary.LittleEndian.AppendUint16(b, uint16(r1)) // #nosec G115 -- UTF-16 surrogate code unit.
		b = binary.LittleEndian.AppendUint16(b, uint16(r2)) // #nosec G115 -- UTF-16 surrogate code unit.
	}
	h := md4.New() // #nosec G406 -- RFC 4757 section 2 fixes the password-to-key digest.
	h.Write(b)
	return h.Sum(nil), nil
}

func deriveKeys(key, checksum []byte, usage uint32) ([]byte, []byte, []byte) {
	var k1 []byte
	var k2 []byte
	var k3 []byte
	k1 = key
	k2 = HMAC(k1, UsageToMSMsgType(usage))
	k3 = HMAC(k2, checksum)
	return k1, k2, k3
}
