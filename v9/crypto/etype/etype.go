// Package etype provides the Kerberos Encryption Type interface
package etype

import "hash"

// Descriptor exposes static identifiers and key sizing for an encryption type.
type Descriptor interface {
	GetETypeID() int32
	GetHashID() int32
	GetKeyByteSize() int
	GetKeySeedBitLength() int
	GetDefaultStringToKeyParams() string
}

// BlockLayout exposes cipher block, confounder, and HMAC sizing parameters.
type BlockLayout interface {
	GetHMACBitLength() int
	GetMessageBlockByteSize() int
	GetCypherBlockBitLength() int
	GetConfounderByteSize() int
}

// Cipher encrypts and decrypts raw data and RFC 3961/8009 messages.
type Cipher interface {
	EncryptData(key, data []byte) ([]byte, []byte, error)
	EncryptMessage(key, message []byte, usage uint32) ([]byte, []byte, error)
	DecryptData(key, data []byte) ([]byte, error)
	DecryptMessage(key, ciphertext []byte, usage uint32) ([]byte, error)
}

// KeyDeriver derives protocol keys and pseudorandom bytes for an encryption type.
type KeyDeriver interface {
	StringToKey(secret string, salt, s2kparams string) ([]byte, error)
	RandomToKey(b []byte) []byte
	DeriveKey(protocolKey, usage []byte) ([]byte, error)
	DeriveRandom(protocolKey, usage []byte) ([]byte, error)
}

// Checksummer computes and verifies Kerberos integrity tags and checksums.
type Checksummer interface {
	VerifyIntegrity(protocolKey, ct, pt []byte, usage uint32) bool
	GetChecksumHash(protocolKey, data []byte, usage uint32) ([]byte, error)
	VerifyChecksum(protocolKey, data, chksum []byte, usage uint32) bool
	GetHashFunc() func() hash.Hash
}

// EType is the composite Kerberos Encryption Type interface.
// Callers that only need a subset of capabilities may accept [Descriptor],
// [BlockLayout], [Cipher], [KeyDeriver], or [Checksummer] directly.
type EType interface {
	Descriptor
	BlockLayout
	Cipher
	KeyDeriver
	Checksummer
}
