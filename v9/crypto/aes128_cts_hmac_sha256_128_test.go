package crypto

import (
	"encoding/hex"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/otuschhoff/gokrb5/v9/crypto/internal/common"
	"github.com/otuschhoff/gokrb5/v9/crypto/rfc8009"
)

const (
	aes128EncryptionKey = "9b197dd1e8c5609d6e67c3e37c62c72e"
	aes128IntegrityKey  = "9fda0e56ab2d85e1569a688696c26a6c"
	rfc8009PlaintextHex = "000102030405060708090a0b0c0d0e0f1011121314"
)

func TestAes128CtsHmacSha256128_StringToKey(t *testing.T) {
	t.Parallel()
	// Test vectors from RFC 8009 Appendix A
	// Random 16bytes in test vector as string
	r, _ := hex.DecodeString("10DF9DD783E5BC8ACEA1730E74355F61")
	s := string(r)
	tests := []struct {
		iterations uint32
		phrase     string
		salt       string
		saltp      string
		key        string
	}{
		{
			32768,
			fixturePassword,
			s + fixtureAthenaSalt,
			"6165733132382d6374732d686d61632d7368613235362d3132380010df9dd783e5bc8acea1730e74355f6141" +
				"5448454e412e4d49542e4544557261656275726e",
			"089bca48b105ea6ea77ca5d2f39dc5e7",
		},
	}
	var e Aes128CtsHmacSha256128
	for _, test := range tests {
		saltp := rfc8009.GetSaltP(test.salt, "aes128-cts-hmac-sha256-128")
		assert.Equal(t, test.saltp, hex.EncodeToString([]byte(saltp)), "SaltP not as expected")

		k, _ := e.StringToKey([]byte(test.phrase), test.salt, common.IterationsToS2Kparams(test.iterations))
		assert.Equal(t, test.key, hex.EncodeToString(k), "String to Key not as expected")

	}
}

func TestAes128CtsHmacSha256128_DeriveKey(t *testing.T) {
	t.Parallel()
	// Test vectors from RFC 8009 Appendix A
	protocolBaseKey, _ := hex.DecodeString("3705d96080c17728a0e800eab6e0d23c")
	testUsage := uint32(2)
	var e Aes128CtsHmacSha256128
	k, err := e.DeriveKey(protocolBaseKey, common.GetUsageKc(testUsage))
	if err != nil {
		t.Fatalf("Error deriving checksum key: %v", err)
	}
	assert.Equal(t, "b31a018a48f54776f403e9a396325dc3", hex.EncodeToString(k), "Checksum derived key not as epxected")
	k, err = e.DeriveKey(protocolBaseKey, common.GetUsageKe(testUsage))
	if err != nil {
		t.Fatalf("Error deriving encryption key: %v", err)
	}
	assert.Equal(t, aes128EncryptionKey, hex.EncodeToString(k), "Encryption derived key not as epxected")
	k, err = e.DeriveKey(protocolBaseKey, common.GetUsageKi(testUsage))
	if err != nil {
		t.Fatalf("Error deriving integrity key: %v", err)
	}
	assert.Equal(t, aes128IntegrityKey, hex.EncodeToString(k), "Integrity derived key not as epxected")
}

func TestAes128CtsHmacSha256128_VerifyIntegrity(t *testing.T) {
	t.Parallel()
	// Test vectors from RFC 8009
	protocolBaseKey, _ := hex.DecodeString("3705d96080c17728a0e800eab6e0d23c")
	testUsage := uint32(2)
	var e Aes128CtsHmacSha256128
	tests := []struct {
		kc     string
		pt     string
		chksum string
	}{
		{"b31a018a48f54776f403e9a396325dc3", rfc8009PlaintextHex, "d78367186643d67b411cba9139fc1dee"},
	}
	for _, test := range tests {
		p, _ := hex.DecodeString(test.pt)
		b, err := e.GetChecksumHash(protocolBaseKey, p, testUsage)
		if err != nil {
			t.Errorf("error generating checksum: %v", err)
		}
		assert.Equal(t, test.chksum, hex.EncodeToString(b), "Checksum not as expected")
	}
}

type rfc8009CipherVector struct {
	plain      string
	confounder string
	ke         string
	ki         string
	encrypted  string // AESOutput
	hash       string // TruncatedHMACOutput
	cipher     string // Ciphertext(AESOutput|HMACOutput)
}

func aes128RFC8009CipherVectors() []rfc8009CipherVector {
	// Test vectors from RFC 8009 Appendix A
	return []rfc8009CipherVector{
		{
			"",
			"7e5895eaf2672435bad817f545a37148",
			aes128EncryptionKey,
			aes128IntegrityKey,
			"ef85fb890bb8472f4dab20394dca781d",
			"ad877eda39d50c870c0d5a0a8e48c718",
			"ef85fb890bb8472f4dab20394dca781dad877eda39d50c870c0d5a0a8e48c718",
		},
		{
			"000102030405",
			"7bca285e2fd4130fb55b1a5c83bc5b24",
			aes128EncryptionKey,
			aes128IntegrityKey,
			"84d7f30754ed987bab0bf3506beb09cfb55402cef7e6",
			"877ce99e247e52d16ed4421dfdf8976c",
			"84d7f30754ed987bab0bf3506beb09cfb55402cef7e6877ce99e247e52d16ed4421dfdf8976c",
		},
		{
			"000102030405060708090a0b0c0d0e0f",
			"56ab21713ff62c0a1457200f6fa9948f",
			aes128EncryptionKey,
			aes128IntegrityKey,
			"3517d640f50ddc8ad3628722b3569d2ae07493fa8263254080ea65c1008e8fc2",
			"95fb4852e7d83e1e7c48c37eebe6b0d3",
			"3517d640f50ddc8ad3628722b3569d2ae07493fa8263254080ea65c1008e8fc295fb4852e7d83e1e7c48c37eebe6b0d3",
		},
		{
			rfc8009PlaintextHex,
			"a7a4e29a4728ce10664fb64e49ad3fac",
			aes128EncryptionKey,
			aes128IntegrityKey,
			"720f73b18d9859cd6ccb4346115cd336c70f58edc0c4437c5573544c31c813bce1e6d072c1",
			"86b39a413c2f92ca9b8334a287ffcbfc",
			"720f73b18d9859cd6ccb4346115cd336c70f58edc0c4437c5573544c31c813bce1e6d072c186b39a413c2f92" +
				"ca9b8334a287ffcbfc",
		},
	}
}

func TestAes128CtsHmacSha256128_Cypto(t *testing.T) {
	t.Parallel()
	protocolBaseKey, _ := hex.DecodeString("3705d96080c17728a0e800eab6e0d23c")
	testUsage := uint32(2)
	var e Aes128CtsHmacSha256128
	for i, test := range aes128RFC8009CipherVectors() {
		m, _ := hex.DecodeString(test.plain)
		b, _ := hex.DecodeString(test.encrypted)
		ke, _ := hex.DecodeString(test.ke)
		cf, _ := hex.DecodeString(test.confounder)
		ct, _ := hex.DecodeString(test.cipher)
		cf = append(cf, m...)
		cfm := cf

		// Test encryption to raw encrypted bytes
		_, c, err := e.EncryptData(ke, cfm)
		if err != nil {
			t.Errorf("encryption failed for test %v: %v", i+1, err)
		}
		assert.Equal(t, test.encrypted, hex.EncodeToString(c), "Encrypted result not as expected - test %v", i)

		// Test decryption of raw encrypted bytes
		p, err := e.DecryptData(ke, b)
		if err != nil {
			t.Errorf("decryption failed for test %v: %v", i+1, err)
			continue
		}
		if len(p) < e.GetConfounderByteSize() {
			t.Fatalf("decrypted length = %d, confounder = %d", len(p), e.GetConfounderByteSize())
		}
		// Remove the confounder bytes
		p = p[e.GetConfounderByteSize():]
		assert.Equal(t, test.plain, hex.EncodeToString(p), "Decrypted result not as expected - test %v", i)

		// Test integrity check of complete ciphertext message
		assert.True(t, e.VerifyIntegrity(protocolBaseKey, ct, ct, testUsage), "Integrity check of cipher text failed")

		// Test encrypting and decrypting a complete cipertext message (with confounder, integrity hash)
		_, cm, err := e.EncryptMessage(protocolBaseKey, m, testUsage)
		if err != nil {
			t.Errorf("encryption to message failed for test %v: %v", i+1, err)
		}
		dm, err := e.DecryptMessage(protocolBaseKey, cm, testUsage)
		if err != nil {
			t.Errorf("decrypting complete encrypted message failed for test %v: %v", i+1, err)
		}
		assert.Equal(t, m, dm, "Message not as expected after encrypting and decrypting for test %v: %v", i+1, err)

		// Test the integrity hash
		ivSize := e.GetConfounderByteSize()
		ivz := make([]byte, ivSize, ivSize+len(b))
		ivz = append(ivz, b...)
		hm := ivz
		mac, _ := common.GetIntegrityHash(hm, protocolBaseKey, testUsage, e)
		assert.Equal(t, test.hash, hex.EncodeToString(mac), "HMAC result not as expected - test %v", i)
	}
}
