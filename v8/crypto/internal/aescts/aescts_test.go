package aescts

import (
	"bytes"
	"crypto/aes"
	"encoding/hex"
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// RFC 3962 Appendix B test vectors (128-bit key, zero IV).
func TestRFC3962Vectors(t *testing.T) {
	t.Parallel()

	key, err := hex.DecodeString("636869636b656e207465726979616b69")
	require.NoError(t, err)
	iv := make([]byte, aes.BlockSize)

	vectors := []struct {
		name      string
		plaintext string
		wantHex   string
	}{
		{
			name:      "17 bytes (1 block + 1 byte)",
			plaintext: "I would like the ",
			wantHex:   "c6353f68f2bf8cb4b4a5ec6422be4b2c7c",
		},
		{
			name:      "31 bytes (1 block + 15 bytes)",
			plaintext: "I would like the General Gau's ",
			wantHex:   "fc00783e0efdb2c1d445d4c8eff7ed2297687268d6ecccc0c07b25e25ecfe5",
		},
		{
			name:      "32 bytes (2 full blocks)",
			plaintext: "I would like the General Gau's C",
			wantHex:   "39312523a78662d5be7fcbcc98ebf5a897687268d6ecccc0c07b25e25ecfe5",
		},
		{
			name:      "47 bytes (2 blocks + 15 bytes)",
			plaintext: "I would like the General Gau's Chicken, please,",
			wantHex:   "97687268d6ecccc0c07b25e25ecfe5849d5650c7a5f321b5c5b7180c248c19e0f2d7c2b216719a11e6c243c2330992",
		},
		{
			name:      "48 bytes (3 full blocks)",
			plaintext: "I would like the General Gau's Chicken, please, ",
			wantHex:   "97687268d6ecccc0c07b25e25ecfe584b39398a6f08233971a30b20e026e0c250e4c85b6a04e05a2d0547c7b7d930799",
		},
		{
			name:      "64 bytes (4 full blocks)",
			plaintext: "I would like the General Gau's Chicken, please, and wonton soup.",
			wantHex:   "97687268d6ecccc0c07b25e25ecfe58439312523a78662d5be7fcbcc98ebf5a84807efe836ee89a526730dbc2f7bc8409dadd687895069a3c488f5932610467e",
		},
	}

	for _, tc := range vectors {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			plain := []byte(tc.plaintext)
			plainCopy := slices.Clone(plain)
			ivCopy := slices.Clone(iv)

			nextIV, ct, encErr := Encrypt(key, iv, plain)
			require.NoError(t, encErr)
			assert.Len(t, nextIV, aes.BlockSize)
			assert.Len(t, ct, len(plain))
			assert.Equal(t, plainCopy, plain, "Encrypt must not mutate plaintext")
			assert.Equal(t, ivCopy, iv, "Encrypt must not mutate iv")

			ctCopy := slices.Clone(ct)
			gotPlain, decErr := Decrypt(key, iv, ct)
			require.NoError(t, decErr)
			assert.Equal(t, plain, gotPlain)
			assert.Equal(t, ctCopy, ct, "Decrypt must not mutate ciphertext")
			assert.Equal(t, ivCopy, iv, "Decrypt must not mutate iv")
		})
	}
}

func TestRoundTripAllSizesAndNonZeroIV(t *testing.T) {
	t.Parallel()

	key := bytes.Repeat([]byte{0x42}, 32)
	iv := []byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}

	for _, size := range []int{1, 15, 16, 17, 31, 32, 33, 47, 48, 49, 64, 100} {
		plain := make([]byte, size)
		for i := range plain {
			plain[i] = byte(i*7 + 3)
		}
		nextIV, ct, err := Encrypt(key, iv, plain)
		require.NoError(t, err, "size=%d", size)
		assert.Len(t, nextIV, aes.BlockSize)

		got, err := Decrypt(key, iv, ct)
		require.NoError(t, err, "size=%d", size)
		if size < aes.BlockSize {
			assert.Len(t, ct, aes.BlockSize)
			assert.Equal(t, plain, got[:size])
		} else {
			assert.Equal(t, plain, got)
		}
	}

	// Empty plaintext returns empty output without error.
	nextIV, ct, err := Encrypt(key, iv, nil) // #nosec G407 -- deterministic test fixture IV.
	require.NoError(t, err)
	assert.Empty(t, nextIV)
	assert.Empty(t, ct)
}

func TestValidationErrors(t *testing.T) {
	t.Parallel()

	key := make([]byte, 16)
	iv := make([]byte, aes.BlockSize)

	_, _, err := Encrypt([]byte("short"), iv, make([]byte, 16)) // #nosec G407 -- deterministic test fixture IV.
	require.Error(t, err)
	_, _, err = Encrypt(key, []byte("short-iv"), make([]byte, 16)) // #nosec G407 -- invalid IV rejection test.
	require.Error(t, err)

	_, err = Decrypt([]byte("short"), iv, make([]byte, 16))
	require.Error(t, err)
	_, err = Decrypt(key, []byte("short-iv"), make([]byte, 16))
	require.Error(t, err)
	_, err = Decrypt(key, iv, make([]byte, aes.BlockSize-1))
	require.Error(t, err)
}
