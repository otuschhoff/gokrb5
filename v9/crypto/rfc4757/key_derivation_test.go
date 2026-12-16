package rfc4757

import (
	"encoding/hex"
	"testing"

	"github.com/stretchr/testify/assert"
	// #nosec G506 -- independent MD4 reference check for RFC 4757 UTF-16LE test vector.
	//nolint:staticcheck // MD4 is required solely for legacy RFC 4757 test verification.
	"golang.org/x/crypto/md4"
)

const (
	testPassword = "foo"
	testKey      = "ac8e657f83df82beea5d43bdaf7800cc"
)

func TestStringToKey(t *testing.T) {
	t.Parallel()
	kb, err := StringToKey([]byte(testPassword))
	if err != nil {
		t.Fatalf("Error deriving key from string: %v", err)
	}
	k := hex.EncodeToString(kb)
	assert.Equal(t, testKey, k, "Key not as expected")
}

func TestStringToKeyUnicodeUTF16LE(t *testing.T) {
	t.Parallel()

	// "café" in UTF-16LE is: 'c'(0x0063), 'a'(0x0061), 'f'(0x0066), 'é'(0x00e9)
	h := md4.New() // #nosec G406 -- RFC 4757 reference digest.
	h.Write([]byte{0x63, 0x00, 0x61, 0x00, 0x66, 0x00, 0xe9, 0x00})
	want := h.Sum(nil)

	got, err := StringToKey([]byte("café"))
	if err != nil {
		t.Fatalf("StringToKey(café) error: %v", err)
	}
	assert.Equal(t, want, got)
}
