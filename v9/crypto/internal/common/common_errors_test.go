package common_test

import (
	"errors"
	"testing"

	"github.com/otuschhoff/gokrb5/v9/crypto"
	"github.com/otuschhoff/gokrb5/v9/crypto/etype"
	"github.com/otuschhoff/gokrb5/v9/crypto/internal/common"
	"github.com/otuschhoff/gokrb5/v9/iana/etypeid"
)

type failedDerivation struct {
	etype.EType
	cause error
}

func (f failedDerivation) DeriveKey([]byte, []byte) ([]byte, error) { return nil, f.cause }

func TestGetHashRetainsDerivationError(t *testing.T) {
	base, err := crypto.GetEtype(etypeid.AES128_CTS_HMAC_SHA1_96)
	if err != nil {
		t.Fatal(err)
	}
	cause := errors.New("injected key derivation failure")
	_, err = common.GetHash(nil, nil, nil, failedDerivation{EType: base, cause: cause})
	if !errors.Is(err, cause) {
		t.Fatalf("GetHash error = %v", err)
	}
}

func TestVerifyChecksumFailsClosedOnDerivationError(t *testing.T) {
	base, err := crypto.GetEtype(etypeid.AES128_CTS_HMAC_SHA1_96)
	if err != nil {
		t.Fatal(err)
	}
	failing := failedDerivation{EType: base, cause: errors.New("injected key derivation failure")}
	if common.VerifyChecksum(nil, []byte{}, []byte("msg"), 1, failing) {
		t.Fatal("VerifyChecksum accepted empty checksum when key derivation failed")
	}
}
