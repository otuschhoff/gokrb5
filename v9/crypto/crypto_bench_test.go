package crypto

import (
	"testing"

	"github.com/otuschhoff/gokrb5/v9/iana/etypeid"
)

func BenchmarkAES256CTSEncryptDecrypt(b *testing.B) {
	et, err := GetEtype(etypeid.AES256_CTS_HMAC_SHA1_96)
	if err != nil {
		b.Fatal(err)
	}
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 1)
	}
	plaintext := make([]byte, 512)
	for i := range plaintext {
		plaintext[i] = byte(i)
	}

	b.ReportAllocs()
	for b.Loop() {
		_, ciphertext, encErr := et.EncryptMessage(key, plaintext, 2)
		if encErr != nil {
			b.Fatal(encErr)
		}
		if _, decErr := et.DecryptMessage(key, ciphertext, 2); decErr != nil {
			b.Fatal(decErr)
		}
	}
}
