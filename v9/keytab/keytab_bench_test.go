package keytab

import (
	"encoding/hex"
	"testing"

	"github.com/otuschhoff/gokrb5/v9/internal/test/testdata"
)

func BenchmarkKeytabUnmarshal(b *testing.B) {
	raw, err := hex.DecodeString(testdata.KEYTAB_TESTUSER1_TEST_GOKRB5)
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	for b.Loop() {
		var kt Keytab
		if err := kt.Unmarshal(raw); err != nil {
			b.Fatal(err)
		}
	}
}
