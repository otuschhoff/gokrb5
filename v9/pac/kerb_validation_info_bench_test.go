package pac

import (
	"encoding/hex"
	"testing"

	"github.com/otuschhoff/gokrb5/v9/internal/test/testdata"
)

func BenchmarkKerbValidationInfoUnmarshal(b *testing.B) {
	fixtures := []struct {
		name string
		hex  string
	}{
		{name: "MicrosoftExample", hex: testdata.MarshaledPAC_Kerb_Validation_Info_MS},
		{name: "TestRealm", hex: testdata.MarshaledPAC_Kerb_Validation_Info},
	}
	for _, fixture := range fixtures {
		b.Run(fixture.name, func(b *testing.B) {
			data, err := hex.DecodeString(fixture.hex)
			if err != nil {
				b.Fatal(err)
			}
			b.ReportAllocs()
			for b.Loop() {
				var info KerbValidationInfo
				if err := info.Unmarshal(data); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
