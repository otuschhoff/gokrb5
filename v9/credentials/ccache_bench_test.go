package credentials

import (
	"encoding/hex"
	"testing"

	"github.com/otuschhoff/gokrb5/v9/internal/test/testdata"
)

func BenchmarkCCacheUnmarshal(b *testing.B) {
	fixtures := []struct {
		name string
		hex  string
	}{
		{name: "V4TGT", hex: testdata.CCACHE_V4_KINIT_PASSWORD},
		{name: "V4ServiceTicket", hex: testdata.CCACHE_V4_WITH_SERVICE_TICKET},
	}
	for _, fixture := range fixtures {
		b.Run(fixture.name, func(b *testing.B) {
			data, err := hex.DecodeString(fixture.hex)
			if err != nil {
				b.Fatal(err)
			}
			b.ReportAllocs()
			for b.Loop() {
				var cache CCache
				if err := cache.Unmarshal(data); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
