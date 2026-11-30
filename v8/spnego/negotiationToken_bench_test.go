package spnego

import (
	"encoding/hex"
	"testing"
)

func BenchmarkUnmarshalNegToken(b *testing.B) {
	fixtures := []struct {
		name string
		hex  string
	}{
		{name: "Init", hex: testNegTokenInit},
		{name: "Resp", hex: testNegTokenResp},
	}
	for _, fixture := range fixtures {
		b.Run(fixture.name, func(b *testing.B) {
			data, err := hex.DecodeString(fixture.hex)
			if err != nil {
				b.Fatal(err)
			}
			b.ReportAllocs()
			for b.Loop() {
				if _, _, err := UnmarshalNegToken(data); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
