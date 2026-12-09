package messages

import (
	"encoding/hex"
	"testing"

	"github.com/otuschhoff/gokrb5/v9/internal/test/testdata"
)

func BenchmarkAPReqUnmarshal(b *testing.B) {
	raw, err := hex.DecodeString(testdata.MarshaledKRB5ap_req)
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	for b.Loop() {
		var req APReq
		if err := req.Unmarshal(raw); err != nil {
			b.Fatal(err)
		}
	}
}
