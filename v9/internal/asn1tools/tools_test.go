package asn1tools

import (
	"bytes"
	"encoding/asn1"
	"testing"
)

func TestMarshalLengthBytes(t *testing.T) {
	tests := []struct {
		name   string
		length int
		want   []byte
	}{
		{name: "negative", length: -1, want: nil},
		{name: "zero", length: 0, want: []byte{0}},
		{name: "largest short form", length: 127, want: []byte{127}},
		{name: "smallest long form", length: 128, want: []byte{0x81, 0x80}},
		{name: "first two octet length", length: 256, want: []byte{0x82, 0x01, 0x00}},
		{name: "last two octet length", length: 65535, want: []byte{0x82, 0xff, 0xff}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got := MarshalLengthBytes(test.length)
			if !bytes.Equal(got, test.want) || (got == nil) != (test.want == nil) {
				t.Errorf("MarshalLengthBytes(%d) = %#v, want %#v", test.length, got, test.want)
			}
		})
	}
}

func TestASNLengthHeader(t *testing.T) {
	tests := []struct {
		name       string
		encoded    []byte
		wantLength int
		wantHeader int
	}{
		{name: "short", encoded: []byte{0x30, 0x7f}, wantLength: 127, wantHeader: 1},
		{name: "long one byte", encoded: []byte{0x30, 0x81, 0x80}, wantLength: 128, wantHeader: 2},
		{name: "long two bytes", encoded: []byte{0x30, 0x82, 0x01, 0x00}, wantLength: 256, wantHeader: 3},
		{name: "missing header", encoded: []byte{0x30}, wantLength: 0, wantHeader: 0},
		{name: "indefinite", encoded: []byte{0x30, 0x80}, wantLength: 0, wantHeader: 0},
		{name: "truncated long form", encoded: []byte{0x30, 0x82, 0x01}, wantLength: 0, wantHeader: 0},
		{
			name:       "oversized long form",
			encoded:    append([]byte{0x30, 0x89}, bytes.Repeat([]byte{0xff}, 9)...),
			wantLength: 0,
			wantHeader: 0,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := GetLengthFromASN(test.encoded); got != test.wantLength {
				t.Errorf("GetLengthFromASN() = %d, want %d", got, test.wantLength)
			}
			if got := GetNumberBytesInLengthHeader(test.encoded); got != test.wantHeader {
				t.Errorf("GetNumberBytesInLengthHeader() = %d, want %d", got, test.wantHeader)
			}
		})
	}
}

func TestAddASNAppTag(t *testing.T) {
	payload, err := asn1.Marshal(42)
	if err != nil {
		t.Fatal(err)
	}
	const tag = 14
	encoded := AddASNAppTag(payload, tag)
	var raw asn1.RawValue
	rest, err := asn1.Unmarshal(encoded, &raw)
	if err != nil {
		t.Fatal(err)
	}
	isApplicationWrapper := raw.Class == asn1.ClassApplication && raw.IsCompound && raw.Tag == tag
	if !isApplicationWrapper || len(rest) != 0 || !bytes.Equal(raw.Bytes, payload) {
		t.Fatalf("application wrapper = %#v, trailing bytes = %x", raw, rest)
	}
}

func TestMarshalGeneralString(t *testing.T) {
	type inner struct {
		NameType   int32    `asn1:"explicit,tag:0"`
		NameString []string `asn1:"generalstring,explicit,tag:1"`
	}
	type outer struct {
		Realm    string `asn1:"generalstring,explicit,tag:0"`
		Optional string `asn1:"generalstring,optional,explicit,tag:1"`
		Name     inner  `asn1:"explicit,tag:2"`
	}
	want := outer{
		Realm: "EXAMPLE.COM",
		Name:  inner{NameType: 1, NameString: []string{"HTTP", "host.example.com"}},
	}
	der, err := Marshal(want)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(der, []byte{asn1.TagGeneralString, byte(len("EXAMPLE.COM"))}) {
		t.Fatalf("DER output did not encode Realm as GeneralString: %x", der)
	}
	var got outer
	rest, err := asn1.Unmarshal(der, &got)
	if err != nil || len(rest) != 0 {
		t.Fatalf("stdlib asn1.Unmarshal failed: err=%v rest=%x", err, rest)
	}
	if got.Realm != want.Realm || got.Optional != "" ||
		got.Name.NameType != want.Name.NameType ||
		len(got.Name.NameString) != 2 || got.Name.NameString[0] != "HTTP" || got.Name.NameString[1] != "host.example.com" {
		t.Fatalf("round-trip mismatch: got=%+v want=%+v", got, want)
	}
}
