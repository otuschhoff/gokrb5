package ndr

import (
	"encoding/binary"
	"errors"
	"io"
	"reflect"
	"strings"
	"testing"
)

const (
	scalarConformantTag = `ndr:"conformant"`
	initialString       = "untouched"
)

func TestFillScalarString(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		name   string
		offset uint32
		units  []uint16
		want   string
	}{
		{name: "empty", offset: 0, units: nil, want: ""},
		{name: "padding only", offset: 3, units: nil, want: "\x00\x00"},
		{name: "terminator only", offset: 0, units: []uint16{0}, want: ""},
		{name: "unterminated ASCII", offset: 0, units: []uint16{'O', 'K'}, want: "OK"},
		{
			name: "padding unicode and NULs", offset: 2,
			units: []uint16{'A', 0, 0x00e9, 0x6f22, 0xd83d, 0xde00, 0xd800, 'B', 0, 0},
			want:  "\x00\x00A\x00\u00e9\u6f22\ufffd\ufffd\ufffdB\x00",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			for _, order := range []binary.ByteOrder{binary.LittleEndian, binary.BigEndian} {
				t.Run(order.String(), func(t *testing.T) {
					for _, kind := range []string{varyingArrayKind, conformantVaryingArrayKind} {
						t.Run(kind, func(t *testing.T) {
							checkScalarString(t, order, kind, tt.offset, tt.units, tt.want)
						})
					}
				})
			}
		})
	}
}

func checkScalarString(t *testing.T, order binary.ByteOrder, kind string, offset uint32, units []uint16, want string) {
	t.Helper()

	// Simulate one preceding byte, alignment padding, and a following byte.
	data := make([]byte, 12+len(units)*SizeUint16+1)
	data[0] = 0xaa
	order.PutUint32(data[4:], offset)
	count := uint32(len(units)) // #nosec G115 -- test vectors are small.
	order.PutUint32(data[8:], count)
	for i, unit := range units {
		order.PutUint16(data[12+i*SizeUint16:], unit)
	}
	data[len(data)-1] = 0xfe
	dec := NewDecoderBytes(data)
	dec.ch.Endianness = order
	dec.r = dec.r[1:]
	var tag reflect.StructTag
	if kind == conformantVaryingArrayKind {
		tag = scalarConformantTag
		dec.conformantMax = []uint32{offset + count, 1}
	}
	var value string
	if err := dec.fillString(reflect.ValueOf(&value).Elem(), tag); err != nil {
		t.Fatal(err)
	}
	if dec.r.Len() != 1 || dec.r[0] != 0xfe {
		t.Fatalf("remaining input = %x, want fe", []byte(dec.r))
	}
	if kind == conformantVaryingArrayKind && (len(dec.conformantMax) != 1 || dec.conformantMax[0] != 1) {
		t.Fatalf("remaining conformant maxima = %v, want [1]", dec.conformantMax)
	}
	clear(data)
	if value != want {
		t.Fatalf("decoded string after clearing input = %q, want %q", value, want)
	}
}

func TestFillScalarStringErrors(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		name string
		data []byte
		max  []uint32
		tag  reflect.StructTag
		want string
		left int
		eof  error
	}{
		{
			name: "short count", data: append(littleEndianWords(0), 1), max: nil, tag: "",
			want: "actual count of uni-dimensional varying array: cannot read 4 bytes from 1 remaining NDR bytes",
			left: 1, eof: io.ErrUnexpectedEOF,
		},
		{
			name: "wide sum above input size", data: littleEndianWords(0xffffffff, 2), max: nil, tag: "",
			want: "varying array length 4294967297 exceeds NDR input size 8", left: 0, eof: nil,
		},
		{
			name: "above conformant maximum", data: littleEndianWords(2, 1), max: []uint32{2},
			tag: scalarConformantTag, want: "max count is less than the offset plus actual count", left: 0, eof: nil,
		},
		{
			name: "missing full unit", data: append(littleEndianWords(2, 2), 'A', 0), max: []uint32{4},
			tag:  scalarConformantTag,
			want: "could not fill index 3 of uni-dimensional conformant varying array: could not fill uint16",
			left: 0, eof: io.EOF,
		},
		{
			name: "partial unit", data: append(littleEndianWords(1, 2), 'A', 0, 'B'), max: nil, tag: "",
			want: "could not fill index 2 of uni-dimensional varying array: could not fill uint16",
			left: 1, eof: io.ErrUnexpectedEOF,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			dec := newFillDecoder(tt.data)
			dec.conformantMax = tt.max
			value := initialString
			err := dec.fillString(reflect.ValueOf(&value).Elem(), tt.tag)
			if err == nil || !strings.Contains(err.Error(), tt.want) || (tt.eof != nil && !errors.Is(err, tt.eof)) {
				t.Fatalf("fill = %v, want error containing %q with cause %v", err, tt.want, tt.eof)
			}
			if dec.r.Len() != tt.left || value != initialString {
				t.Fatalf("after failure: %d bytes left, value %q; want %d bytes and untouched",
					dec.r.Len(), value, tt.left)
			}
		})
	}
}

func TestFillDefinedStringKeepsReflectAssignment(t *testing.T) {
	t.Parallel()

	type definedString string
	value := definedString(initialString)
	dec := newFillDecoder(append(littleEndianWords(0, 1), 'A', 0, 0xfe))
	defer func() {
		if recover() == nil || value != initialString || dec.r.Len() != 1 {
			t.Errorf("expected assignment to panic after decoding, got value %q and %d remaining bytes", value, dec.r.Len())
		}
	}()
	if err := dec.fillString(reflect.ValueOf(&value).Elem(), ""); err != nil {
		t.Fatal(err)
	}
}
