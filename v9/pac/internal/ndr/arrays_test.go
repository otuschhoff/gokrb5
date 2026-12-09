package ndr

import (
	"reflect"
	"slices"
	"testing"
)

func TestParseDimensionsWithScratch(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		name  string
		value any
		want  []int
	}{
		{name: "first slice supplies inner length", value: [][]uint16{{1, 2}, {3}}, want: []int{2, 2}},
		{name: "empty outer slice", value: [][2][3]uint16{}, want: []int{0, 2, 3}},
		{name: "empty inner slice", value: [2][]uint16{}, want: []int{2, 0}},
		{name: "scratch overflow", value: [1][2][3][4][5]uint16{}, want: []int{1, 2, 3, 4, 5}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var scratch [4]int
			got, base := parseDimensions(reflect.ValueOf(tt.value), scratch[:0])
			if !slices.Equal(got, tt.want) || base != reflect.TypeFor[uint16]() {
				t.Fatalf("shape = %v of %v, want %v of uint16", got, base, tt.want)
			}
		})
	}
}

func TestDecodeFixedArrayBeyondDimensionScratch(t *testing.T) {
	t.Parallel()

	var value struct {
		Array [1][1][2][1][2]uint32
		Tail  uint32
	}
	dec := NewDecoderBytes(wrapNDRBody(littleEndianWords(7, 8, 9, 10, 11)))
	if err := dec.Decode(&value); err != nil {
		t.Fatal(err)
	}
	if got, want := value.Array[0][0], [2][1][2]uint32{{{7, 8}}, {{9, 10}}}; got != want {
		t.Fatalf("decoded array = %v, want %v", got, want)
	}
	if value.Tail != 11 || dec.r.Len() != 0 {
		t.Fatalf("tail = %d, bytes remaining = %d; want 11 and 0", value.Tail, dec.r.Len())
	}
}
