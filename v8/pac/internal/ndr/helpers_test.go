package ndr

import (
	"bytes"
	"reflect"
	"slices"
	"strings"
	"testing"
)

type fixedRawBytes []byte

func (fixedRawBytes) Size(any) int { return 3 }

type invalidSizeBytes []byte

func (invalidSizeBytes) Size(any) string { return "three" }

func TestDimensionHelpers(t *testing.T) {
	checkDimensionTags(t)
	checkArrayDimensions(t)
	checkOtherDimensions(t)
	checkSubSlicesAndPermutations(t)
}

func checkDimensionTags(t *testing.T) {
	t.Helper()

	if got, err := intFromTag(``, "dimensions"); err != nil || got != 1 {
		t.Fatalf("default dimension = %d, %v", got, err)
	}
	if got, err := intFromTag(`ndr:"dimensions:3"`, "dimensions"); err != nil || got != 3 {
		t.Fatalf("tagged dimension = %d, %v", got, err)
	}
	if _, err := intFromTag(`ndr:"dimensions:invalid"`, "dimensions"); err == nil {
		t.Fatal("invalid dimension was accepted")
	}
}

func checkArrayDimensions(t *testing.T) {
	t.Helper()

	array := [2][3]uint16{}
	lengths, elementType := parseDimensions(reflect.ValueOf(array))
	if elementType == nil {
		t.Fatal("array element type is nil")
	}
	if !reflect.DeepEqual(lengths, []int{2, 3}) || elementType.Kind() != reflect.Uint16 {
		t.Fatalf("array dimensions = %v, %v", lengths, elementType)
	}
	lengths, elementType = parseDimensions(reflect.ValueOf(&array))
	if elementType == nil {
		t.Fatal("pointer array element type is nil")
	}
	if !reflect.DeepEqual(lengths, []int{2, 3}) || elementType.Kind() != reflect.Uint16 {
		t.Fatalf("pointer dimensions = %v, %v", lengths, elementType)
	}
}

func checkOtherDimensions(t *testing.T) {
	t.Helper()

	if lengths, elementType := parseDimensions(reflect.ValueOf(1)); lengths != nil || elementType != nil {
		t.Fatalf("scalar dimensions = %v, %v", lengths, elementType)
	}
	if lengths, elementType := parseDimensions(reflect.Value{}); lengths != nil || elementType != nil {
		t.Fatalf("invalid dimensions = %v, %v", lengths, elementType)
	}
	var nilArray *[2][3]uint16
	lengths, elementType := parseDimensions(reflect.ValueOf(nilArray))
	if elementType == nil || !reflect.DeepEqual(lengths, []int{2, 3}) || elementType.Kind() != reflect.Uint16 {
		t.Fatalf("nil pointer dimensions = %v, %v", lengths, elementType)
	}
	dimensions, base := sliceDimensions(reflect.TypeFor[*[][]uint32]())
	if dimensions != 2 || base.Kind() != reflect.Uint32 {
		t.Fatalf("slice dimensions = %d, %v", dimensions, base)
	}
}

func checkSubSlicesAndPermutations(t *testing.T) {
	t.Helper()

	makeSubSlices(reflect.Value{}, nil)
	value := reflect.MakeSlice(reflect.TypeFor[[][]uint8](), 2, 2)
	makeSubSlices(value, []int{3})
	if value.Index(0).Len() != 3 || value.Index(1).Len() != 3 {
		t.Fatalf("sub-slice lengths = %d, %d", value.Index(0).Len(), value.Index(1).Len())
	}
	permutations := multiDimensionalIndexPermutations([]int{2, 3})
	if len(permutations) != 6 || !reflect.DeepEqual(permutations[0], []int{0, 0}) {
		t.Fatalf("index permutations = %v", permutations)
	}
}

func TestDimensionResourceLimits(t *testing.T) {
	decoder := NewDecoder(bytes.NewReader(make([]byte, 10)))
	if err := decoder.validateDimensions([]int{2, 3}); err != nil {
		t.Fatalf("valid dimensions rejected: %v", err)
	}
	for _, dimensions := range [][]int{{-1}, {11}, {4, 4}} {
		if err := decoder.validateDimensions(dimensions); err == nil {
			t.Fatalf("invalid dimensions accepted: %v", dimensions)
		}
	}

	decoder.conformantMax = []uint32{3}
	if got := decoder.precedingMax(); got != 3 || decoder.resourceErr != nil {
		t.Fatalf("preceding maximum = %d, %v", got, decoder.resourceErr)
	}
	if got := decoder.precedingMax(); got != 0 || decoder.resourceErr == nil {
		t.Fatalf("missing maximum = %d, %v", got, decoder.resourceErr)
	}
	decoder.resourceErr = nil
	decoder.conformantMax = []uint32{11}
	if got := decoder.precedingMax(); got != 0 || decoder.resourceErr == nil {
		t.Fatalf("oversized maximum = %d, %v", got, decoder.resourceErr)
	}
}

func TestTagHelpers(t *testing.T) {
	tag := reflect.StructTag(`ndr:"pointer,conformant,size:4"`)
	parsed := parseTags(tag)
	if !parsed.HasValue(TagPointer) || !parsed.HasValue(TagConformant) || parsed.Map["size"] != "4" {
		t.Fatalf("parsed tags = %+v", parsed)
	}
	parsed.delete(TagPointer)
	parsed.delete("size")
	if parsed.HasValue(TagPointer) {
		t.Fatal("tag value was not deleted")
	}
	roundTrip := parseTags(parsed.StructTag())
	if !roundTrip.HasValue(TagConformant) || roundTrip.HasValue(TagPointer) || len(roundTrip.Map) != 0 {
		t.Fatalf("round-tripped tags = %+v", roundTrip)
	}
}

func TestTagFlagOrderAndDeletion(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		name string
		tag  reflect.StructTag
		want reflect.StructTag
	}{
		{name: "three flags", tag: `ndr:"pointer,conformant,varying,size:4"`, want: `ndr:"conformant,varying"`},
		{name: "four flags", tag: `ndr:"pointer,unknown,,tail,size:4"`, want: `ndr:"unknown,,tail"`},
		{name: "overflow", tag: `ndr:"pointer,unknown,,pointer,tail,size:4"`, want: `ndr:"unknown,,pointer,tail"`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			parsed := parseTags(tt.tag)
			roundTrip := parseTags(parsed.StructTag())
			if !slices.Equal(roundTrip.flags(), parsed.flags()) || roundTrip.Map["size"] != "4" {
				t.Fatalf("round-tripped tags = %+v, want %+v", roundTrip, parsed)
			}
			parsed.delete(TagPointer)
			parsed.delete("size")
			if got := parsed.StructTag(); got != tt.want {
				t.Fatalf("tags after deletion = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestStringAndRawByteHelpers(t *testing.T) {
	checkUTF16Strings(t)
	checkRawByteHelpers(t)
}

func TestAddSizeToTagWithoutKeyValueEntries(t *testing.T) {
	t.Parallel()

	tag, err := addSizeToTag(reflect.ValueOf(struct{}{}), reflect.ValueOf(fixedRawBytes{}), `ndr:"conformant"`)
	if err != nil {
		t.Fatal(err)
	}
	parsed := parseTags(tag)
	if !parsed.HasValue(TagConformant) || parsed.Map["size"] != "3" {
		t.Fatalf("tag with computed size = %q", tag)
	}
}

func checkUTF16Strings(t *testing.T) {
	t.Helper()

	if got := uint16SliceToString([]uint16{'O', 'K', 0}); got != "OK" {
		t.Fatalf("terminated string = %q", got)
	}
	if got := uint16SliceToString([]uint16{'O', 'K'}); got != "OK" {
		t.Fatalf("unterminated string = %q", got)
	}
	if got := uint16SliceToString(nil); got != "" {
		t.Fatalf("empty string = %q", got)
	}
}

func checkRawByteHelpers(t *testing.T) {
	t.Helper()

	parent := reflect.ValueOf(struct{}{})
	if size, err := rawBytesSize(parent, reflect.ValueOf(fixedRawBytes{})); err != nil || size != 3 {
		t.Fatalf("raw byte size = %d, %v", size, err)
	}
	if _, err := rawBytesSize(parent, reflect.ValueOf([]byte{})); err == nil {
		t.Fatal("missing Size method was accepted")
	}
	if _, err := rawBytesSize(parent, reflect.ValueOf(invalidSizeBytes{})); err == nil {
		t.Fatal("non-integer Size result was accepted")
	}

	value := fixedRawBytes{}
	decoder := NewDecoder(bytes.NewReader([]byte{1, 2, 3}))
	if err := decoder.readRawBytes(reflect.ValueOf(&value).Elem(), `ndr:"size:3"`); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(value, fixedRawBytes{1, 2, 3}) {
		t.Fatalf("raw bytes = %v", value)
	}
	for _, tag := range []reflect.StructTag{``, `ndr:"size:invalid"`, `ndr:"size:4"`} {
		decoder := NewDecoder(bytes.NewReader([]byte{1, 2, 3}))
		if err := decoder.readRawBytes(reflect.ValueOf(&value).Elem(), tag); err == nil {
			t.Fatalf("invalid raw byte tag %q was accepted", tag)
		}
	}
}

func TestMalformedError(t *testing.T) {
	err := Errorf("invalid field %d", 7)
	if got := err.Error(); !strings.Contains(got, "malformed NDR stream") || !strings.Contains(got, "invalid field 7") {
		t.Fatalf("error = %q", got)
	}
}
