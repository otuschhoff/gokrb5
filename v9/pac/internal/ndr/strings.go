package ndr

import (
	"encoding/binary"
	"fmt"
	"reflect"
	"strings"
	"unicode/utf8"
)

const (
	subStringArrayTag   = `ndr:"varying,X-subStringArray"`
	subStringArrayValue = "X-subStringArray"
)

func (dec *Decoder) readScalarString(conformant bool) (string, error) {
	offset, end, err := dec.readVaryingBounds(conformant)
	if err != nil {
		return "", err
	}
	count := end - offset
	// The count fields leave the payload aligned. Consume only complete
	// units on truncation, just as the element-by-element reader did.
	available := min(count, dec.r.Len()/SizeUint16)
	data, err := dec.readBytesView(available * SizeUint16)
	if err != nil {
		return "", err
	}
	if available != count {
		_, err := dec.readBytesView(SizeUint16)
		kind := varyingArrayKind
		if conformant {
			kind = conformantVaryingArrayKind
		}
		return "", fmt.Errorf("could not fill index %d of uni-dimensional %s array: could not fill uint16: %w",
			offset+available, kind, err)
	}
	return buildScalarString(dec.ch.Endianness, data, offset)
}

func buildScalarString(order binary.ByteOrder, data []byte, offset int) (string, error) {
	if len(data) == 0 {
		offset = max(0, offset-1)
	} else if last := len(data) - SizeUint16; order.Uint16(data[last:]) == 0 {
		data = data[:last]
	}

	// Preserve the historical per-unit conversion (including a replacement
	// rune for each surrogate), rather than combining UTF-16 surrogate pairs.
	size := uint64(offset) // #nosec G115 -- offset was validated by readVaryingBounds.
	for i := 0; i < len(data); i += SizeUint16 {
		width := utf8.RuneLen(rune(order.Uint16(data[i:])))
		if width < 0 {
			width = len("\ufffd")
		}
		size += uint64(width)
	}
	n, err := ndrUint64ToInt(size)
	if err != nil {
		return "", err
	}
	var result strings.Builder
	result.Grow(n)
	for range offset {
		result.WriteByte(0)
	}
	for i := 0; i < len(data); i += SizeUint16 {
		result.WriteRune(rune(order.Uint16(data[i:])))
	}
	return result.String(), nil
}

func (dec *Decoder) readStringsArray(v reflect.Value, tag reflect.StructTag, def *deferredQueue) error {
	d, _ := sliceDimensions(v.Type())
	ndrTag := parseTags(tag)
	if ndrTag.HasValue(TagConformant) {
		// Per-dimension maximum counts, consumed from the stream but unused.
		for range d {
			_ = dec.precedingMax()
		}
		// common max size
		_ = dec.precedingMax()
	}
	tag = reflect.StructTag(subStringArrayTag)
	err := dec.fillVaryingArray(v, tag, def)
	if err != nil {
		return fmt.Errorf("could not read string array: %w", err)
	}
	return nil
}
