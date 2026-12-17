// Package ndr provides the ability to unmarshal NDR encoded byte steams into Go data structures
package ndr

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"reflect"
	"strings"
)

// Struct tag values
const (
	TagConformant = "conformant"
	TagVarying    = "varying"
	TagPointer    = "pointer"
	TagPipe       = "pipe"
)

// Decoder unmarshals NDR byte stream data into a Go struct representation
type Decoder struct {
	r             byteCursor    // unread input
	size          int           // initial size of the input
	ch            CommonHeader  // NDR common header
	ph            PrivateHeader // NDR private header
	conformantMax []uint32      // conformant max values that were moved to the beginning of the structure
	conformantBuf [8]uint32     // inline backing storage for common conformant counts
	current       []string      // keeps track of the current field being populated
	resourceErr   error
	initErr       error
}

type deferredPtr struct {
	v   reflect.Value
	tag reflect.StructTag
}

// deferredQueue keeps common PAC queues inline. Overflow stores only the tail
// so growing it never copies the inline entries.
type deferredQueue struct {
	inline   [16]deferredPtr
	used     int
	overflow []deferredPtr
}

func (q *deferredQueue) push(p deferredPtr) {
	if q.used < len(q.inline) {
		q.inline[q.used] = p
		q.used++
		return
	}
	q.overflow = append(q.overflow, p)
}

type byteCursor []byte

func (r *byteCursor) Len() int { return len(*r) }

func (r *byteCursor) Read(b []byte) (int, error) {
	if len(*r) == 0 {
		return 0, io.EOF
	}
	n := copy(b, *r)
	*r = (*r)[n:]
	return n, nil
}

func (r *byteCursor) ReadByte() (byte, error) {
	if len(*r) == 0 {
		return 0, io.EOF
	}
	b := (*r)[0]
	*r = (*r)[1:]
	return b, nil
}

const maxNDRStreamSize = 16 << 20

// NewDecoder creates a new instance of a NDR Decoder.
func NewDecoder(r io.Reader) *Decoder {
	b, err := io.ReadAll(io.LimitReader(r, maxNDRStreamSize+1))
	if err == nil && int64(len(b)) > maxNDRStreamSize {
		err = Errorf("NDR stream exceeds %d bytes", maxNDRStreamSize)
		b = nil
	}
	dec := NewDecoderBytes(b)
	dec.initErr = err
	return dec
}

// NewDecoderBytes borrows b without copying it. Keep b unchanged while the
// decoder is in use. Decoded values do not alias b.
func NewDecoderBytes(b []byte) *Decoder {
	dec := new(Decoder)
	dec.size = len(b)
	dec.r = b
	return dec
}

// Decode unmarshals the NDR encoded bytes into the pointer of a struct provided.
func (dec *Decoder) Decode(s any) error {
	if dec == nil {
		return Errorf("NDR decoder is nil")
	}
	var err error
	runDecodeRecover(func() error { return dec.decode(s) }, &err)
	return err
}

func runDecodeRecover(fn func() error, dst *error) {
	defer func() {
		if r := recover(); r != nil {
			*dst = Errorf("NDR decode panic: %v", r)
		}
	}()
	*dst = fn()
}

func (dec *Decoder) decode(s any) error {
	target := getReflectValue(s)
	if !target.IsValid() || !target.CanSet() {
		return Errorf("NDR decode target must be a non-nil pointer or settable reflect.Value")
	}
	if dec.initErr != nil {
		return fmt.Errorf("could not read NDR input: %w", dec.initErr)
	}
	err := dec.readCommonHeader()
	if err != nil {
		return err
	}
	err = dec.readPrivateHeader()
	if err != nil {
		return err
	}
	err = dec.discard(SizePtr) // Skip the RPC unique pointer referent.
	if err != nil {
		return Errorf("unable to process byte stream: %w", err)
	}

	return dec.process(target, "")
}

func (dec *Decoder) process(v reflect.Value, tag reflect.StructTag) error {
	// Scan for conformant fields as their max counts are moved to the beginning
	// http://pubs.opengroup.org/onlinepubs/9629399/chap14.htm#tagfcjh_37
	err := dec.scanConformantArrays(v, tag)
	if err != nil {
		return err
	}
	// Recursively fill the struct fields
	var localDef deferredQueue
	err = dec.fill(v, tag, &localDef)
	if err != nil {
		return Errorf("could not decode: %w", err)
	}
	if dec.resourceErr != nil {
		return dec.resourceErr
	}
	// Read any deferred referents associated with pointers
	for _, pending := range [2][]deferredPtr{localDef.inline[:localDef.used], localDef.overflow} {
		for _, p := range pending {
			err = dec.process(p.v, p.tag)
			if err != nil {
				return fmt.Errorf("could not decode deferred referent: %w", err)
			}
		}
	}
	return nil
}

// scanConformantArrays scans the structure for embedded conformant fields and captures the maximum element counts for
// dimensions of the array that are moved to the beginning of the structure.
func (dec *Decoder) scanConformantArrays(v reflect.Value, tag reflect.StructTag) error {
	if len(dec.conformantMax) == 0 {
		dec.conformantMax = dec.conformantBuf[:0]
	}
	err := dec.conformantScan(v, tag)
	if err != nil {
		return fmt.Errorf("failed to scan for embedded conformant arrays: %w", err)
	}
	for i := range dec.conformantMax {
		dec.conformantMax[i], err = dec.readUint32()
		if err != nil {
			return fmt.Errorf("could not read preceding conformant max count index %d: %w", i, err)
		}
	}
	return nil
}

// conformantScan inspects the structure's fields for whether they are conformant.
func (dec *Decoder) conformantScan(v reflect.Value, tag reflect.StructTag) error {
	ndrTag := parseTags(tag)
	if ndrTag.HasValue(TagPointer) {
		return nil
	}
	if v.Kind() != reflect.Struct {
		dec.noteConformantValue(v, ndrTag)
		return nil
	}
	for i := range v.NumField() {
		if err := dec.conformantScan(v.Field(i), v.Type().Field(i).Tag); err != nil {
			return err
		}
	}
	return nil
}

// noteConformantValue reserves one maximum-count slot for each conformant
// dimension in v. String arrays have an additional shared string maximum.
func (dec *Decoder) noteConformantValue(v reflect.Value, tag tags) {
	if !tag.HasValue(TagConformant) {
		return
	}
	switch v.Kind() {
	case reflect.String:
		dec.conformantMax = append(dec.conformantMax, 0)
	case reflect.Slice:
		dimensions, base := sliceDimensions(v.Type())
		for range dimensions {
			dec.conformantMax = append(dec.conformantMax, 0)
		}
		if base.Kind() == reflect.String {
			dec.conformantMax = append(dec.conformantMax, 0)
		}
	case reflect.Invalid, reflect.Bool, reflect.Int, reflect.Int8, reflect.Int16,
		reflect.Int32, reflect.Int64, reflect.Uint, reflect.Uint8, reflect.Uint16,
		reflect.Uint32, reflect.Uint64, reflect.Uintptr, reflect.Float32,
		reflect.Float64, reflect.Complex64, reflect.Complex128, reflect.Array,
		reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer,
		reflect.Struct, reflect.UnsafePointer:
		return
	}
}

func (dec *Decoder) isPointer(v reflect.Value, tag reflect.StructTag, def *deferredQueue) (bool, error) {
	// Pointer so defer filling the referent
	ndrTag := parseTags(tag)
	if ndrTag.HasValue(TagPointer) {
		p, err := dec.readUint32()
		if err != nil {
			return true, fmt.Errorf("could not read pointer: %w", err)
		}
		if p != 0 {
			// if pointer is not zero add to the deferred items at end of stream
			def.push(deferredPtr{v: v, tag: deferredReferentTag(tag, &ndrTag)})
		}
		return true, nil
	}
	return false, nil
}

func getReflectValue(s any) reflect.Value {
	var v reflect.Value
	if r, ok := s.(reflect.Value); ok {
		v = r
	} else if reflect.ValueOf(s).Kind() == reflect.Pointer {
		v = reflect.ValueOf(s).Elem()
	}
	return v
}

// fill populates fields with values from the NDR byte stream.
func (dec *Decoder) fill(v reflect.Value, tag reflect.StructTag, localDef *deferredQueue) error {
	//// Pointer so defer filling the referent
	ptr, err := dec.isPointer(v, tag, localDef)
	if err != nil {
		return fmt.Errorf("could not process struct field(%s): %w", strings.Join(dec.current, "/"), err)
	}
	if ptr {
		return nil
	}

	// Populate the value from the byte stream
	switch v.Kind() {
	case reflect.Struct:
		return dec.fillStruct(v, localDef)
	case reflect.Bool, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64,
		reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64, reflect.Float32, reflect.Float64:
		return dec.fillScalar(v)
	case reflect.String:
		return dec.fillString(v, tag)
	case reflect.Array:
		return dec.fillFixedArray(v, tag, localDef)
	case reflect.Slice:
		return dec.fillSlice(v, tag, localDef)
	case reflect.Invalid, reflect.Int, reflect.Uint, reflect.Uintptr,
		reflect.Complex64, reflect.Complex128, reflect.Chan, reflect.Func,
		reflect.Interface, reflect.Map, reflect.Pointer, reflect.UnsafePointer:
	}
	return errors.New("unsupported type")
}

// discard matches bufio.Reader.Discard: a short skip consumes the remaining bytes.
func (dec *Decoder) discard(n int) error {
	if n < 0 {
		return bufio.ErrNegativeCount
	}
	skip := min(n, dec.r.Len())
	dec.r = dec.r[skip:]
	if skip != n {
		return io.EOF
	}
	return nil
}

// readBytes returns an owned copy of bytes from the NDR byte stream.
func (dec *Decoder) readBytes(n int) ([]byte, error) {
	b, err := dec.readBytesView(n)
	if err != nil {
		return nil, err
	}
	result := make([]byte, len(b))
	copy(result, b)
	return result, nil
}

// readBytesView borrows input for immediate consumption, not for decoded fields.
func (dec *Decoder) readBytesView(n int) ([]byte, error) {
	if n < 0 {
		return nil, fmt.Errorf("cannot read a negative NDR byte count: %d", n)
	}
	if remaining := dec.r.Len(); n > remaining {
		cause := io.ErrUnexpectedEOF
		if remaining == 0 {
			cause = io.EOF
		}
		return nil, fmt.Errorf("cannot read %d bytes from %d remaining NDR bytes: %w", n, remaining, cause)
	}
	b := dec.r[:n:n]
	dec.r = dec.r[n:]
	return b, nil
}
