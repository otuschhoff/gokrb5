package ndr

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"reflect"
	"testing"
)

func TestDecoderTracksCompleteInput(t *testing.T) {
	input := bytes.Repeat([]byte{0x01}, 5000)
	dec := NewDecoder(bytes.NewReader(input))

	if dec.size != len(input) {
		t.Fatalf("decoder input size = %d, want %d", dec.size, len(input))
	}
	if dec.r.Len() != len(input) {
		t.Fatalf("remaining input = %d, want %d", dec.r.Len(), len(input))
	}
}

func TestReadBytesRejectsUnavailableLength(t *testing.T) {
	dec := NewDecoder(bytes.NewReader([]byte{0x01}))

	if _, err := dec.readBytes(2); err == nil {
		t.Fatal("readBytes accepted a length larger than the remaining input")
	}
}

func TestDecoderBytesMatchesReader(t *testing.T) {
	t.Parallel()

	// Common and private headers, a referent, three raw bytes, one byte of
	// alignment padding, and a uint32.
	input := []byte{
		1, 0x10, 8, 0, 0xcc, 0xcc, 0xcc, 0xcc,
		16, 0, 0, 0, 0, 0, 0, 0,
		1, 0, 0, 0, 2, 3, 4, 0, 5, 0, 0, 0,
	}
	type result struct {
		Raw  fixedRawBytes
		Tail uint32
	}
	for end := range len(input) {
		var got, want result
		reader := NewDecoder(bytes.NewReader(input[:end]))
		direct := NewDecoderBytes(input[:end])
		wantErr, gotErr := reader.Decode(&want), direct.Decode(&got)
		if gotErr == nil || wantErr == nil || fmt.Sprint(gotErr) != fmt.Sprint(wantErr) ||
			!reflect.DeepEqual(got, want) {
			t.Fatalf("input length %d: slice decode = %+v, %v; reader decode = %+v, %v",
				end, got, gotErr, want, wantErr)
		}
	}
	var got result
	if err := NewDecoderBytes(input).Decode(&got); err != nil {
		t.Fatal(err)
	}
	clear(input)
	if !bytes.Equal(got.Raw, []byte{2, 3, 4}) || got.Tail != 5 {
		t.Fatalf("decoded value after clearing source = %+v", got)
	}
}

func TestDecodeSettableReflectValue(t *testing.T) {
	t.Parallel()

	const want = uint32(37)
	var got uint32
	dec := NewDecoderBytes(wrapNDRBody(littleEndianWords(want)))
	if err := dec.Decode(reflect.ValueOf(&got).Elem()); err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Fatalf("Decode settable value = %d, want %d", got, want)
	}
}

func TestReadBytesShortReadDoesNotAdvance(t *testing.T) {
	t.Parallel()

	dec := NewDecoderBytes([]byte{1, 2})
	if _, err := dec.readBytesView(SizeUint32); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("short read error = %v, want unexpected EOF", err)
	}
	got, err := dec.readBytes(SizeUint16)
	if err != nil || !bytes.Equal(got, []byte{1, 2}) {
		t.Fatalf("read after short read = %v, %v; want [1 2], nil", got, err)
	}
}

func TestDecoderDiscard(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		name string
		n    int
		left int
		err  error
	}{
		{name: "negative", n: -1, left: 3, err: bufio.ErrNegativeCount},
		{name: "zero", n: 0, left: 3, err: nil},
		{name: "partial", n: 1, left: 2, err: nil},
		{name: "exact", n: 3, left: 0, err: nil},
		{name: "short", n: 4, left: 0, err: io.EOF},
	} {
		t.Run(tt.name, func(t *testing.T) {
			dec := NewDecoderBytes([]byte{1, 2, 3})
			if err := dec.discard(tt.n); !errors.Is(err, tt.err) || dec.r.Len() != tt.left {
				t.Fatalf("discard(%d) = %v with %d left, want %v with %d left",
					tt.n, err, dec.r.Len(), tt.err, tt.left)
			}
		})
	}
}

func TestDecodeDeferredReferentsAcrossQueueOverflow(t *testing.T) {
	t.Parallel()

	const siblings = 20
	const nestedValue uint32 = 99
	var value struct {
		Head struct {
			Leaf uint32 `ndr:"pointer"`
		} `ndr:"pointer"`
		Siblings [siblings]struct {
			Value uint32 `ndr:"pointer"`
		}
	}

	// Queue the head and all siblings. The head's leaf must be decoded
	// before the first sibling, even though its pointer is encountered later.
	words := make([]uint32, 0, 2*siblings+3)
	for range siblings + 2 {
		words = append(words, 1)
	}
	words = append(words, nestedValue)
	for i := range siblings {
		words = append(words, uint32(i+1))
	}
	dec := NewDecoderBytes(wrapNDRBody(littleEndianWords(words...)))
	if err := dec.Decode(&value); err != nil {
		t.Fatal(err)
	}
	if value.Head.Leaf != nestedValue || dec.r.Len() != 0 {
		t.Fatalf("nested leaf = %d, bytes remaining = %d", value.Head.Leaf, dec.r.Len())
	}
	for i, sibling := range value.Siblings {
		if want := uint32(i + 1); sibling.Value != want {
			t.Fatalf("sibling %d = %d, want %d", i, sibling.Value, want)
		}
	}
}

func TestDeferredReferentTagMatchesGenericSerialization(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		name string
		tag  reflect.StructTag
	}{
		{name: "pointer only", tag: `ndr:"` + TagPointer + `"`},
		{name: "conformant", tag: `ndr:"` + TagPointer + `,` + TagConformant + `"`},
		{name: "conformant varying", tag: `ndr:"pointer,conformant,varying"`},
		{name: "other namespace", tag: `json:"value" ndr:"pointer,conformant"`},
		{name: "reordered", tag: `ndr:"conformant,pointer,varying"`},
		{name: "metadata", tag: `ndr:"pointer,conformant,varying,size:4"`},
		{name: "duplicate pointer and empty flag", tag: `ndr:"pointer,,pointer,conformant,varying"`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			parsed := parseTags(tt.tag)
			parsed.delete(TagPointer)
			want := parsed.StructTag()

			var queue deferredQueue
			target := reflect.ValueOf(new(uint32)).Elem()
			dec := newFillDecoder(littleEndianWords(0, 1, 7))
			for _, count := range []int{0, 1} {
				if ptr, err := dec.isPointer(target, tt.tag, &queue); err != nil || !ptr || queue.used != count {
					t.Fatalf("pointer: recognized=%t, err=%v, queued=%d, want %d", ptr, err, queue.used, count)
				}
			}
			if got := queue.inline[0].tag; got != want {
				t.Fatalf("queued tag = %q, want %q", got, want)
			}
			if next, err := dec.readUint32(); err != nil || next != 7 {
				t.Fatalf("following value = %d, err=%v; want 7", next, err)
			}
		})
	}
}

func TestDecodeNilReceiverAndRecoveredPanic(t *testing.T) {
	t.Parallel()

	var nilDec *Decoder
	var out uint32
	if err := nilDec.Decode(&out); err == nil {
		t.Fatal("nil Decoder.Decode succeeded")
	}

	input := []byte{
		1, 0x10, 8, 0, 0xcc, 0xcc, 0xcc, 0xcc,
		4, 0, 0, 0, 0, 0, 0, 0,
		1, 0, 0, 0, 7, 0, 0, 0,
	}
	var aliasTarget struct {
		Value fillAlias
	}
	if err := NewDecoderBytes(input).Decode(&aliasTarget); err == nil {
		t.Fatal("Decode into incompatible defined scalar did not return recovered error")
	}
}
