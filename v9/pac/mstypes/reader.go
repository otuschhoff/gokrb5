package mstypes

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"io"
)

// Byte sizes of primitive types
const (
	SizeBool   = 1
	SizeChar   = 1
	SizeUint8  = 1
	SizeUint16 = 2
	SizeUint32 = 4
	SizeUint64 = 8
	SizeEnum   = 2
	SizeSingle = 4
	SizeDouble = 8
	SizePtr    = 4
)

// Reader reads simple byte stream data into a Go representations
type Reader struct {
	r *bufio.Reader // source of the data
}

// NewReader creates a new instance of a simple Reader.
func NewReader(r io.Reader) *Reader {
	reader := new(Reader)
	reader.r = bufio.NewReader(r)
	return reader
}

// Read reads up to len(p) bytes from the underlying stream.
func (r *Reader) Read(p []byte) (int, error) {
	n, err := r.r.Read(p)
	if err != nil {
		return n, fmt.Errorf("read mstypes stream: %w", err)
	}
	return n, nil
}

// Uint8 reads a single unsigned byte.
func (r *Reader) Uint8() (uint8, error) {
	b, err := r.r.ReadByte()
	if err != nil {
		return 0, fmt.Errorf("read uint8: %w", err)
	}
	return b, nil
}

// Uint16 reads a little-endian uint16.
func (r *Reader) Uint16() (uint16, error) {
	b, err := r.ReadBytes(SizeUint16)
	if err != nil {
		return 0, err
	}
	return binary.LittleEndian.Uint16(b), nil
}

// Uint32 reads a little-endian uint32.
func (r *Reader) Uint32() (uint32, error) {
	b, err := r.ReadBytes(SizeUint32)
	if err != nil {
		return 0, err
	}
	return binary.LittleEndian.Uint32(b), nil
}

// Uint64 reads a little-endian uint64.
func (r *Reader) Uint64() (uint64, error) {
	b, err := r.ReadBytes(SizeUint64)
	if err != nil {
		return 0, err
	}
	return binary.LittleEndian.Uint64(b), nil
}

// FileTime reads a Windows FILETIME structure.
func (r *Reader) FileTime() (FileTime, error) {
	var f FileTime
	var err error
	f.LowDateTime, err = r.Uint32()
	if err != nil {
		return f, err
	}
	f.HighDateTime, err = r.Uint32()
	if err != nil {
		return f, err
	}
	return f, nil
}

// UTF16String returns a string that is UTF16 encoded in a byte slice. n is the number of bytes representing the string.
func (r *Reader) UTF16String(n int) (string, error) {
	// Length divided by 2 as each rune is 16 bits = 2 bytes.
	s := make([]rune, n/2)
	for i := range s {
		u, err := r.Uint16()
		if err != nil {
			return "", err
		}
		s[i] = rune(u)
	}
	return string(s), nil
}

// ReadBytes returns n bytes from the NDR byte stream.
func (r *Reader) ReadBytes(n int) ([]byte, error) {
	b := make([]byte, n)
	m, err := r.r.Read(b)
	if err != nil || m != n {
		return b, fmt.Errorf("error reading bytes from stream: %w", err)
	}
	return b, nil
}
