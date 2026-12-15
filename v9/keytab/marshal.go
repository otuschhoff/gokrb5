package keytab

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/otuschhoff/gokrb5/v9/internal/fileio"
)

// Read reads and unmarshals a keytab from r.
func (kt *Keytab) Read(r io.Reader) error {
	b, err := fileio.ReadLimited(r, maxKeytabFileSize)
	if err != nil {
		return fmt.Errorf("read keytab stream: %w", err)
	}
	return kt.Unmarshal(b)
}

// Marshal keytab into byte slice
func (kt *Keytab) Marshal() ([]byte, error) {
	b := []byte{keytabFirstByte, kt.version}
	endian := kt.byteOrder
	if endian == nil || kt.version == keytabVersion2 {
		endian = binary.BigEndian
	}
	for _, e := range kt.Entries {
		eb, err := e.marshal(int(kt.version), endian)
		if err != nil {
			return b, err
		}
		b = append(b, eb...)
	}
	return b, nil
}

// Write marshals the keytab to w and returns the number of bytes written.
// If w reports a short write without an error, Write returns an error wrapping io.ErrShortWrite.
func (kt *Keytab) Write(w io.Writer) (int, error) {
	b, err := kt.Marshal()
	if err != nil {
		return 0, fmt.Errorf("error marshaling keytab: %w", err)
	}
	n, err := w.Write(b)
	if err != nil {
		return n, fmt.Errorf("write keytab stream: %w", err)
	}
	if n != len(b) {
		return n, fmt.Errorf("write keytab stream: %w", io.ErrShortWrite)
	}
	return n, nil
}

// Unmarshal byte slice of Keytab data into Keytab type.
func (kt *Keytab) Unmarshal(b []byte) error {
	kt.Entries = nil
	hasRecords, err := kt.unmarshalHeader(b)
	if err != nil {
		return err
	}
	if !hasRecords {
		return nil
	}
	return kt.unmarshalRecords(b)
}

// unmarshalHeader validates the two-byte keytab header, records the format
// version and byte order, and reports whether record bytes follow the header.
func (kt *Keytab) unmarshalHeader(b []byte) (bool, error) {
	if len(b) < keytabHeaderSize {
		return false, fmt.Errorf("byte array is less than 2 bytes: %d", len(b))
	}

	// The first byte of the file always has the value 5
	if b[0] != keytabFirstByte {
		return false, errors.New("invalid keytab data. First byte does not equal 5")
	}
	// Get keytab version
	// The 2nd byte contains the version number (1 or 2)
	kt.version = b[1]
	if kt.version != keytabVersion1 && kt.version != keytabVersion2 {
		return false, errors.New("invalid keytab data. Keytab version is neither 1 nor 2")
	}
	kt.byteOrder = keytabByteOrder(b, kt.version)
	return len(b) > keytabHeaderSize, nil
}

// keytabByteOrder determines the record byte order. Version 1 of the file
// format uses native byte order for integer representations and version 2
// always uses big-endian byte order, except that a version 1 file whose first
// record length is invalid in native order but valid in the other order uses
// the other order.
func keytabByteOrder(b []byte, version uint8) binary.ByteOrder {
	if version != keytabVersion1 {
		return binary.BigEndian
	}
	if firstRecordLengthValid(b, binary.NativeEndian) {
		return binary.NativeEndian
	}
	other := binary.ByteOrder(binary.BigEndian)
	if binary.NativeEndian.Uint16([]byte{0, 1}) == 1 {
		other = binary.LittleEndian
	}
	if firstRecordLengthValid(b, other) {
		return other
	}
	return binary.NativeEndian
}

// firstRecordLengthValid reports whether the bytes following the header start
// with a plausible record length in the given byte order.
func firstRecordLengthValid(b []byte, endian binary.ByteOrder) bool {
	const recordBodyStart = keytabHeaderSize + wireUint32Size
	if len(b) < recordBodyStart {
		return true
	}
	return validRecordLength(b[keytabHeaderSize:recordBodyStart], endian, len(b)-recordBodyStart)
}

// unmarshalRecords decodes the length-prefixed record stream that follows the
// two-byte header.
func (kt *Keytab) unmarshalRecords(b []byte) error {
	// n tracks position in the byte array
	n := keytabHeaderSize
	l, err := readInt32(b, &n, &kt.byteOrder)
	if err != nil {
		return err
	}
	for l != 0 {
		if rerr := kt.unmarshalRecordOrHole(b, &n, l); rerr != nil {
			return rerr
		}
		// Read the size of the next entry
		l, err = nextRecordLength(b, &n, &kt.byteOrder)
		if err != nil {
			return err
		}
	}
	return nil
}

// nextRecordLength reads the length of the record at n, returning zero when
// fewer than four bytes remain or n is out of range.
func nextRecordLength(b []byte, n *int, e *binary.ByteOrder) (int32, error) {
	// Check if there are still 4 bytes left to read
	// Also check that n is greater than zero
	if *n < 0 || *n > len(b) || len(b[*n:]) < wireUint32Size {
		return 0, nil
	}
	return readInt32(b, n, e)
}

// unmarshalRecordOrHole handles one length-prefixed record at n: a negative
// length marks a hole left by a deleted entry and a positive length an entry
// record. n advances past the record.
func (kt *Keytab) unmarshalRecordOrHole(b []byte, n *int, l int32) error {
	if l < 0 {
		skip, err := holeLength(b, *n, l)
		if err != nil {
			return err
		}
		*n += skip
		return nil
	}
	return kt.unmarshalRecord(b, n, l)
}

// holeLength validates a negative record length at offset n-4 and returns the
// number of hole bytes to skip after the length field ending at n.
func holeLength(b []byte, n int, l int32) (int, error) {
	if l == -1<<31 {
		return 0, fmt.Errorf("invalid keytab hole length at offset %d", n-wireUint32Size)
	}
	hole := int(-l)
	if hole > len(b)-n {
		return 0, fmt.Errorf("keytab hole at offset %d exceeds remaining data", n-wireUint32Size)
	}
	return hole, nil
}

// unmarshalRecord decodes the entry record of length l at n and appends it to
// the keytab. n advances past the record.
func (kt *Keytab) unmarshalRecord(b []byte, n *int, l int32) error {
	offset := *n - wireUint32Size
	if int(l) > len(b)-*n {
		return fmt.Errorf("keytab record at offset %d has length %d with only %d bytes remaining", offset, l, len(b)-*n)
	}
	entry, err := kt.unmarshalEntry(b[*n:*n+int(l)], offset)
	if err != nil {
		return err
	}
	*n += int(l)
	// Add the entry to the keytab
	kt.Entries = append(kt.Entries, entry)
	return nil
}

// unmarshalEntry decodes one record body into an Entry. offset is the
// record's position within the keytab, used only for error context.
func (kt *Keytab) unmarshalEntry(eb []byte, offset int) (Entry, error) {
	var ke Entry
	// p keeps track as to where we are in the byte stream
	var p int
	principal, err := parsePrincipal(eb, &p, kt.version, &kt.byteOrder)
	if err != nil {
		return Entry{}, fmt.Errorf("invalid principal in keytab record at offset %d: %w", offset, err)
	}
	ke.Principal = principal
	ke.Timestamp, err = readTimestamp(eb, &p, &kt.byteOrder)
	if err != nil {
		return Entry{}, err
	}
	kvno8, err := readEntryKey(eb, &p, &ke, &kt.byteOrder)
	if err != nil {
		return Entry{}, err
	}
	if kerr := readEntryKVNO(eb, &p, &ke, &kt.byteOrder); kerr != nil {
		return Entry{}, kerr
	}
	if ke.KVNO == 0 {
		ke.KVNO = uint32(kvno8)
	}
	return ke, nil
}

// readEntryKey decodes the eight bit key version, enctype, and key bytes of an
// entry, returning the eight bit key version for KVNO fallback.
func readEntryKey(b []byte, p *int, ke *Entry, e *binary.ByteOrder) (uint8, error) {
	kvno8, err := readUint8(b, p)
	if err != nil {
		return 0, err
	}
	keyType, err := readInt16(b, p, e)
	if err != nil {
		return 0, err
	}
	if keyType < 0 {
		return 0, fmt.Errorf("encryption type cannot be negative: %d", keyType)
	}
	ke.Key.KeyType = int32(keyType)
	keyValue, err := readSizedBytes(b, p, e)
	if err != nil {
		return 0, err
	}
	ke.Key.KeyValue = keyValue
	return kvno8, nil
}

// readEntryKVNO applies the optional 32-bit key version trailer: if at least 4
// bytes are left after the other fields are read and they are non-zero this
// indicates the 32-bit version is present and overrides the 8-bit key version.
func readEntryKVNO(b []byte, p *int, ke *Entry, e *binary.ByteOrder) error {
	if len(b)-*p < wireUint32Size {
		return nil
	}
	// The 32-bit key version may be present
	kvno, err := readUint32(b, p, e)
	if err != nil {
		return err
	}
	if kvno != 0 {
		ke.KVNO = kvno
		ke.kvno32Present = true
	}
	return nil
}

func (e Entry) marshal(v int, endian binary.ByteOrder) ([]byte, error) {
	// Reserve 4 bytes at the front for the record length header so we avoid
	// copying the entire serialized entry a second time.
	est := wireUint32Size + wireUint16Size + wireUint16Size + len(e.Principal.Realm) +
		wireUint32Size + 9 + len(e.Key.KeyValue) + wireUint32Size
	for _, c := range e.Principal.Components {
		est += wireUint16Size + len(c)
	}
	b := make([]byte, wireUint32Size, est)
	var err error
	b, err = e.Principal.appendMarshal(b, v, endian)
	if err != nil {
		return nil, err
	}

	timestamp, err := keytabInt32("timestamp", e.Timestamp.Unix())
	if err != nil {
		return nil, err
	}
	keyType, err := keytabUint16("encryption type", int64(e.Key.KeyType))
	if err != nil {
		return nil, err
	}
	keyLength, err := keytabUint16("key length", int64(len(e.Key.KeyValue)))
	if err != nil {
		return nil, err
	}
	var t [9]byte
	endian.PutUint32(t[:4], uint32(timestamp)) // #nosec G115 -- encode the signed timestamp's two's-complement bits.
	t[4] = byte(e.KVNO & maxShortKVNO)
	endian.PutUint16(t[5:7], keyType)
	endian.PutUint16(t[7:], keyLength)
	b = append(b, t[:]...)
	b = append(b, e.Key.KeyValue...)

	if v == keytabVersion2 || e.kvno32Present || e.KVNO > maxShortKVNO {
		var kvno [wireUint32Size]byte
		endian.PutUint32(kvno[:], e.KVNO)
		b = append(b, kvno[:]...)
	}

	recordLength, err := keytabUint32("record length", int64(len(b)-wireUint32Size))
	if err != nil {
		return nil, err
	}
	endian.PutUint32(b[:wireUint32Size], recordLength)
	return b, nil
}

// Parse the Keytab bytes of a principal into a Keytab entry's principal.
func parsePrincipal(b []byte, p *int, version uint8, e *binary.ByteOrder) (Principal, error) {
	var principal Principal
	componentCount, err := readInt16(b, p, e)
	if err != nil {
		return Principal{}, err
	}
	if version == keytabVersion1 {
		// In version 1 the number of components includes the realm. Minus 1 to make consistent with version 2
		componentCount--
	}
	if componentCount <= 0 {
		return Principal{}, fmt.Errorf("principal component count must be positive: %d", componentCount)
	}
	realm, err := readSizedString(b, p, e)
	if err != nil {
		return Principal{}, err
	}
	principal.Realm = realm
	// Bound preallocation by the maximum number of 2-byte-prefixed components that can fit.
	maxPossible := (len(b) - *p) / wireUint16Size
	prealloc := min(int(componentCount), maxPossible)
	principal.Components = make([]string, 0, prealloc)
	for range int(componentCount) {
		component, cerr := readSizedString(b, p, e)
		if cerr != nil {
			return Principal{}, cerr
		}
		principal.Components = append(principal.Components, component)
	}
	if version != keytabVersion1 {
		// Name Type is omitted in version 1
		principal.NameType, err = readInt32(b, p, e)
		if err != nil {
			return Principal{}, err
		}
		if principal.NameType < 0 {
			return Principal{}, fmt.Errorf("principal name type cannot be negative: %d", principal.NameType)
		}
	}
	return principal, nil
}

func (p Principal) appendMarshal(b []byte, v int, endian binary.ByteOrder) ([]byte, error) {
	componentCount := len(p.Components)
	if v == keytabVersion1 {
		componentCount++
	}
	count, err := keytabUint16("principal component count", int64(componentCount))
	if err != nil {
		return b, err
	}
	var u16 [wireUint16Size]byte
	endian.PutUint16(u16[:], count)
	b = append(b, u16[:]...)
	b, err = appendMarshalString(b, p.Realm, endian)
	if err != nil {
		return b, err
	}
	for _, c := range p.Components {
		b, err = appendMarshalString(b, c, endian)
		if err != nil {
			return b, err
		}
	}
	if v != keytabVersion1 {
		nameType, err := keytabUint32("principal name type", int64(p.NameType))
		if err != nil {
			return b, err
		}
		var t [wireUint32Size]byte
		endian.PutUint32(t[:], nameType)
		b = append(b, t[:]...)
	}
	return b, nil
}

func keytabInt32(name string, value int64) (int32, error) {
	if value < -1<<31 || value > 1<<31-1 {
		return 0, fmt.Errorf("keytab %s %d exceeds int32 range", name, value)
	}
	return int32(value), nil
}

func keytabUint16(name string, value int64) (uint16, error) {
	if value < 0 || value > int64(^uint16(0)) {
		return 0, fmt.Errorf("keytab %s %d exceeds uint16 range", name, value)
	}
	return uint16(value), nil
}

func keytabUint32(name string, value int64) (uint32, error) {
	if value < 0 || value > int64(^uint32(0)) {
		return 0, fmt.Errorf("keytab %s %d exceeds uint32 range", name, value)
	}
	return uint32(value), nil
}

func appendMarshalString(b []byte, s string, endian binary.ByteOrder) ([]byte, error) {
	length, err := keytabUint16("string length", int64(len(s)))
	if err != nil {
		return nil, err
	}
	var u16 [wireUint16Size]byte
	endian.PutUint16(u16[:], length)
	b = append(b, u16[:]...)
	return append(b, s...), nil
}

// Read bytes representing a timestamp.
func readTimestamp(b []byte, p *int, e *binary.ByteOrder) (time.Time, error) {
	i32, err := readInt32(b, p, e)
	if err != nil {
		return time.Time{}, err
	}
	return time.Unix(int64(i32), 0), nil
}

// Read bytes representing an eight bit unsigned integer.
func readUint8(b []byte, p *int) (uint8, error) {
	if *p < 0 {
		return 0, fmt.Errorf("%d cannot be less than zero", *p)
	}

	if len(b)-*p < 1 {
		return 0, fmt.Errorf("need 1 byte at offset %d, input length is %d", *p, len(b))
	}
	i := b[*p]
	*p++
	return i, nil
}

// Read bytes representing a sixteen bit integer.
func readInt16(b []byte, p *int, e *binary.ByteOrder) (int16, error) {
	if *p < 0 {
		return 0, fmt.Errorf("%d cannot be less than zero", *p)
	}

	if len(b)-*p < wireUint16Size {
		return 0, fmt.Errorf("need 2 bytes at offset %d, input length is %d", *p, len(b))
	}

	i := int16((*e).Uint16(b[*p : *p+wireUint16Size])) // #nosec G115 -- interpret a signed 16-bit wire field.
	*p += wireUint16Size
	return i, nil
}

// Read bytes representing a thirty two bit integer.
func readInt32(b []byte, p *int, e *binary.ByteOrder) (int32, error) {
	i, err := readUint32(b, p, e)
	if err != nil {
		return 0, err
	}
	return int32(i), nil // #nosec G115 -- interpret the wire bits as a signed 32-bit field.
}

// Read bytes representing a thirty two bit unsigned integer.
func readUint32(b []byte, p *int, e *binary.ByteOrder) (uint32, error) {
	if *p < 0 {
		return 0, fmt.Errorf("%d cannot be less than zero", *p)
	}

	if len(b)-*p < wireUint32Size {
		return 0, fmt.Errorf("need 4 bytes at offset %d, input length is %d", *p, len(b))
	}

	i := (*e).Uint32(b[*p : *p+wireUint32Size])
	*p += wireUint32Size
	return i, nil
}

func readSlice(b []byte, p *int, s int) ([]byte, error) {
	if *p < 0 {
		return nil, fmt.Errorf("%d cannot be less than zero", *p)
	}
	if s < 0 {
		return nil, fmt.Errorf("%d cannot be less than zero", s)
	}
	if s > len(b)-*p {
		return nil, fmt.Errorf("need %d bytes at offset %d, input length is %d", s, *p, len(b))
	}
	slice := b[*p : *p+s]
	*p += s
	return slice, nil
}

func readBytes(b []byte, p *int, s int) ([]byte, error) {
	slice, err := readSlice(b, p, s)
	if err != nil {
		return nil, err
	}
	r := make([]byte, s)
	copy(r, slice)
	return r, nil
}

// Read a sixteen bit length followed by that many bytes.
func readSizedBytes(b []byte, p *int, e *binary.ByteOrder) ([]byte, error) {
	l, err := readInt16(b, p, e)
	if err != nil {
		return nil, err
	}
	return readBytes(b, p, int(l))
}

// readSizedString reads a sixteen-bit length followed by that many bytes directly
// into a Go string without an intermediate []byte allocation.
func readSizedString(b []byte, p *int, e *binary.ByteOrder) (string, error) {
	l, err := readInt16(b, p, e)
	if err != nil {
		return "", err
	}
	slice, err := readSlice(b, p, int(l))
	if err != nil {
		return "", err
	}
	return string(slice), nil
}

func validRecordLength(b []byte, endian binary.ByteOrder, remaining int) bool {
	var offset int
	l, err := readInt32(b, &offset, &endian)
	if err != nil {
		return false
	}
	if l == 0 {
		return true
	}
	if l == -1<<31 {
		return false
	}
	if l < 0 {
		l = -l
	}
	return int64(l) <= int64(remaining)
}
