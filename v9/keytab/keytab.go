// Package keytab implements Kerberos keytabs.
// Format: https://web.mit.edu/kerberos/krb5-devel/doc/formats/keytab_file_format.html.
package keytab

import (
	"bytes"
	"crypto/subtle"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/otuschhoff/gokrb5/v9/crypto"
	"github.com/otuschhoff/gokrb5/v9/iana/etypeid"
	"github.com/otuschhoff/gokrb5/v9/iana/nametype"
	"github.com/otuschhoff/gokrb5/v9/internal/fileio"
	"github.com/otuschhoff/gokrb5/v9/types"
)

const (
	keytabFirstByte   byte = 0o5
	keytabVersion1         = 1
	keytabVersion2         = 2
	keytabHeaderSize       = 2
	wireUint16Size         = 2
	wireUint32Size         = 4
	maxShortKVNO           = math.MaxUint8
	maxKeytabFileSize      = fileio.DefaultMaxFileSize
)

var (
	// ErrNotFound indicates that no entry matched the requested principal and enctype.
	ErrNotFound = errors.New("matching keytab entry not found")
	// ErrKVNONotFound indicates that matching entries exist, but none has the requested KVNO.
	ErrKVNONotFound = errors.New("matching keytab KVNO not found")
)

// Keytab struct.
type Keytab struct {
	version   uint8
	byteOrder binary.ByteOrder
	name      string
	Entries   []Entry
}

// Entry is one keytab record.
type Entry struct {
	Principal     Principal
	Timestamp     time.Time
	Key           types.EncryptionKey
	KVNO          uint32
	kvno32Present bool
}

// String formats the keytab entry metadata with key material redacted.
// Use [Entry.FormatWithKeys] when raw hex key output is explicitly required.
func (e Entry) String() string {
	return fmt.Sprintf("% 4d %s %-56s %2d [REDACTED]",
		e.KVNO,
		e.Timestamp.Format("02/01/06 15:04:05"),
		e.Principal.String(),
		e.Key.KeyType,
	)
}

// FormatWithKeys formats the keytab entry including raw hex key material.
// The output contains secret key bytes and must not be logged or disclosed.
func (e Entry) FormatWithKeys() string {
	return fmt.Sprintf("% 4d %s %-56s %2d %-64x",
		e.KVNO,
		e.Timestamp.Format("02/01/06 15:04:05"),
		e.Principal.String(),
		e.Key.KeyType,
		e.Key.KeyValue,
	)
}

// Principal identifies a keytab principal.
type Principal struct {
	Realm      string
	Components []string
	NameType   int32
}

func (p Principal) String() string {
	components := make([]string, len(p.Components))
	for i, component := range p.Components {
		components[i] = escapePrincipalPart(component)
	}
	name := strings.Join(components, "/")
	return name + "@" + escapePrincipalPart(p.Realm)
}

func escapePrincipalPart(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch r {
		case '/', '@', '\\':
			b.WriteByte('\\')
			b.WriteRune(r)
		case '\n':
			b.WriteString(`\n`)
		case '\t':
			b.WriteString(`\t`)
		case '\b':
			b.WriteString(`\b`)
		case 0:
			b.WriteString(`\0`)
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// ParsePrincipal parses a principal name with MIT-style backslash escapes.
func ParsePrincipal(s string) (Principal, error) {
	enterprise, err := classifyPrincipalName(s)
	if err != nil {
		return Principal{}, err
	}
	return splitPrincipalName(s, enterprise)
}

// classifyPrincipalName counts the unescaped realm separators in s and reports
// whether the name is an enterprise principal with an embedded '@'.
func classifyPrincipalName(s string) (bool, error) {
	const enterpriseSeparatorCount = 2
	escaped := false
	unescapedAts := 0
	for _, r := range s {
		if escaped {
			escaped = false
			continue
		}
		switch r {
		case '\\':
			escaped = true
		case '@':
			unescapedAts++
		}
	}
	if unescapedAts > enterpriseSeparatorCount {
		return false, errors.New("principal contains too many realm separators")
	}
	return unescapedAts == enterpriseSeparatorCount, nil
}

// principalSplitter holds the state while splitting a principal name into
// components and realm.
type principalSplitter struct {
	p                 Principal
	part              strings.Builder
	inRealm           bool
	enterprise        bool
	firstEnterpriseAt bool
}

// splitPrincipalName splits s into components and realm. Enterprise names keep
// the first unescaped '@' literally inside the component.
func splitPrincipalName(s string, enterprise bool) (Principal, error) {
	var sp principalSplitter
	sp.enterprise = enterprise
	sp.firstEnterpriseAt = true
	escaped := false
	for _, r := range s {
		if escaped {
			writePrincipalEscape(&sp.part, r)
			escaped = false
			continue
		}
		switch r {
		case '\\':
			escaped = true
		case '@':
			if err := sp.realmSeparator(); err != nil {
				return Principal{}, err
			}
		case '/':
			if err := sp.componentSeparator(r); err != nil {
				return Principal{}, err
			}
		default:
			sp.part.WriteRune(r)
		}
	}
	if escaped {
		return Principal{}, errors.New("principal ends with an incomplete escape")
	}
	return sp.finish()
}

// writePrincipalEscape writes the escaped form of r to part.
func writePrincipalEscape(part *strings.Builder, r rune) {
	switch r {
	case 'n':
		part.WriteByte('\n')
	case 't':
		part.WriteByte('\t')
	case 'b':
		part.WriteByte('\b')
	case '0':
		part.WriteByte(0)
	default:
		part.WriteRune(r)
	}
}

// appendPart ends the current component and appends it to the principal.
func (sp *principalSplitter) appendPart() error {
	if sp.part.Len() == 0 {
		return errors.New("principal contains an empty component")
	}
	sp.p.Components = append(sp.p.Components, sp.part.String())
	sp.part.Reset()
	return nil
}

// realmSeparator handles an unescaped '@'.
func (sp *principalSplitter) realmSeparator() error {
	if sp.enterprise && sp.firstEnterpriseAt {
		sp.part.WriteByte('@')
		sp.firstEnterpriseAt = false
		return nil
	}
	if sp.inRealm {
		return errors.New("principal contains multiple realm separators")
	}
	if err := sp.appendPart(); err != nil {
		return err
	}
	sp.inRealm = true
	return nil
}

// componentSeparator handles an unescaped '/'; enterprise names keep it
// literally.
func (sp *principalSplitter) componentSeparator(r rune) error {
	if sp.enterprise {
		sp.part.WriteRune(r)
		return nil
	}
	if sp.inRealm {
		return errors.New("realm contains an unescaped component separator")
	}
	return sp.appendPart()
}

// finish stores the final part as the realm or last component and assigns the
// name type.
func (sp *principalSplitter) finish() (Principal, error) {
	if sp.part.Len() == 0 {
		if sp.inRealm {
			return Principal{}, errors.New("principal contains an empty realm")
		}
		return Principal{}, errors.New("principal contains an empty component")
	}
	if sp.inRealm {
		sp.p.Realm = sp.part.String()
	} else {
		sp.p.Components = append(sp.p.Components, sp.part.String())
	}
	if sp.enterprise {
		sp.p.NameType = nametype.KRB_NT_ENTERPRISE
	} else {
		sp.p.NameType = nametype.KRB_NT_PRINCIPAL
	}
	return sp.p, nil
}

// New creates new, empty Keytab type.
func New() *Keytab {
	return &Keytab{
		version:   keytabVersion2,
		byteOrder: binary.BigEndian,
		name:      "",
		Entries:   nil,
	}
}

// Version returns the keytab file format version.
func (kt *Keytab) Version() uint8 {
	return kt.version
}

// Principals returns the distinct principals in entry order.
func (kt *Keytab) Principals() []Principal {
	principals := make([]Principal, 0)
	for _, entry := range kt.Entries {
		seen := false
		for _, p := range principals {
			if principalMatches(entry.Principal, p) {
				seen = true
				break
			}
		}
		if !seen {
			p := entry.Principal
			p.Components = append([]string(nil), p.Components...)
			principals = append(principals, p)
		}
	}
	return principals
}

// ETypesForPrincipal returns the distinct encryption types available for p in
// keytab entry order.
func (kt *Keytab) ETypesForPrincipal(p Principal) []int32 {
	etypes := make([]int32, 0)
	seen := make(map[int32]struct{})
	for _, entry := range kt.Entries {
		if !principalMatches(entry.Principal, p) {
			continue
		}
		if _, ok := seen[entry.Key.KeyType]; ok {
			continue
		}
		seen[entry.Key.KeyType] = struct{}{}
		etypes = append(etypes, entry.Key.KeyType)
	}
	return etypes
}

// GetEntry returns the best matching keytab entry using MIT Kerberos lookup semantics.
// Enctype zero is a wildcard; similar enctype matching is not supported.
func (kt *Keytab) GetEntry(p Principal, kvno uint32, etype int32) (Entry, error) {
	var lookup entryLookup
	for _, candidate := range kt.Entries {
		if !principalMatches(candidate.Principal, p) || etype != 0 && candidate.Key.KeyType != etype {
			continue
		}
		lookup.principalAndETypeFound = true
		lookup.consider(candidate, kvno)
	}
	return lookup.result(p, kvno, etype)
}

// entryLookup accumulates the best exact and 8-bit KVNO fallback matches while
// scanning keytab entries.
type entryLookup struct {
	exact                  Entry
	fallback               Entry
	exactFound             bool
	fallbackFound          bool
	principalAndETypeFound bool
}

// consider records candidate for the requested KVNO. A zero KVNO requests the
// newest highest-KVNO entry; otherwise an exact KVNO match wins over the 8-bit
// fallback, and ties break on the newest timestamp.
func (l *entryLookup) consider(candidate Entry, kvno uint32) {
	if kvno == 0 {
		l.considerHighestKVNO(candidate)
		return
	}
	if candidate.KVNO == kvno {
		if !l.exactFound || candidate.Timestamp.After(l.exact.Timestamp) {
			l.exact = candidate
			l.exactFound = true
		}
		return
	}
	if kvno > maxShortKVNO && candidate.KVNO == kvno&maxShortKVNO {
		if !l.fallbackFound || candidate.Timestamp.After(l.fallback.Timestamp) {
			l.fallback = candidate
			l.fallbackFound = true
		}
	}
}

func (l *entryLookup) considerHighestKVNO(candidate Entry) {
	if !l.exactFound || candidate.KVNO > l.exact.KVNO ||
		(candidate.KVNO == l.exact.KVNO && candidate.Timestamp.After(l.exact.Timestamp)) {
		l.exact = candidate
		l.exactFound = true
	}
}

// result resolves the lookup: exact match, then fallback, then a typed error.
func (l *entryLookup) result(p Principal, kvno uint32, etype int32) (Entry, error) {
	if l.exactFound {
		return l.exact, nil
	}
	if l.fallbackFound {
		return l.fallback, nil
	}
	if l.principalAndETypeFound && kvno != 0 {
		return Entry{}, fmt.Errorf("%w: principal %q, kvno %d, enctype %d", ErrKVNONotFound, p.String(), kvno, etype)
	}
	return Entry{}, fmt.Errorf("%w: principal %q, enctype %d", ErrNotFound, p.String(), etype)
}

func principalMatches(candidate, requested Principal) bool {
	if requested.Realm != "" && !types.RealmEqual(candidate.Realm, requested.Realm) {
		return false
	}
	if len(candidate.Components) != len(requested.Components) {
		return false
	}
	for i := range requested.Components {
		if candidate.Components[i] != requested.Components[i] {
			return false
		}
	}
	return true
}

// GetEncryptionKey returns the EncryptionKey and KVNO from the best matching keytab entry.
func (kt *Keytab) GetEncryptionKey(
	princName types.PrincipalName,
	realm string,
	kvno int,
	etype int32,
) (types.EncryptionKey, int, error) {
	if kvno < 0 || uint64(kvno) > uint64(^uint32(0)) {
		return types.EncryptionKey{}, 0, fmt.Errorf("%w: kvno %d", ErrKVNONotFound, kvno)
	}
	entry, err := kt.GetEntry(Principal{
		Realm:      realm,
		Components: princName.NameString,
		NameType:   princName.NameType,
	}, uint32(kvno), etype)
	if err != nil {
		return types.EncryptionKey{}, 0, fmt.Errorf(
			"matching key not found in keytab. Looking for %q realm: %v kvno: %v etype: %v: %w",
			princName.PrincipalNameString(), realm, kvno, etype, err,
		)
	}
	return entry.Key, int(entry.KVNO), nil
}

func (kt Keytab) String() string {
	var s strings.Builder
	s.WriteString("KVNO Timestamp         Principal                                                ET Key\n" +
		"---- ----------------- -------------------------------------------------------- -- " +
		"----------------------------------------------------------------\n")
	for _, entry := range kt.Entries {
		s.WriteString(entry.String())
		s.WriteByte('\n')
	}
	return s.String()
}

// AddEntry derives a key from the plaintext password using the specified
// enctype and adds the key to the keytab.
func (kt *Keytab) AddEntry(principalName, realm, password string, ts time.Time, kvno uint32, encType int32) error {
	princ, _ := types.ParseSPNString(principalName)
	key, _, err := crypto.GetKeyFromPassword(password, princ, realm, encType, types.PADataSequence{})
	if err != nil {
		return fmt.Errorf("derive keytab entry key: %w", err)
	}
	return kt.AddKey(Principal{Realm: realm, Components: princ.NameString, NameType: princ.NameType}, kvno, key, ts)
}

// AddEntryWithSalt derives and adds an entry using the supplied salt and string-to-key parameters.
func (kt *Keytab) AddEntryWithSalt(
	principalName, realm, password, salt, s2kparams string,
	ts time.Time,
	kvno uint32,
	encType int32,
) error {
	princ, _ := types.ParseSPNString(principalName)
	et, err := crypto.GetEtype(encType)
	if err != nil {
		return fmt.Errorf("select keytab string-to-key enctype: %w", err)
	}
	if s2kparams == "" {
		s2kparams = et.GetDefaultStringToKeyParams()
	}
	keyValue, err := et.StringToKey(password, salt, s2kparams)
	if err != nil {
		return fmt.Errorf("error deriving key from string: %w", err)
	}
	return kt.AddKey(
		Principal{Realm: realm, Components: princ.NameString, NameType: princ.NameType},
		kvno,
		types.EncryptionKey{KeyType: encType, KeyValue: keyValue},
		ts,
	)
}

// AddKey validates and adds an entry containing an already-derived key.
func (kt *Keytab) AddKey(p Principal, kvno uint32, key types.EncryptionKey, ts time.Time) error {
	if len(p.Components) == 0 {
		return errors.New("keytab principal must contain at least one component")
	}
	if slices.Contains(p.Components, "") {
		return errors.New("keytab principal components must not be empty")
	}
	et, err := crypto.GetEtype(key.KeyType)
	if err != nil {
		return fmt.Errorf("validate keytab key enctype: %w", err)
	}
	keySize := et.GetKeyByteSize()
	if key.KeyType == etypeid.AES256_CTS_HMAC_SHA384_192 {
		keySize = 32
	}
	if len(key.KeyValue) != keySize {
		return fmt.Errorf("invalid key length %d for enctype %d: expected %d", len(key.KeyValue), key.KeyType, keySize)
	}
	p.Components = append([]string(nil), p.Components...)
	key.KeyValue = append([]byte(nil), key.KeyValue...)
	kt.Entries = append(kt.Entries, Entry{Principal: p, Timestamp: ts, Key: key, KVNO: kvno, kvno32Present: false})
	return nil
}

// RemoveEntry removes entries matching p, kvno, and etype. Zero kvno and etype values are wildcards.
func (kt *Keytab) RemoveEntry(p Principal, kvno uint32, etype int32) int {
	return kt.removeEntries(func(entry Entry) bool {
		return principalMatches(entry.Principal, p) &&
			(kvno == 0 || entry.KVNO == kvno) &&
			(etype == 0 || entry.Key.KeyType == etype)
	})
}

// RemovePrincipal removes every entry matching p.
func (kt *Keytab) RemovePrincipal(p Principal) int {
	return kt.removeEntries(func(entry Entry) bool {
		return principalMatches(entry.Principal, p)
	})
}

// FilterEnctypes returns a new [*Keytab] containing deep copies of entries
// whose encryption type is in permitted. The receiver is not mutated.
func (kt *Keytab) FilterEnctypes(permitted []int32) *Keytab {
	if kt == nil {
		return nil
	}
	filtered := &Keytab{
		version:   kt.version,
		byteOrder: kt.byteOrder,
		name:      kt.name,
	}
	for _, entry := range kt.Entries {
		if !slices.Contains(permitted, entry.Key.KeyType) {
			continue
		}
		entry.Principal.Components = slices.Clone(entry.Principal.Components)
		entry.Key.KeyValue = slices.Clone(entry.Key.KeyValue)
		filtered.Entries = append(filtered.Entries, entry)
	}
	return filtered
}

// FilterAESOnly returns a new [*Keytab] containing only entries with supported
// AES encryption types. The receiver is not mutated.
func (kt *Keytab) FilterAESOnly() *Keytab {
	return kt.FilterEnctypes(etypeid.AESEnctypeIDs())
}

// RemoveOldKVNO retains entries for the newest keep distinct KVNOs matching p and removes older generations.
func (kt *Keytab) RemoveOldKVNO(p Principal, keep int) int {
	if keep <= 0 {
		return kt.RemovePrincipal(p)
	}
	kvnos := make(map[uint32]struct{})
	for _, entry := range kt.Entries {
		if principalMatches(entry.Principal, p) {
			kvnos[entry.KVNO] = struct{}{}
		}
	}
	ordered := make([]uint32, 0, len(kvnos))
	for kvno := range kvnos {
		ordered = append(ordered, kvno)
	}
	sort.Slice(ordered, func(i, j int) bool { return ordered[i] > ordered[j] })
	if len(ordered) <= keep {
		return 0
	}
	old := make(map[uint32]struct{}, len(ordered)-keep)
	for _, kvno := range ordered[keep:] {
		old[kvno] = struct{}{}
	}
	return kt.removeEntries(func(entry Entry) bool {
		_, remove := old[entry.KVNO]
		return remove && principalMatches(entry.Principal, p)
	})
}

// Merge appends entries from other that are not already present and returns the number added.
func (kt *Keytab) Merge(other *Keytab) int {
	if other == nil {
		return 0
	}
	added := 0
	for _, candidate := range other.Entries {
		if slices.ContainsFunc(kt.Entries, func(entry Entry) bool {
			return entry.KVNO == candidate.KVNO &&
				entry.Key.KeyType == candidate.Key.KeyType &&
				entry.Principal.NameType == candidate.Principal.NameType &&
				entry.Principal.Realm == candidate.Principal.Realm &&
				subtle.ConstantTimeCompare(entry.Key.KeyValue, candidate.Key.KeyValue) == 1 &&
				bytes.Equal(entry.Key.KeyValue, candidate.Key.KeyValue)
		}) {
			continue
		}
		candidate.Principal.Components = append([]string(nil), candidate.Principal.Components...)
		candidate.Key.KeyValue = append([]byte(nil), candidate.Key.KeyValue...)
		kt.Entries = append(kt.Entries, candidate)
		added++
	}
	return added
}

// Load reads a keytab file. File read errors wrap the underlying filesystem error.
func Load(ktPath string) (*Keytab, error) {
	path, _, err := ResolveName(ktPath, nil)
	if err != nil {
		return new(Keytab), err
	}
	kt := new(Keytab)
	b, err := fileio.ReadRegularFile(path, maxKeytabFileSize)
	if err != nil {
		return kt, fmt.Errorf("read keytab file: %w", err)
	}
	err = kt.Unmarshal(b)
	if err == nil {
		kt.name = path
	}
	return kt, err
}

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

// JSON returns metadata about the entries held in the keytab in JSON format
// with raw key material omitted.
func (kt *Keytab) JSON() (string, error) {
	b, err := json.MarshalIndent(kt, "", "  ")
	if err != nil {
		return "", fmt.Errorf("encode keytab JSON: %w", err)
	}
	return string(b), nil
}

// Clear zeroes all key material held by the keytab in-place and removes its entries.
func (kt *Keytab) Clear() {
	if kt == nil {
		return
	}
	for i := range kt.Entries {
		kt.Entries[i].Key.Clear()
	}
	kt.Entries = nil
}

func (kt *Keytab) removeEntries(remove func(Entry) bool) int {
	kept := kt.Entries[:0]
	removed := 0
	for _, entry := range kt.Entries {
		if remove(entry) {
			removed++
			continue
		}
		kept = append(kept, entry)
	}
	kt.Entries = kept
	return removed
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
