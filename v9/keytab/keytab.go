// Package keytab implements Kerberos keytabs.
// Format: https://web.mit.edu/kerberos/krb5-devel/doc/formats/keytab_file_format.html.
package keytab

import (
	"crypto/subtle"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/otuschhoff/gokrb5/v9/crypto"
	"github.com/otuschhoff/gokrb5/v9/iana/etypeid"
	"github.com/otuschhoff/gokrb5/v9/internal/fileio"
	"github.com/otuschhoff/gokrb5/v9/types"
)

const (
	keytabFirstByte      byte = 0o5
	keytabVersion1            = 1
	keytabVersion2            = 2
	keytabHeaderSize          = 2
	wireUint16Size            = 2
	wireUint32Size            = 4
	maxShortKVNO              = math.MaxUint8
	maxKeytabFileSize         = fileio.DefaultMaxFileSize
	keytabIndexThreshold      = 16
)

type keytabIndex struct {
	dataPtr      *Entry
	entryCount   int
	byComponents map[string][]int
}

func componentsKey(components []string) string {
	total := 0
	for _, c := range components {
		total += len(c) + 4
	}
	var b strings.Builder
	b.Grow(total)
	var numBuf [20]byte
	for _, c := range components {
		b.Write(strconv.AppendInt(numBuf[:0], int64(len(c)), 10))
		b.WriteByte(':')
		b.WriteString(c)
		b.WriteByte(';')
	}
	return b.String()
}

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
	index     *atomic.Pointer[keytabIndex]
}

func (kt *Keytab) invalidateIndex() {
	if kt != nil && kt.index != nil {
		kt.index.Store(nil)
	}
}

func (kt *Keytab) principalIndex() *keytabIndex {
	if kt == nil || kt.index == nil || len(kt.Entries) < keytabIndexThreshold {
		return nil
	}
	dataPtr := &kt.Entries[0]
	if idx := kt.index.Load(); idx != nil && idx.entryCount == len(kt.Entries) && idx.dataPtr == dataPtr {
		return idx
	}
	byComponents := make(map[string][]int, len(kt.Entries))
	for i := range kt.Entries {
		key := componentsKey(kt.Entries[i].Principal.Components)
		byComponents[key] = append(byComponents[key], i)
	}
	idx := &keytabIndex{
		dataPtr:      dataPtr,
		entryCount:   len(kt.Entries),
		byComponents: byComponents,
	}
	kt.index.Store(idx)
	return idx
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

// New creates new, empty Keytab type.
func New() *Keytab {
	return &Keytab{
		version:   keytabVersion2,
		byteOrder: binary.BigEndian,
		name:      "",
		Entries:   nil,
		index:     new(atomic.Pointer[keytabIndex]),
	}
}

// Version returns the keytab file format version.
func (kt *Keytab) Version() uint8 {
	if kt == nil {
		return 0
	}
	return kt.version
}

// Principals returns the distinct principals in entry order.
func (kt *Keytab) Principals() []Principal {
	principals := make([]Principal, 0)
	if kt == nil {
		return principals
	}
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
	if kt == nil {
		return etypes
	}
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
	if kt == nil {
		return lookup.result(p, kvno, etype)
	}
	if idx := kt.principalIndex(); idx != nil {
		for _, i := range idx.byComponents[componentsKey(p.Components)] {
			candidate := kt.Entries[i]
			if !principalMatches(candidate.Principal, p) || etype != 0 && candidate.Key.KeyType != etype {
				continue
			}
			lookup.principalAndETypeFound = true
			lookup.consider(candidate, kvno)
		}
		return lookup.result(p, kvno, etype)
	}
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
func (kt *Keytab) AddEntry(principalName, realm string, password []byte, ts time.Time, kvno uint32, encType int32) error {
	princ, _ := types.ParseSPNString(principalName)
	key, _, err := crypto.GetKeyFromPassword(password, princ, realm, encType, types.PADataSequence{})
	if err != nil {
		return fmt.Errorf("derive keytab entry key: %w", err)
	}
	return kt.AddKey(Principal{Realm: realm, Components: princ.NameString, NameType: princ.NameType}, kvno, key, ts)
}

// AddEntryWithSalt derives and adds an entry using the supplied salt and string-to-key parameters.
func (kt *Keytab) AddEntryWithSalt(
	principalName, realm string,
	password []byte,
	salt, s2kparams string,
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
	kt.invalidateIndex()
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
		index:     new(atomic.Pointer[keytabIndex]),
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
				slices.Equal(entry.Principal.Components, candidate.Principal.Components) &&
				subtle.ConstantTimeCompare(entry.Key.KeyValue, candidate.Key.KeyValue) == 1
		}) {
			continue
		}
		candidate.Principal.Components = append([]string(nil), candidate.Principal.Components...)
		candidate.Key.KeyValue = append([]byte(nil), candidate.Key.KeyValue...)
		kt.Entries = append(kt.Entries, candidate)
		added++
	}
	if added > 0 {
		kt.invalidateIndex()
	}
	return added
}

// Load reads a keytab file. File read errors wrap the underlying filesystem error.
func Load(ktPath string) (*Keytab, error) {
	path, _, err := ResolveName(ktPath, nil)
	if err != nil {
		return New(), err
	}
	kt := New()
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
	kt.invalidateIndex()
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
	clear(kt.Entries[len(kept):])
	kt.Entries = kept
	if removed > 0 {
		kt.invalidateIndex()
	}
	kt.Entries = kept
	return removed
}
