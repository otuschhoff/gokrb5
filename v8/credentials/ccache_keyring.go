package credentials

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io/fs"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	keyringTypeKeyring = "keyring"
	keyringTypeUser    = "user"
	keyringTypeBigKey  = "big_key"

	keyringPrimaryKeyName = "krb_ccache:primary"
	keyringPrincKeyName   = "__krb5_princ__"
	keyringTimeOffsetName = "__krb5_time_offsets__"
	keyringCollectionPref = "_krb_"
	keyringPersistentColl = "_krb"
	keyringPrimaryVersion = 1
	keyringUserKeyMaxSize = 32767
)

type keyringAnchor string

const (
	keyringAnchorThread     keyringAnchor = "thread"
	keyringAnchorProcess    keyringAnchor = "process"
	keyringAnchorSession    keyringAnchor = "session"
	keyringAnchorUser       keyringAnchor = "user"
	keyringAnchorPersistent keyringAnchor = "persistent"
	keyringAnchorLegacy     keyringAnchor = "legacy"
)

type keyringSpec struct {
	anchor     keyringAnchor
	uid        int
	collection string
	subsidiary string
	legacy     bool
}

type keyringReader interface {
	anchorID(anchor keyringAnchor, uid int) (int, error)
	search(ringID int, keyType, description string) (int, error)
	readKey(id int) ([]byte, error)
	readKeyringChildren(ringID int) ([]int, error)
	describe(id int) (keyType string, description string, err error)
}

type keyringWriter interface {
	addKey(keyType, description string, payload []byte, ringID int) (int, error)
	unlink(id, ringID int) error
	clear(ringID int) error
}

func validateKeyringResidual(residual string, source CCacheSource) error {
	_, err := parseKeyringSpec(residual, source)
	return err
}

func parseKeyringSpec(residual string, source CCacheSource) (keyringSpec, error) {
	if residual == "" {
		return keyringSpec{}, &InvalidCCachePathError{Reason: "empty KEYRING residual", Source: source}
	}
	if strings.ContainsRune(residual, 0) {
		return keyringSpec{}, &InvalidCCachePathError{Reason: "KEYRING residual contains NUL byte", Source: source}
	}
	anchorStr, rest, hasColon := strings.Cut(residual, ":")
	if !hasColon {
		return keyringSpec{
			anchor:     keyringAnchorSession,
			subsidiary: residual,
			legacy:     true,
		}, nil
	}
	switch keyringAnchor(anchorStr) {
	case keyringAnchorThread, keyringAnchorProcess, keyringAnchorSession, keyringAnchorUser:
		if rest == "" {
			return keyringSpec{}, &InvalidCCachePathError{Reason: "empty KEYRING collection name", Source: source}
		}
		coll, sub, _ := strings.Cut(rest, ":")
		if coll == "" {
			return keyringSpec{}, &InvalidCCachePathError{Reason: "empty KEYRING collection name", Source: source}
		}
		return keyringSpec{
			anchor:     keyringAnchor(anchorStr),
			collection: keyringCollectionPref + coll,
			subsidiary: sub,
		}, nil
	case keyringAnchorPersistent:
		uidStr, sub, _ := strings.Cut(rest, ":")
		if !isNonNegativeNumericID(uidStr) {
			return keyringSpec{}, &InvalidCCachePathError{Reason: "KEYRING persistent anchor requires numeric UID", Source: source}
		}
		uid, err := strconv.Atoi(uidStr)
		if err != nil {
			return keyringSpec{}, &InvalidCCachePathError{Reason: "KEYRING persistent UID out of range", Source: source}
		}
		return keyringSpec{
			anchor:     keyringAnchorPersistent,
			uid:        uid,
			collection: keyringPersistentColl,
			subsidiary: sub,
		}, nil
	case keyringAnchorLegacy:
		if rest == "" {
			return keyringSpec{}, &InvalidCCachePathError{Reason: "empty KEYRING legacy name", Source: source}
		}
		return keyringSpec{
			anchor:     keyringAnchorSession,
			subsidiary: rest,
			legacy:     true,
		}, nil
	default:
		return keyringSpec{}, &InvalidCCachePathError{Reason: "unknown KEYRING anchor", Source: source}
	}
}

type keyringStore struct {
	reader keyringReader
	writer keyringWriter
}

func (s *keyringStore) resolveCollection(spec keyringSpec, create bool) (int, error) {
	anchorID, err := s.reader.anchorID(spec.anchor, spec.uid)
	if err != nil {
		return 0, err
	}
	if spec.legacy {
		return anchorID, nil
	}
	collID, err := s.reader.search(anchorID, keyringTypeKeyring, spec.collection)
	if err == nil {
		return collID, nil
	}
	if !create || !errors.Is(err, fs.ErrNotExist) {
		return 0, err
	}
	return s.writer.addKey(keyringTypeKeyring, spec.collection, nil, anchorID)
}

func (s *keyringStore) readPrimaryName(collID int) (string, error) {
	keyID, err := s.reader.search(collID, keyringTypeUser, keyringPrimaryKeyName)
	if err != nil {
		return "", err
	}
	payload, err := s.reader.readKey(keyID)
	if err != nil {
		return "", err
	}
	return decodeKeyringPrimaryPayload(payload)
}

func (s *keyringStore) writePrimaryName(collID int, name string) error {
	payload := encodeKeyringPrimaryPayload(name)
	_, err := s.writer.addKey(keyringTypeUser, keyringPrimaryKeyName, payload, collID)
	return err
}

func (s *keyringStore) load(residual string) (*CCache, error) {
	spec, collID, subName, err := s.resolveExistingTarget(residual)
	if err != nil {
		return new(CCache), err
	}
	cacheID, err := s.reader.search(collID, keyringTypeKeyring, subName)
	if err != nil {
		return new(CCache), err
	}
	princ, err := s.loadPrincipal(cacheID)
	if err != nil {
		return new(CCache), err
	}
	c := NewCCache(princ.PrincipalName, princ.Realm)
	s.loadKDCOffset(cacheID, c)
	if err := s.loadCredentials(cacheID, c); err != nil {
		return new(CCache), err
	}
	c.Path = formatKeyringPath(spec, subName)
	return c, nil
}

func (s *keyringStore) resolveExistingTarget(residual string) (keyringSpec, int, string, error) {
	spec, err := parseKeyringSpec(residual, "")
	if err != nil {
		return keyringSpec{}, 0, "", err
	}
	collID, err := s.resolveCollection(spec, false)
	if err != nil {
		return keyringSpec{}, 0, "", err
	}
	subName := spec.subsidiary
	if subName == "" {
		subName, err = s.readPrimaryName(collID)
		if err != nil {
			return keyringSpec{}, 0, "", err
		}
	}
	return spec, collID, subName, nil
}

func (s *keyringStore) loadPrincipal(cacheID int) (Principal, error) {
	princID, err := s.reader.search(cacheID, keyringTypeUser, keyringPrincKeyName)
	if err != nil {
		return Principal{}, err
	}
	princBytes, err := s.reader.readKey(princID)
	if err != nil {
		return Principal{}, err
	}
	princ, err := unmarshalV4Principal(princBytes)
	if err != nil {
		return Principal{}, fmt.Errorf("unmarshal KEYRING principal: %w", err)
	}
	return princ, nil
}

func (s *keyringStore) loadKDCOffset(cacheID int, c *CCache) {
	offID, err := s.reader.search(cacheID, keyringTypeUser, keyringTimeOffsetName)
	if err != nil {
		return
	}
	offBytes, err := s.reader.readKey(offID)
	if err != nil || len(offBytes) != 8 {
		return
	}
	secs := int32(binary.NativeEndian.Uint32(offBytes[:4]))  // #nosec G115 -- MIT cc_keyring stores native-endian int32 seconds.
	usecs := int32(binary.NativeEndian.Uint32(offBytes[4:])) // #nosec G115 -- MIT cc_keyring stores native-endian int32 microseconds.
	c.SetKDCTimeOffset(time.Duration(secs)*time.Second + time.Duration(usecs)*time.Microsecond)
}

func (s *keyringStore) loadCredentials(cacheID int, c *CCache) error {
	children, err := s.reader.readKeyringChildren(cacheID)
	if err != nil {
		return err
	}
	if len(children) > 2 {
		c.Credentials = make([]*Credential, 0, len(children)-2)
	}
	for _, childID := range children {
		cred, ok, err := s.loadCredentialKey(childID)
		if err != nil {
			return err
		}
		if ok {
			c.Credentials = append(c.Credentials, cred)
		}
	}
	return nil
}

func (s *keyringStore) loadCredentialKey(childID int) (*Credential, bool, error) {
	ktype, desc, err := s.reader.describe(childID)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, false, nil
		}
		return nil, false, err
	}
	if ktype != keyringTypeUser && ktype != keyringTypeBigKey {
		return nil, false, nil
	}
	if desc == keyringPrincKeyName || desc == keyringTimeOffsetName || desc == keyringPrimaryKeyName {
		return nil, false, nil
	}
	raw, err := s.reader.readKey(childID)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, false, nil
		}
		return nil, false, err
	}
	cred, err := unmarshalV4Credential(raw)
	if err != nil {
		return nil, false, fmt.Errorf("unmarshal KEYRING credential: %w", err)
	}
	return cred, true, nil
}

func (s *keyringStore) write(residual string, c *CCache) error {
	spec, err := parseKeyringSpec(residual, "")
	if err != nil {
		return err
	}
	collID, err := s.resolveCollection(spec, true)
	if err != nil {
		return err
	}
	subName, setPrimary, err := s.resolveWriteSubsidiary(spec, collID)
	if err != nil {
		return err
	}
	cacheID, err := s.prepareCacheRing(collID, subName)
	if err != nil {
		return err
	}
	if err := s.storeCacheContents(cacheID, c); err != nil {
		return err
	}
	if setPrimary && !spec.legacy {
		if err := s.writePrimaryName(collID, subName); err != nil {
			return err
		}
	}
	c.Path = formatKeyringPath(spec, subName)
	return nil
}

func (s *keyringStore) resolveWriteSubsidiary(spec keyringSpec, collID int) (string, bool, error) {
	if spec.subsidiary == "" {
		if existing, err := s.readPrimaryName(collID); err == nil && existing != "" {
			return existing, false, nil
		}
		name, err := generateRandomCacheName()
		if err != nil {
			return "", false, err
		}
		return name, true, nil
	}
	if !spec.legacy {
		if _, err := s.readPrimaryName(collID); errors.Is(err, fs.ErrNotExist) {
			return spec.subsidiary, true, nil
		}
	}
	return spec.subsidiary, false, nil
}

func (s *keyringStore) prepareCacheRing(collID int, subName string) (int, error) {
	cacheID, err := s.reader.search(collID, keyringTypeKeyring, subName)
	if err == nil {
		if cerr := s.writer.clear(cacheID); cerr != nil {
			return 0, cerr
		}
		return cacheID, nil
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return 0, err
	}
	return s.writer.addKey(keyringTypeKeyring, subName, nil, collID)
}

func (s *keyringStore) storeCacheContents(cacheID int, c *CCache) error {
	var buf bytes.Buffer
	if err := marshalV4PrincipalInto(&buf, c.DefaultPrincipal); err != nil {
		return fmt.Errorf("marshal KEYRING default principal: %w", err)
	}
	if _, err := s.writer.addKey(keyringTypeUser, keyringPrincKeyName, buf.Bytes(), cacheID); err != nil {
		return err
	}
	if offset, ok := c.KDCTimeOffset(); ok {
		var offBuf [8]byte
		secs := int32(offset / time.Second)                       // #nosec G115 -- bounded by cache int32 seconds.
		usecs := int32((offset % time.Second) / time.Microsecond) // #nosec G115 -- bounded to (-1e6, 1e6).
		binary.NativeEndian.PutUint32(offBuf[:4], uint32(secs))   // #nosec G115 -- wire encoding of signed int32 bit pattern.
		binary.NativeEndian.PutUint32(offBuf[4:], uint32(usecs))  // #nosec G115 -- wire encoding of signed int32 bit pattern.
		if _, err := s.writer.addKey(keyringTypeUser, keyringTimeOffsetName, offBuf[:], cacheID); err != nil {
			return err
		}
	}
	for i, cred := range c.Credentials {
		if err := marshalV4CredentialInto(&buf, cred); err != nil {
			return fmt.Errorf("marshal KEYRING credential %d: %w", i, err)
		}
		desc := cred.Server.PrincipalName.PrincipalNameString() + "@" + cred.Server.Realm
		if desc == "@" {
			desc = fmt.Sprintf("cred_%d", i)
		}
		keyType := keyringTypeUser
		if buf.Len() > keyringUserKeyMaxSize {
			keyType = keyringTypeBigKey
		}
		if _, err := s.writer.addKey(keyType, desc, buf.Bytes(), cacheID); err != nil {
			return err
		}
	}
	return nil
}

func (s *keyringStore) destroy(residual string) error {
	_, collID, subName, err := s.resolveExistingTarget(residual)
	if err != nil {
		return err
	}
	cacheID, err := s.reader.search(collID, keyringTypeKeyring, subName)
	if err != nil {
		return err
	}
	if err := s.writer.clear(cacheID); err != nil {
		return err
	}
	return s.writer.unlink(cacheID, collID)
}

func (s *keyringStore) list(residual string) ([]string, error) {
	spec, err := parseKeyringSpec(residual, "")
	if err != nil {
		return nil, err
	}
	collID, err := s.resolveCollection(spec, false)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	if spec.legacy {
		return s.listLegacy(spec, collID)
	}
	return s.listCollection(spec, collID)
}

func (s *keyringStore) listLegacy(spec keyringSpec, collID int) ([]string, error) {
	if _, err := s.reader.search(collID, keyringTypeKeyring, spec.subsidiary); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	return []string{formatKeyringPath(spec, spec.subsidiary)}, nil
}

func (s *keyringStore) listCollection(spec keyringSpec, collID int) ([]string, error) {
	primaryName, _ := s.readPrimaryName(collID)
	children, err := s.reader.readKeyringChildren(collID)
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(children))
	var primaryFull string
	for _, childID := range children {
		ktype, desc, derr := s.reader.describe(childID)
		if derr != nil || ktype != keyringTypeKeyring {
			continue
		}
		full := formatKeyringPath(spec, desc)
		if desc == primaryName {
			primaryFull = full
			continue
		}
		names = append(names, full)
	}
	slices.Sort(names)
	if primaryFull != "" {
		names = append(names, "")
		copy(names[1:], names)
		names[0] = primaryFull
	}
	return names, nil
}

func encodeKeyringPrimaryPayload(name string) []byte {
	buf := make([]byte, 8+len(name))
	binary.BigEndian.PutUint32(buf[0:4], keyringPrimaryVersion)
	binary.BigEndian.PutUint32(buf[4:8], uint32(len(name))) // #nosec G115 -- cache name length fits in uint32.
	copy(buf[8:], name)
	return buf
}

func decodeKeyringPrimaryPayload(payload []byte) (string, error) {
	if len(payload) < 8 {
		return "", errors.New("invalid KEYRING primary key payload")
	}
	version := binary.BigEndian.Uint32(payload[0:4])
	if version != keyringPrimaryVersion {
		return "", fmt.Errorf("unsupported KEYRING primary key version %d", version)
	}
	nameLen := binary.BigEndian.Uint32(payload[4:8])
	if uint64(8)+uint64(nameLen) > uint64(len(payload)) {
		return "", errors.New("truncated KEYRING primary key payload")
	}
	name := string(payload[8 : 8+nameLen])
	if name == "" || strings.ContainsRune(name, 0) {
		return "", errors.New("invalid KEYRING primary cache name")
	}
	return name, nil
}

func formatKeyringPath(spec keyringSpec, subName string) string {
	if spec.legacy {
		return CCacheSchemeKeyring + ":" + subName
	}
	if spec.anchor == keyringAnchorPersistent {
		return fmt.Sprintf("%s:%s:%d:%s", CCacheSchemeKeyring, spec.anchor, spec.uid, subName)
	}
	coll := strings.TrimPrefix(spec.collection, keyringCollectionPref)
	return fmt.Sprintf("%s:%s:%s:%s", CCacheSchemeKeyring, spec.anchor, coll, subName)
}
