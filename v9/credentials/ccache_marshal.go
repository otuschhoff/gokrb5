package credentials

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"time"

	"github.com/otuschhoff/gokrb5/v9/iana/nametype"
	"github.com/otuschhoff/gokrb5/v9/types"
)

const (
	configRealm      = "X-CACHECONF:"
	configDataPrefix = "krb5_ccache_conf_data"
	tgtServiceName   = "krbtgt"
)

// NewCCache creates an empty version 4 credential cache.
func NewCCache(defaultPrincipal types.PrincipalName, realm string) *CCache {
	c := &CCache{
		Version: ccacheVersion4,
		Header:  header{length: 0, fields: nil},
		DefaultPrincipal: Principal{
			Realm:         realm,
			PrincipalName: clonePrincipalName(defaultPrincipal),
		},
		Credentials: nil,
		Path:        "",
	}
	c.SetKDCTimeOffset(0)
	return c
}

// AddCredential appends cred to the cache.
func (c *CCache) AddCredential(cred *Credential) {
	if cred != nil {
		components := cred.Server.PrincipalName.NameString
		if len(components) == 2 && components[0] == tgtServiceName && !types.RealmEqual(cred.Client.Realm, components[1]) {
			_ = c.SetConfig("start_realm", "", components[1])
		}
		c.Credentials = append(c.Credentials, cred)
	}
}

// SetConfig stores or replaces an X-CACHECONF credential.
func (c *CCache) SetConfig(key, principalName, value string) error {
	if key == "" {
		return errors.New("credential cache config key is empty")
	}
	components := []string{configDataPrefix, key}
	if principalName != "" {
		components = append(components, principalName)
	}
	server := Principal{
		Realm: configRealm,
		PrincipalName: types.PrincipalName{
			NameType:   nametype.KRB_NT_UNKNOWN,
			NameString: components,
		},
	}
	for _, cred := range c.Credentials {
		if configPrincipalEqual(cred.Server, server) {
			cred.Ticket = []byte(value)
			return nil
		}
	}
	epoch := time.Unix(0, 0)
	cred := new(Credential)
	cred.Client = clonePrincipal(c.DefaultPrincipal)
	cred.Server = server
	cred.TicketFlags = types.NewKrbFlags()
	cred.AuthTime, cred.StartTime, cred.EndTime, cred.RenewTill = epoch, epoch, epoch, epoch
	cred.Ticket = []byte(value)
	c.Credentials = append(c.Credentials, cred)
	return nil
}

// GetConfig retrieves an X-CACHECONF value.
func (c *CCache) GetConfig(key, principalName string) (string, bool) {
	components := []string{configDataPrefix, key}
	if principalName != "" {
		components = append(components, principalName)
	}
	server := Principal{
		Realm:         configRealm,
		PrincipalName: types.PrincipalName{NameType: nametype.KRB_NT_UNKNOWN, NameString: components},
	}
	for _, cred := range c.Credentials {
		if configPrincipalEqual(cred.Server, server) {
			return string(cred.Ticket), true
		}
	}
	return "", false
}

func configPrincipalEqual(a, b Principal) bool {
	if a.Realm != b.Realm || len(a.PrincipalName.NameString) != len(b.PrincipalName.NameString) {
		return false
	}
	for i := range a.PrincipalName.NameString {
		if a.PrincipalName.NameString[i] != b.PrincipalName.NameString[i] {
			return false
		}
	}
	return true
}

// KDCTimeOffset returns the KDC time offset recorded in the cache header.
func (c *CCache) KDCTimeOffset() (time.Duration, bool) {
	for _, field := range c.Header.fields {
		if field.tag == headerFieldTagKDCOffset && len(field.value) == headerKDCOffsetSize {
			seconds := int32(binary.BigEndian.Uint32(field.value[:ccacheInt32Size]))      // #nosec G115 -- MIT v4 KDC offset stores signed int32 seconds.
			microseconds := int32(binary.BigEndian.Uint32(field.value[ccacheInt32Size:])) // #nosec G115 -- MIT v4 KDC offset stores signed int32 microseconds.
			return time.Duration(seconds)*time.Second + time.Duration(microseconds)*time.Microsecond, true
		}
	}
	return 0, false
}

// SetKDCTimeOffset stores the KDC time offset with microsecond precision,
// saturating only the seconds component to the cache's signed 32-bit range.
func (c *CCache) SetKDCTimeOffset(offset time.Duration) {
	seconds := offset / time.Second
	microseconds := (offset % time.Second) / time.Microsecond
	value := make([]byte, headerKDCOffsetSize)
	encodedSeconds, err := ccacheInt32("KDC offset seconds", int64(seconds))
	if err != nil {
		if seconds < 0 {
			encodedSeconds = math.MinInt32
		} else {
			encodedSeconds = math.MaxInt32
		}
	}
	encodedMicroseconds, err := ccacheInt32("KDC offset microseconds", int64(microseconds))
	if err != nil {
		encodedMicroseconds = 0
	}
	binary.BigEndian.PutUint32(value[:ccacheInt32Size], uint32(encodedSeconds))      // #nosec G115 -- MIT v4 KDC offset wire bit pattern.
	binary.BigEndian.PutUint32(value[ccacheInt32Size:], uint32(encodedMicroseconds)) // #nosec G115 -- MIT v4 KDC offset wire bit pattern.
	for i := range c.Header.fields {
		if c.Header.fields[i].tag == headerFieldTagKDCOffset {
			c.Header.fields[i].length = headerKDCOffsetSize
			c.Header.fields[i].value = value
			return
		}
	}
	c.Header.fields = append(c.Header.fields, headerField{
		tag:    headerFieldTagKDCOffset,
		length: headerKDCOffsetSize,
		value:  value,
	})
}

// Marshal returns c encoded as a version 3 or version 4 FILE credential cache.
func (c *CCache) Marshal() ([]byte, error) {
	return c.AppendMarshal(nil)
}

// AppendMarshal appends the version 3 or version 4 FILE credential cache
// encoding of c to dst and returns the extended slice.
func (c *CCache) AppendMarshal(dst []byte) ([]byte, error) {
	version := c.Version
	if version == 0 {
		version = ccacheVersion4
	}
	if version != ccacheVersion3 && version != ccacheVersion4 {
		return nil, fmt.Errorf("credential cache marshaling supports versions 3 and 4, not %d", version)
	}
	out := bytes.NewBuffer(dst)
	out.Grow(256 + len(c.Credentials)*256)
	out.WriteByte(ccacheMagic)
	out.WriteByte(version)
	if version == ccacheVersion4 {
		if err := marshalVersion4Header(out, c.Header); err != nil {
			return nil, err
		}
	}
	if err := marshalPrincipal(out, c.DefaultPrincipal); err != nil {
		return nil, fmt.Errorf("invalid default principal: %w", err)
	}
	for i, cred := range c.Credentials {
		if cred == nil {
			return nil, fmt.Errorf("credential %d is nil", i)
		}
		if err := marshalCredential(out, cred, version); err != nil {
			return nil, fmt.Errorf("invalid credential %d: %w", i, err)
		}
	}
	return out.Bytes(), nil
}

func writeUint16BE(out *bytes.Buffer, v uint16) {
	var b [ccacheUint16Size]byte
	binary.BigEndian.PutUint16(b[:], v)
	out.Write(b[:])
}

func writeInt32BE(out *bytes.Buffer, v int32) {
	var b [ccacheInt32Size]byte
	binary.BigEndian.PutUint32(b[:], uint32(v)) // #nosec G115 -- MIT ccache wire encoding of signed int32 bit pattern.
	out.Write(b[:])
}

func marshalVersion4Header(out *bytes.Buffer, h header) error {
	totalLen := 0
	for _, field := range h.fields {
		if len(field.value) > math.MaxUint16 {
			return errors.New("credential cache header field is too large")
		}
		if field.tag == headerFieldTagKDCOffset && len(field.value) != headerKDCOffsetSize {
			return errors.New("invalid credential cache KDC offset header")
		}
		totalLen += ccacheUint16Size + ccacheUint16Size + len(field.value)
		if totalLen > math.MaxUint16 {
			return errors.New("credential cache header is too large")
		}
	}
	headerLength, err := ccacheUint16("header length", int64(totalLen))
	if err != nil {
		return err
	}
	writeUint16BE(out, headerLength)
	for _, field := range h.fields {
		length, convertErr := ccacheUint16("header field length", int64(len(field.value)))
		if convertErr != nil {
			return convertErr
		}
		writeUint16BE(out, field.tag)
		writeUint16BE(out, length)
		out.Write(field.value)
	}
	return nil
}

func ccacheInt32(name string, value int64) (int32, error) {
	if value < math.MinInt32 || value > math.MaxInt32 {
		return 0, fmt.Errorf("credential cache %s %d exceeds int32 range", name, value)
	}
	return int32(value), nil
}

func ccacheUint16(name string, value int64) (uint16, error) {
	if value < 0 || value > math.MaxUint16 {
		return 0, fmt.Errorf("credential cache %s %d exceeds uint16 range", name, value)
	}
	return uint16(value), nil
}

func marshalPrincipal(out *bytes.Buffer, p Principal) error {
	if len(p.PrincipalName.NameString) > math.MaxInt32 {
		return errors.New("too many principal components")
	}
	writeInt32BE(out, p.PrincipalName.NameType)
	componentCount, err := ccacheInt32("principal component count", int64(len(p.PrincipalName.NameString)))
	if err != nil {
		return err
	}
	writeInt32BE(out, componentCount)
	if err := marshalStringData(out, p.Realm); err != nil {
		return err
	}
	for _, component := range p.PrincipalName.NameString {
		if err := marshalStringData(out, component); err != nil {
			return err
		}
	}
	return nil
}

func marshalCredential(out *bytes.Buffer, cred *Credential, version uint8) error {
	if err := marshalPrincipal(out, cred.Client); err != nil {
		return err
	}
	if err := marshalPrincipal(out, cred.Server); err != nil {
		return err
	}
	if err := marshalCredentialKey(out, cred, version); err != nil {
		return err
	}
	if err := marshalCredentialTimes(out, cred); err != nil {
		return err
	}
	if cred.IsSKey {
		out.WriteByte(1)
	} else {
		out.WriteByte(0)
	}
	if err := marshalTicketFlags(out, cred.TicketFlags.Bytes); err != nil {
		return err
	}
	if err := marshalCredentialAddresses(out, cred.Addresses); err != nil {
		return err
	}
	if err := marshalCredentialAuthData(out, cred.AuthData); err != nil {
		return err
	}
	if err := marshalData(out, cred.Ticket); err != nil {
		return err
	}
	return marshalData(out, cred.SecondTicket)
}

func marshalCredentialKey(out *bytes.Buffer, cred *Credential, version uint8) error {
	if cred.Key.KeyType < 0 || cred.Key.KeyType > math.MaxUint16 {
		return errors.New("credential enctype is outside uint16 range")
	}
	keyType, err := ccacheUint16("credential enctype", int64(cred.Key.KeyType))
	if err != nil {
		return err
	}
	writeUint16BE(out, keyType)
	if version == ccacheVersion3 {
		writeUint16BE(out, keyType)
	}
	return marshalData(out, cred.Key.KeyValue)
}

func marshalCredentialTimes(out *bytes.Buffer, cred *Credential) error {
	for _, timestamp := range [4]time.Time{cred.AuthTime, cred.StartTime, cred.EndTime, cred.RenewTill} {
		seconds := int64(0)
		if !timestamp.IsZero() {
			seconds = timestamp.Unix()
		}
		if seconds < math.MinInt32 || seconds > math.MaxInt32 {
			return errors.New("credential timestamp is outside int32 range")
		}
		encoded, err := ccacheInt32("credential timestamp", seconds)
		if err != nil {
			return err
		}
		writeInt32BE(out, encoded)
	}
	return nil
}

func marshalTicketFlags(out *bytes.Buffer, flags []byte) error {
	if len(flags) == 0 {
		var zeroFlags [ccacheTicketFlagsSize]byte
		out.Write(zeroFlags[:])
		return nil
	}
	if len(flags) != ccacheTicketFlagsSize {
		return errors.New("credential ticket flags must contain 4 bytes")
	}
	out.Write(flags)
	return nil
}

func marshalCredentialAddresses(out *bytes.Buffer, addresses []types.HostAddress) error {
	if len(addresses) > math.MaxInt32 {
		return errors.New("too many credential addresses")
	}
	count, err := ccacheInt32("credential address count", int64(len(addresses)))
	if err != nil {
		return err
	}
	writeInt32BE(out, count)
	for _, address := range addresses {
		if address.AddrType < 0 || address.AddrType > math.MaxUint16 {
			return errors.New("address type is outside uint16 range")
		}
		addressType, convertErr := ccacheUint16("address type", int64(address.AddrType))
		if convertErr != nil {
			return convertErr
		}
		writeUint16BE(out, addressType)
		if err := marshalData(out, address.Address); err != nil {
			return err
		}
	}
	return nil
}

func marshalCredentialAuthData(out *bytes.Buffer, authData []types.AuthorizationDataEntry) error {
	if len(authData) > math.MaxInt32 {
		return errors.New("too many authorization data entries")
	}
	count, err := ccacheInt32("credential authorization data count", int64(len(authData)))
	if err != nil {
		return err
	}
	writeInt32BE(out, count)
	for _, entry := range authData {
		if entry.ADType < 0 || entry.ADType > math.MaxUint16 {
			return errors.New("authorization data type is outside uint16 range")
		}
		authDataType, convertErr := ccacheUint16("authorization data type", int64(entry.ADType))
		if convertErr != nil {
			return convertErr
		}
		writeUint16BE(out, authDataType)
		if err := marshalData(out, entry.ADData); err != nil {
			return err
		}
	}
	return nil
}

func marshalData(out *bytes.Buffer, data []byte) error {
	if len(data) > math.MaxInt32 {
		return errors.New("credential cache data field is too large")
	}
	count, err := ccacheInt32("credential cache data field length", int64(len(data)))
	if err != nil {
		return err
	}
	writeInt32BE(out, count)
	out.Write(data)
	return nil
}

func marshalStringData(out *bytes.Buffer, data string) error {
	if len(data) > math.MaxInt32 {
		return errors.New("credential cache data field is too large")
	}
	count, err := ccacheInt32("credential cache data field length", int64(len(data)))
	if err != nil {
		return err
	}
	writeInt32BE(out, count)
	out.WriteString(data)
	return nil
}

// WriteFile writes c to the credential cache identified by path for any
// supported backend (FILE, MEMORY, DIR, KCM, or KEYRING).
// FILE and DIR caches are written atomically with mode 0600.
func (c *CCache) WriteFile(path string) error {
	ref, err := ParseCCacheName(path)
	if err != nil {
		return err
	}
	return writeCCacheByRef(ref, c)
}

func clonePrincipal(p Principal) Principal {
	p.PrincipalName = clonePrincipalName(p.PrincipalName)
	return p
}

func clonePrincipalName(p types.PrincipalName) types.PrincipalName {
	p.NameString = append([]string(nil), p.NameString...)
	return p
}
