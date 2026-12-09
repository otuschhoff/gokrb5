// Package pkinit implements PKINIT (RFC 4556) certificate-based pre-authentication.
package pkinit

import (
	"bytes"
	"encoding/asn1"
	"errors"
	"fmt"
	"math"
	"time"

	"github.com/otuschhoff/gokrb5/v9/types"
)

// OIDPKINITAuthData returns the PKINIT id-pkauthdata OID (1.3.6.1.5.2.3.1).
func OIDPKINITAuthData() asn1.ObjectIdentifier { return asn1.ObjectIdentifier{1, 3, 6, 1, 5, 2, 3, 1} }

// OIDPKINITDHKeyData returns the PKINIT id-pkdhkeydata OID (1.3.6.1.5.2.3.2).
func OIDPKINITDHKeyData() asn1.ObjectIdentifier { return asn1.ObjectIdentifier{1, 3, 6, 1, 5, 2, 3, 2} }

// OIDPKINITRKeyData returns the PKINIT id-pkrkeydata OID (1.3.6.1.5.2.3.3).
func OIDPKINITRKeyData() asn1.ObjectIdentifier { return asn1.ObjectIdentifier{1, 3, 6, 1, 5, 2, 3, 3} }

// OIDPKINITClientAuth returns the PKINIT id-pkinit-KPClientAuth EKU OID (1.3.6.1.5.2.3.4).
func OIDPKINITClientAuth() asn1.ObjectIdentifier {
	return asn1.ObjectIdentifier{1, 3, 6, 1, 5, 2, 3, 4}
}

// OIDPKINITKDC returns the PKINIT id-pkinit-KPKdc EKU OID (1.3.6.1.5.2.3.5).
func OIDPKINITKDC() asn1.ObjectIdentifier { return asn1.ObjectIdentifier{1, 3, 6, 1, 5, 2, 3, 5} }

// OIDPKINITSAN returns the PKINIT id-pkinit-san OID (1.3.6.1.5.2.2).
func OIDPKINITSAN() asn1.ObjectIdentifier { return asn1.ObjectIdentifier{1, 3, 6, 1, 5, 2, 2} }

// OIDKDFSHA1 returns the RFC 8636 id-pkinit-kdf-ah-sha1 OID (1.3.6.1.5.2.3.6.1).
func OIDKDFSHA1() asn1.ObjectIdentifier { return asn1.ObjectIdentifier{1, 3, 6, 1, 5, 2, 3, 6, 1} }

// OIDKDFSHA256 returns the RFC 8636 id-pkinit-kdf-ah-sha256 OID (1.3.6.1.5.2.3.6.2).
func OIDKDFSHA256() asn1.ObjectIdentifier { return asn1.ObjectIdentifier{1, 3, 6, 1, 5, 2, 3, 6, 2} }

// OIDKDFSHA512 returns the RFC 8636 id-pkinit-kdf-ah-sha512 OID (1.3.6.1.5.2.3.6.3).
func OIDKDFSHA512() asn1.ObjectIdentifier { return asn1.ObjectIdentifier{1, 3, 6, 1, 5, 2, 3, 6, 3} }

// OIDKDFSHA384 returns the RFC 8636 id-pkinit-kdf-ah-sha384 OID (1.3.6.1.5.2.3.6.4).
func OIDKDFSHA384() asn1.ObjectIdentifier { return asn1.ObjectIdentifier{1, 3, 6, 1, 5, 2, 3, 6, 4} }

const (
	authPackAuthenticatorTag = iota
	authPackPublicValueTag
	authPackCMSTypesTag
	authPackDHNonceTag
	authPackKDFsTag
	authPackFieldCount
)

const (
	dhRepSignedDataTag = iota
	dhRepServerNonceTag
	dhRepKDFTag
)

// AlgorithmIdentifier identifies a PKIX or CMS algorithm and its parameters.
type AlgorithmIdentifier struct {
	Algorithm  asn1.ObjectIdentifier
	Parameters asn1.RawValue `asn1:"optional"`
}

// SubjectPublicKeyInfo carries a public key and its algorithm parameters.
type SubjectPublicKeyInfo struct {
	Algorithm        AlgorithmIdentifier
	SubjectPublicKey asn1.BitString
}

// ExternalPrincipalIdentifier identifies a certificate or principal key.
type ExternalPrincipalIdentifier struct {
	SubjectName          []byte `asn1:"optional,tag:0"`
	IssuerAndSerial      []byte `asn1:"optional,tag:1"`
	SubjectKeyIdentifier []byte `asn1:"optional,tag:2"`
}

// PAPKAsReq is the PA-PK-AS-REQ value from RFC 4556.
type PAPKAsReq struct {
	SignedAuthPack    []byte                        `asn1:"tag:0"`
	TrustedCertifiers []ExternalPrincipalIdentifier `asn1:"optional,explicit,tag:1"`
	KDCPkID           []byte                        `asn1:"optional,tag:2"`
}

// KDFAlgorithmID identifies an RFC 8636 PKINIT KDF.
type KDFAlgorithmID struct {
	ID asn1.ObjectIdentifier `asn1:"explicit,tag:0"`
}

// AuthPack is signed by the client in PA-PK-AS-REQ.
type AuthPack struct {
	PKAuthenticator   PKAuthenticator       `asn1:"explicit,tag:0"`
	ClientPublicValue *SubjectPublicKeyInfo `asn1:"optional,explicit,tag:1"`
	SupportedCMSTypes []AlgorithmIdentifier `asn1:"optional,explicit,tag:2"`
	ClientDHNonce     []byte                `asn1:"optional,explicit,tag:3"`
	SupportedKDFs     []KDFAlgorithmID      `asn1:"optional,explicit,tag:4"`
}

// PKAuthenticator binds a signed PKINIT request to its KDC request body.
type PKAuthenticator struct {
	CUSec          int       `asn1:"explicit,tag:0"`
	CTime          time.Time `asn1:"generalized,explicit,tag:1"`
	Nonce          int64     `asn1:"explicit,tag:2"`
	PAChecksum     []byte    `asn1:"optional,explicit,tag:3"`
	FreshnessToken []byte    `asn1:"optional,explicit,tag:4"`
}

// DHRepInfo carries the KDC's signed DH public value and negotiated KDF.
type DHRepInfo struct {
	DHSignedData  []byte          `asn1:"tag:0"`
	ServerDHNonce []byte          `asn1:"optional,explicit,tag:1"`
	KDF           *KDFAlgorithmID `asn1:"optional,explicit,tag:2"`
}

// PAPKAsRep is the PA-PK-AS-REP CHOICE. Exactly one field must be set.
type PAPKAsRep struct {
	DHInfo     *DHRepInfo
	EncKeyPack []byte
}

// KDCDHKeyInfo is the signed KDC DH contribution.
type KDCDHKeyInfo struct {
	SubjectPublicKey asn1.BitString `asn1:"explicit,tag:0"`
	Nonce            int64          `asn1:"explicit,tag:1"`
	DHKeyExpiration  time.Time      `asn1:"optional,generalized,explicit,tag:2"`
}

// ReplyKeyPack carries an RSA-delivered AS reply key and request checksum.
type ReplyKeyPack struct {
	ReplyKey   types.EncryptionKey `asn1:"explicit,tag:0"`
	ASChecksum types.Checksum      `asn1:"explicit,tag:1"`
}

// KRB5PrincipalName is the id-pkinit-san principal representation.
type KRB5PrincipalName struct {
	Realm         string              `asn1:"generalstring,explicit,tag:0"`
	PrincipalName types.PrincipalName `asn1:"explicit,tag:1"`
}

// TDCMSDigestAlgorithms lists trusted CMS digest algorithms (TD-CMS-DIGEST-ALGORITHMS).
// TD (trusted data) ASN.1 type aliases for PKINIT (RFC 4556 section 5.2.2).
type (
	// TDDHParameters lists trusted Diffie-Hellman parameters (TD-DH-PARAMETERS).
	TDDHParameters []AlgorithmIdentifier
	// TDTrustedCertifiers lists trusted certification authorities (TD-TRUSTED-CERTIFIERS).
	TDTrustedCertifiers []ExternalPrincipalIdentifier
	// TDInvalidCertificates lists invalid certificates (TD-INVALID-CERTIFICATES).
	TDInvalidCertificates []ExternalPrincipalIdentifier
	TDCMSDigestAlgorithms []AlgorithmIdentifier
)

// TDCertDigestAlgorithms carries acceptable and rejected certificate digests.
type TDCertDigestAlgorithms struct {
	AllowedAlgorithms []AlgorithmIdentifier `asn1:"explicit,tag:0"`
	RejectedAlgorithm *AlgorithmIdentifier  `asn1:"optional,explicit,tag:1"`
}

// OtherInfo is the RFC 8636 structured KDF context.
type OtherInfo struct {
	AlgorithmID  AlgorithmIdentifier
	PartyUInfo   []byte `asn1:"explicit,tag:0"`
	PartyVInfo   []byte `asn1:"explicit,tag:1"`
	SuppPubInfo  []byte `asn1:"optional,explicit,tag:2"`
	SuppPrivInfo []byte `asn1:"optional,explicit,tag:3"`
}

// PKINITSuppPubInfo binds an RFC 8636 KDF result to the exchange.
//
//revive:disable-next-line:exported Keep the published type name for API compatibility.
type PKINITSuppPubInfo struct {
	EType   int32  `asn1:"explicit,tag:0"`
	ASReq   []byte `asn1:"explicit,tag:1"`
	PKASRep []byte `asn1:"explicit,tag:2"`
}

func strictUnmarshal(b []byte, value any) error {
	rest, err := asn1.Unmarshal(b, value)
	if err != nil {
		return fmt.Errorf("decode PKINIT DER value: %w", err)
	}
	if len(rest) != 0 {
		return fmt.Errorf("PKINIT value contains %d trailing bytes", len(rest))
	}
	return nil
}

func marshalDER(name string, value any) ([]byte, error) {
	der, err := asn1.Marshal(value)
	if err != nil {
		return nil, fmt.Errorf("marshal PKINIT %s: %w", name, err)
	}
	return der, nil
}

// Marshal marshals PAPKAsReq to its DER encoding.
func (m PAPKAsReq) Marshal() ([]byte, error) { return marshalDER("PA-PK-AS-REQ", m) }

// Unmarshal unmarshals DER bytes into PAPKAsReq.
func (m *PAPKAsReq) Unmarshal(b []byte) error { return strictUnmarshal(b, m) }

func marshalExplicit(tag int, value any) ([]byte, error) {
	inner, err := asn1.Marshal(value)
	if err != nil {
		return nil, fmt.Errorf("marshal PKINIT field [%d]: %w", tag, err)
	}
	der, err := asn1.Marshal(contextValue(tag, true, inner))
	if err != nil {
		return nil, fmt.Errorf("wrap PKINIT field [%d] in DER: %w", tag, err)
	}
	return der, nil
}

func contextValue(tag int, compound bool, value []byte) asn1.RawValue {
	return asn1.RawValue{
		Class: asn1.ClassContextSpecific, Tag: tag, IsCompound: compound, Bytes: value, FullBytes: nil,
	}
}

func marshalSequence(fields ...[]byte) ([]byte, error) {
	return marshalDER("DER sequence", asn1.RawValue{
		Class: asn1.ClassUniversal, Tag: asn1.TagSequence, IsCompound: true,
		Bytes: bytes.Join(fields, nil), FullBytes: nil,
	})
}

func sequenceFields(b []byte) ([]asn1.RawValue, error) {
	var sequence asn1.RawValue
	if err := strictUnmarshal(b, &sequence); err != nil {
		return nil, err
	}
	if sequence.Class != asn1.ClassUniversal || sequence.Tag != asn1.TagSequence || !sequence.IsCompound {
		return nil, errors.New("PKINIT value is not a DER SEQUENCE")
	}
	var fields []asn1.RawValue
	rest := sequence.Bytes
	lastTag := -1
	for len(rest) > 0 {
		var field asn1.RawValue
		var err error
		rest, err = asn1.Unmarshal(rest, &field)
		if err != nil {
			return nil, fmt.Errorf("decode PKINIT DER sequence field: %w", err)
		}
		if field.Class != asn1.ClassContextSpecific {
			return nil, fmt.Errorf("PKINIT field has class %d, want context-specific", field.Class)
		}
		if field.Tag <= lastTag {
			return nil, fmt.Errorf("PKINIT field tag %d is duplicated or out of order", field.Tag)
		}
		lastTag = field.Tag
		fields = append(fields, field)
	}
	return fields, nil
}

func unmarshalExplicit(field asn1.RawValue, value any) error {
	if !field.IsCompound {
		return fmt.Errorf("PKINIT field [%d] is not explicit", field.Tag)
	}
	return strictUnmarshal(field.Bytes, value)
}

// Marshal marshals AuthPack to its DER encoding.
func (m AuthPack) Marshal() ([]byte, error) {
	if err := m.Validate(); err != nil {
		return nil, err
	}
	fields := make([][]byte, 0, authPackFieldCount)
	field, err := marshalExplicit(authPackAuthenticatorTag, m.PKAuthenticator)
	if err != nil {
		return nil, err
	}
	fields = append(fields, field)
	if m.ClientPublicValue != nil {
		field, err = marshalExplicit(authPackPublicValueTag, *m.ClientPublicValue)
		if err != nil {
			return nil, err
		}
		fields = append(fields, field)
	}
	fields, err = m.marshalOptionalFields(fields)
	if err != nil {
		return nil, err
	}
	return marshalSequence(fields...)
}

// Unmarshal unmarshals DER bytes into AuthPack.
func (m *AuthPack) Unmarshal(b []byte) error {
	fields, err := sequenceFields(b)
	if err != nil {
		return err
	}
	var empty AuthPack
	*m = empty
	for _, field := range fields {
		if err := m.unmarshalField(field); err != nil {
			return err
		}
	}
	return m.Validate()
}

// Validate checks PKAuthenticator constraints which ASN.1 tags cannot express.
func (m AuthPack) Validate() error {
	if m.PKAuthenticator.CUSec < 0 || m.PKAuthenticator.CUSec > 999999 {
		return fmt.Errorf("PKINIT cusec %d is outside 0..999999", m.PKAuthenticator.CUSec)
	}
	if m.PKAuthenticator.Nonce < 0 || uint64(m.PKAuthenticator.Nonce) > math.MaxUint32 {
		return fmt.Errorf("PKINIT nonce %d is outside uint32", m.PKAuthenticator.Nonce)
	}
	if len(m.PKAuthenticator.PAChecksum) == 0 {
		return errors.New("PKINIT paChecksum is required")
	}
	return nil
}

func (m AuthPack) marshalOptionalFields(fields [][]byte) ([][]byte, error) {
	if len(m.SupportedCMSTypes) > 0 {
		field, err := marshalExplicit(authPackCMSTypesTag, m.SupportedCMSTypes)
		if err != nil {
			return nil, err
		}
		fields = append(fields, field)
	}
	if len(m.ClientDHNonce) > 0 {
		field, err := marshalExplicit(authPackDHNonceTag, m.ClientDHNonce)
		if err != nil {
			return nil, err
		}
		fields = append(fields, field)
	}
	if len(m.SupportedKDFs) > 0 {
		field, err := marshalExplicit(authPackKDFsTag, m.SupportedKDFs)
		if err != nil {
			return nil, err
		}
		fields = append(fields, field)
	}
	return fields, nil
}

func (m *AuthPack) unmarshalField(field asn1.RawValue) error {
	switch field.Tag {
	case authPackAuthenticatorTag:
		return unmarshalExplicit(field, &m.PKAuthenticator)
	case authPackPublicValueTag:
		var value SubjectPublicKeyInfo
		if err := unmarshalExplicit(field, &value); err != nil {
			return err
		}
		m.ClientPublicValue = &value
		return nil
	case authPackCMSTypesTag:
		return unmarshalExplicit(field, &m.SupportedCMSTypes)
	case authPackDHNonceTag:
		return unmarshalExplicit(field, &m.ClientDHNonce)
	case authPackKDFsTag:
		return unmarshalExplicit(field, &m.SupportedKDFs)
	default:
		return fmt.Errorf("unsupported AuthPack field tag %d", field.Tag)
	}
}

// Marshal encodes the PA-PK-AS-REP CHOICE.
func (m PAPKAsRep) Marshal() ([]byte, error) {
	if (m.DHInfo == nil) == (m.EncKeyPack == nil) {
		return nil, errors.New("PA-PK-AS-REP must contain exactly one reply choice")
	}
	if m.DHInfo != nil {
		inner, err := m.DHInfo.Marshal()
		if err != nil {
			return nil, err
		}
		return marshalDER("PA-PK-AS-REP dhInfo", contextValue(0, true, inner))
	}
	return marshalDER("PA-PK-AS-REP encKeyPack", contextValue(1, false, m.EncKeyPack))
}

// Unmarshal decodes one supported PA-PK-AS-REP CHOICE arm.
func (m *PAPKAsRep) Unmarshal(b []byte) error {
	var raw asn1.RawValue
	if err := strictUnmarshal(b, &raw); err != nil {
		return err
	}
	if raw.Class != asn1.ClassContextSpecific {
		return fmt.Errorf("PA-PK-AS-REP has class %d, want context-specific", raw.Class)
	}
	m.DHInfo = nil
	m.EncKeyPack = nil
	switch raw.Tag {
	case 0:
		if !raw.IsCompound {
			return errors.New("PA-PK-AS-REP dhInfo is not constructed")
		}
		var info DHRepInfo
		if err := info.Unmarshal(raw.Bytes); err != nil {
			return fmt.Errorf("decode PA-PK-AS-REP dhInfo: %w", err)
		}
		m.DHInfo = &info
	case 1:
		if raw.IsCompound {
			return errors.New("PA-PK-AS-REP encKeyPack is constructed")
		}
		m.EncKeyPack = append([]byte(nil), raw.Bytes...)
	default:
		return fmt.Errorf("unsupported PA-PK-AS-REP choice tag %d", raw.Tag)
	}
	return nil
}

// Marshal encodes DHRepInfo with its RFC 8636 optional KDF extension.
func (m DHRepInfo) Marshal() ([]byte, error) {
	if len(m.DHSignedData) == 0 {
		return nil, errors.New("PKINIT dhSignedData is required")
	}
	field, err := marshalDER("dhSignedData", contextValue(dhRepSignedDataTag, false, m.DHSignedData))
	if err != nil {
		return nil, err
	}
	fields := [][]byte{field}
	if len(m.ServerDHNonce) > 0 {
		field, err = marshalExplicit(dhRepServerNonceTag, m.ServerDHNonce)
		if err != nil {
			return nil, err
		}
		fields = append(fields, field)
	}
	if m.KDF != nil {
		field, err = marshalExplicit(dhRepKDFTag, *m.KDF)
		if err != nil {
			return nil, err
		}
		fields = append(fields, field)
	}
	return marshalSequence(fields...)
}

// Unmarshal decodes DHRepInfo and rejects unknown or malformed extensions.
func (m *DHRepInfo) Unmarshal(b []byte) error {
	fields, err := sequenceFields(b)
	if err != nil {
		return err
	}
	var empty DHRepInfo
	*m = empty
	for _, field := range fields {
		if err := m.unmarshalField(field); err != nil {
			return err
		}
	}
	if len(m.DHSignedData) == 0 {
		return errors.New("PKINIT dhSignedData is required")
	}
	return nil
}

func (m *DHRepInfo) unmarshalField(field asn1.RawValue) error {
	switch field.Tag {
	case dhRepSignedDataTag:
		if field.IsCompound {
			return errors.New("PKINIT dhSignedData is constructed")
		}
		m.DHSignedData = append([]byte(nil), field.Bytes...)
		return nil
	case dhRepServerNonceTag:
		return unmarshalExplicit(field, &m.ServerDHNonce)
	case dhRepKDFTag:
		var kdf KDFAlgorithmID
		if err := unmarshalExplicit(field, &kdf); err != nil {
			return err
		}
		m.KDF = &kdf
		return nil
	default:
		return fmt.Errorf("unsupported DHRepInfo field tag %d", field.Tag)
	}
}

// Marshal marshals KDCDHKeyInfo to its DER encoding.
func (m KDCDHKeyInfo) Marshal() ([]byte, error) {
	if m.Nonce < 0 || uint64(m.Nonce) > math.MaxUint32 {
		return nil, fmt.Errorf("PKINIT nonce %d is outside uint32", m.Nonce)
	}
	return marshalDER("KDCDHKeyInfo", m)
}

// Unmarshal unmarshals DER bytes into KDCDHKeyInfo.
func (m *KDCDHKeyInfo) Unmarshal(b []byte) error {
	if err := strictUnmarshal(b, m); err != nil {
		return err
	}
	if m.Nonce < 0 || uint64(m.Nonce) > math.MaxUint32 {
		return fmt.Errorf("PKINIT nonce %d is outside uint32", m.Nonce)
	}
	return nil
}

// Marshal marshals ReplyKeyPack to its DER encoding.
func (m ReplyKeyPack) Marshal() ([]byte, error) { return marshalDER("ReplyKeyPack", m) }

// Unmarshal unmarshals DER bytes into ReplyKeyPack.
func (m *ReplyKeyPack) Unmarshal(b []byte) error { return strictUnmarshal(b, m) }
