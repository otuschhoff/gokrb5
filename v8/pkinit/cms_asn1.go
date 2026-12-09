package pkinit

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"math/big"
	"time"
)

// RFC 5652 CMS OIDs.
//
//nolint:gochecknoglobals // Static read-only OID slices used for ASN.1 comparisons; slices cannot be constants.
var (
	oidCMSContentTypeData       = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 1}
	oidCMSContentTypeSignedData = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2}

	oidCMSAttrContentType   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 3}
	oidCMSAttrMessageDigest = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 4}
	oidCMSAttrSigningTime   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 5}

	oidDigestSHA1   = asn1.ObjectIdentifier{1, 3, 14, 3, 2, 26}
	oidDigestSHA256 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}
	oidDigestSHA384 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 2}
	oidDigestSHA512 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 3}

	oidPubKeyRSA   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 1}
	oidPubKeyECDSA = asn1.ObjectIdentifier{1, 2, 840, 10045, 2, 1}

	oidSigSHA1WithRSA     = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 5}
	oidSigSHA256WithRSA   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 11}
	oidSigSHA384WithRSA   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 12}
	oidSigSHA512WithRSA   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 13}
	oidSigECDSAWithSHA1   = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 1}
	oidSigECDSAWithSHA256 = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 2}
	oidSigECDSAWithSHA384 = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 3}
	oidSigECDSAWithSHA512 = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 4}
)

const (
	cmsVersion1 = 1
	cmsVersion3 = 3
	asn1TagSet  = 0x31
)

type cmsSignedData struct {
	Version          int
	DigestAlgorithms []pkix.AlgorithmIdentifier `asn1:"set"`
	EncapContentInfo cmsEncapsulatedContentInfo
	Certificates     []asn1.RawValue `asn1:"optional,set,tag:0"`
	CRLs             []asn1.RawValue `asn1:"optional,set,tag:1"`
	SignerInfos      []cmsSignerInfo `asn1:"set"`
}

type cmsEncapsulatedContentInfo struct {
	EContentType asn1.ObjectIdentifier
	EContent     asn1.RawValue `asn1:"optional,explicit,tag:0"`
}

type cmsSignerInfo struct {
	Version            int
	SID                asn1.RawValue
	DigestAlgorithm    pkix.AlgorithmIdentifier
	SignedAttrs        cmsAttributes `asn1:"optional,tag:0"`
	SignatureAlgorithm pkix.AlgorithmIdentifier
	Signature          []byte
	UnsignedAttrs      cmsAttributes `asn1:"set,optional,tag:1"`
}

type cmsAttribute struct {
	Type   asn1.ObjectIdentifier
	Values asn1.RawValue
}

type cmsAttributes []cmsAttribute

func newCMSEncapsulatedContentInfo(contentType asn1.ObjectIdentifier, content []byte) (cmsEncapsulatedContentInfo, error) {
	octets, err := asn1.Marshal(asn1.RawValue{
		Class:      asn1.ClassUniversal,
		Tag:        asn1.TagOctetString,
		Bytes:      content,
		IsCompound: false,
	})
	if err != nil {
		return cmsEncapsulatedContentInfo{}, fmt.Errorf("marshal eContent octet string: %w", err)
	}
	return cmsEncapsulatedContentInfo{
		EContentType: contentType,
		EContent: asn1.RawValue{
			Class:      asn1.ClassContextSpecific,
			Tag:        0,
			Bytes:      octets,
			IsCompound: true,
		},
	}, nil
}

func (eci cmsEncapsulatedContentInfo) contentValue() ([]byte, error) {
	if eci.EContent.Bytes == nil {
		return nil, nil
	}
	var octets asn1.RawValue
	rest, err := asn1.Unmarshal(eci.EContent.Bytes, &octets)
	if err != nil {
		return nil, fmt.Errorf("unmarshal eContent octet string: %w", err)
	}
	if len(rest) > 0 {
		return nil, fmt.Errorf("eContent has %d trailing bytes", len(rest))
	}
	if octets.Class != asn1.ClassUniversal || octets.Tag != asn1.TagOctetString || octets.IsCompound {
		return nil, errors.New("eContent is not a primitive OCTET STRING")
	}
	return octets.Bytes, nil
}

func (sd *cmsSignedData) x509Certificates() ([]*x509.Certificate, error) {
	certs := make([]*x509.Certificate, 0, len(sd.Certificates))
	for _, raw := range sd.Certificates {
		if raw.Class != asn1.ClassUniversal || raw.Tag != asn1.TagSequence {
			continue
		}
		cert, err := x509.ParseCertificate(raw.FullBytes)
		if err != nil {
			return nil, fmt.Errorf("parse CMS certificate: %w", err)
		}
		certs = append(certs, cert)
	}
	return certs, nil
}

func (si cmsSignerInfo) findCertificate(certs []*x509.Certificate) (*x509.Certificate, error) {
	switch si.Version {
	case cmsVersion1:
		return findCertByIssuerAndSerial(si.SID.FullBytes, certs)
	case cmsVersion3:
		return findCertBySKI(si.SID, certs)
	default:
		return nil, fmt.Errorf("unsupported CMS SignerInfo version %d", si.Version)
	}
}

func findCertByIssuerAndSerial(rawSID []byte, certs []*x509.Certificate) (*x509.Certificate, error) {
	var ias cmsIssuerAndSerialNumber
	rest, err := asn1.Unmarshal(rawSID, &ias)
	if err != nil || len(rest) > 0 {
		return nil, errors.New("invalid CMS IssuerAndSerialNumber")
	}
	for _, cert := range certs {
		if bytes.Equal(cert.RawIssuer, ias.Issuer.FullBytes) && cert.SerialNumber.Cmp(ias.SerialNumber) == 0 {
			return cert, nil
		}
	}
	return nil, errors.New("no matching signer certificate found")
}

func findCertBySKI(rawSID asn1.RawValue, certs []*x509.Certificate) (*x509.Certificate, error) {
	if rawSID.Class != asn1.ClassContextSpecific || rawSID.Tag != 0 || rawSID.IsCompound {
		return nil, errors.New("invalid CMS SubjectKeyIdentifier")
	}
	for _, cert := range certs {
		if len(cert.SubjectKeyId) > 0 && bytes.Equal(cert.SubjectKeyId, rawSID.Bytes) {
			return cert, nil
		}
	}
	return nil, errors.New("no matching signer certificate found")
}

func (attrs cmsAttributes) onlyAttributeValue(target asn1.ObjectIdentifier) (asn1.RawValue, error) {
	var found asn1.RawValue
	count := 0
	for _, attr := range attrs {
		if !attr.Type.Equal(target) {
			continue
		}
		if attr.Values.Class != asn1.ClassUniversal || attr.Values.Tag != asn1.TagSet || !attr.Values.IsCompound {
			return asn1.RawValue{}, errors.New("CMS attribute values is not a SET")
		}
		var elem asn1.RawValue
		rest, err := asn1.Unmarshal(attr.Values.Bytes, &elem)
		if err != nil || len(rest) > 0 {
			return asn1.RawValue{}, errors.New("CMS attribute must have a single value")
		}
		found = elem
		count++
	}
	if count != 1 {
		return asn1.RawValue{}, fmt.Errorf("CMS attribute count %d, want 1", count)
	}
	return found, nil
}

func (si cmsSignerInfo) contentTypeAttribute() (asn1.ObjectIdentifier, error) {
	rv, err := si.SignedAttrs.onlyAttributeValue(oidCMSAttrContentType)
	if err != nil {
		return nil, err
	}
	var ct asn1.ObjectIdentifier
	rest, err := asn1.Unmarshal(rv.FullBytes, &ct)
	if err != nil || len(rest) > 0 {
		return nil, errors.New("invalid CMS content-type attribute")
	}
	return ct, nil
}

func (si cmsSignerInfo) messageDigestAttribute() ([]byte, error) {
	rv, err := si.SignedAttrs.onlyAttributeValue(oidCMSAttrMessageDigest)
	if err != nil {
		return nil, err
	}
	if rv.Class != asn1.ClassUniversal || rv.Tag != asn1.TagOctetString || rv.IsCompound {
		return nil, errors.New("invalid CMS message-digest attribute")
	}
	return rv.Bytes, nil
}

func (attrs cmsAttributes) marshalForSigning() ([]byte, error) {
	seq, err := asn1.Marshal(struct {
		Attrs cmsAttributes `asn1:"set"`
	}{Attrs: attrs})
	if err != nil {
		return nil, fmt.Errorf("marshal CMS signed attributes for signing: %w", err)
	}
	var raw asn1.RawValue
	if _, err := asn1.Unmarshal(seq, &raw); err != nil {
		return nil, fmt.Errorf("unwrap CMS signed attributes: %w", err)
	}
	return raw.Bytes, nil
}

func (attrs cmsAttributes) marshalForVerification() ([]byte, error) {
	seq, err := asn1.Marshal(struct {
		Attrs cmsAttributes
	}{Attrs: attrs})
	if err != nil {
		return nil, fmt.Errorf("marshal CMS signed attributes for verification: %w", err)
	}
	var raw asn1.RawValue
	if _, err := asn1.Unmarshal(seq, &raw); err != nil {
		return nil, fmt.Errorf("unwrap CMS signed attributes: %w", err)
	}
	if len(raw.Bytes) == 0 {
		return nil, errors.New("empty CMS signed attributes")
	}
	raw.Bytes[0] = asn1TagSet
	return raw.Bytes, nil
}

func newCMSAttribute(attrOID asn1.ObjectIdentifier, val any) (cmsAttribute, error) {
	valDER, err := asn1.Marshal(val)
	if err != nil {
		return cmsAttribute{}, fmt.Errorf("marshal CMS attribute value: %w", err)
	}
	return cmsAttribute{
		Type: attrOID,
		Values: asn1.RawValue{
			Class:      asn1.ClassUniversal,
			Tag:        asn1.TagSet,
			IsCompound: true,
			Bytes:      valDER,
		},
	}, nil
}

func newIssuerAndSerialRaw(cert *x509.Certificate) (asn1.RawValue, error) {
	var issuerRaw asn1.RawValue
	if _, err := asn1.Unmarshal(cert.RawIssuer, &issuerRaw); err != nil {
		return asn1.RawValue{}, fmt.Errorf("parse certificate issuer: %w", err)
	}
	der, err := asn1.Marshal(cmsIssuerAndSerialNumber{
		Issuer:       issuerRaw,
		SerialNumber: new(big.Int).Set(cert.SerialNumber),
	})
	if err != nil {
		return asn1.RawValue{}, fmt.Errorf("marshal IssuerAndSerialNumber: %w", err)
	}
	var rv asn1.RawValue
	if _, err := asn1.Unmarshal(der, &rv); err != nil {
		return asn1.RawValue{}, fmt.Errorf("wrap IssuerAndSerialNumber: %w", err)
	}
	return rv, nil
}

func digestOIDToHash(alg asn1.ObjectIdentifier) (crypto.Hash, error) {
	switch {
	case alg.Equal(oidDigestSHA1):
		return crypto.SHA1, nil
	case alg.Equal(oidDigestSHA256):
		return crypto.SHA256, nil
	case alg.Equal(oidDigestSHA384):
		return crypto.SHA384, nil
	case alg.Equal(oidDigestSHA512):
		return crypto.SHA512, nil
	default:
		return 0, fmt.Errorf("unsupported CMS digest OID %v", alg)
	}
}

func cmsSignatureAlgorithm(sigOID, digestOID asn1.ObjectIdentifier) x509.SignatureAlgorithm {
	if alg := combinedSignatureAlgorithm(sigOID); alg != x509.UnknownSignatureAlgorithm {
		return alg
	}
	return pubKeyAndDigestSignatureAlgorithm(sigOID, digestOID)
}

func combinedSignatureAlgorithm(sigOID asn1.ObjectIdentifier) x509.SignatureAlgorithm {
	switch {
	case sigOID.Equal(oidSigSHA1WithRSA):
		return x509.SHA1WithRSA
	case sigOID.Equal(oidSigSHA256WithRSA):
		return x509.SHA256WithRSA
	case sigOID.Equal(oidSigSHA384WithRSA):
		return x509.SHA384WithRSA
	case sigOID.Equal(oidSigSHA512WithRSA):
		return x509.SHA512WithRSA
	case sigOID.Equal(oidSigECDSAWithSHA1):
		return x509.ECDSAWithSHA1
	case sigOID.Equal(oidSigECDSAWithSHA256):
		return x509.ECDSAWithSHA256
	case sigOID.Equal(oidSigECDSAWithSHA384):
		return x509.ECDSAWithSHA384
	case sigOID.Equal(oidSigECDSAWithSHA512):
		return x509.ECDSAWithSHA512
	default:
		return x509.UnknownSignatureAlgorithm
	}
}

func pubKeyAndDigestSignatureAlgorithm(pubOID, digestOID asn1.ObjectIdentifier) x509.SignatureAlgorithm {
	if pubOID.Equal(oidPubKeyRSA) {
		switch {
		case digestOID.Equal(oidDigestSHA1):
			return x509.SHA1WithRSA
		case digestOID.Equal(oidDigestSHA256):
			return x509.SHA256WithRSA
		case digestOID.Equal(oidDigestSHA384):
			return x509.SHA384WithRSA
		case digestOID.Equal(oidDigestSHA512):
			return x509.SHA512WithRSA
		}
	}
	if pubOID.Equal(oidPubKeyECDSA) {
		switch {
		case digestOID.Equal(oidDigestSHA1):
			return x509.ECDSAWithSHA1
		case digestOID.Equal(oidDigestSHA256):
			return x509.ECDSAWithSHA256
		case digestOID.Equal(oidDigestSHA384):
			return x509.ECDSAWithSHA384
		case digestOID.Equal(oidDigestSHA512):
			return x509.ECDSAWithSHA512
		}
	}
	return x509.UnknownSignatureAlgorithm
}

func signerAlgorithms(pub crypto.PublicKey) (crypto.Hash, pkix.AlgorithmIdentifier, pkix.AlgorithmIdentifier, error) {
	switch k := pub.(type) {
	case *rsa.PublicKey:
		return crypto.SHA256,
			pkix.AlgorithmIdentifier{Algorithm: oidDigestSHA256, Parameters: asn1.NullRawValue},
			pkix.AlgorithmIdentifier{Algorithm: oidPubKeyRSA, Parameters: asn1.NullRawValue},
			nil
	case *ecdsa.PublicKey:
		return ecdsaSignerAlgorithms(k.Curve)
	default:
		return 0, pkix.AlgorithmIdentifier{}, pkix.AlgorithmIdentifier{},
			fmt.Errorf("unsupported PKINIT CMS signer public key type %T", pub)
	}
}

func ecdsaSignerAlgorithms(
	curve elliptic.Curve,
) (crypto.Hash, pkix.AlgorithmIdentifier, pkix.AlgorithmIdentifier, error) {
	switch curve {
	case elliptic.P256():
		return crypto.SHA256,
			pkix.AlgorithmIdentifier{Algorithm: oidDigestSHA256},
			pkix.AlgorithmIdentifier{Algorithm: oidSigECDSAWithSHA256},
			nil
	case elliptic.P384():
		return crypto.SHA384,
			pkix.AlgorithmIdentifier{Algorithm: oidDigestSHA384},
			pkix.AlgorithmIdentifier{Algorithm: oidSigECDSAWithSHA384},
			nil
	case elliptic.P521():
		return crypto.SHA512,
			pkix.AlgorithmIdentifier{Algorithm: oidDigestSHA512},
			pkix.AlgorithmIdentifier{Algorithm: oidSigECDSAWithSHA512},
			nil
	default:
		return 0, pkix.AlgorithmIdentifier{}, pkix.AlgorithmIdentifier{},
			errors.New("unsupported PKINIT CMS ECDSA curve")
	}
}

func buildSignedData(
	contentType asn1.ObjectIdentifier,
	content []byte,
	chain []*x509.Certificate,
	signer crypto.Signer,
) ([]byte, error) {
	signerCert, rawCerts, err := matchSignerCertificate(chain, signer)
	if err != nil {
		return nil, err
	}
	eci, err := newCMSEncapsulatedContentInfo(contentType, content)
	if err != nil {
		return nil, err
	}
	hashFunc, digestAlg, sigAlg, err := signerAlgorithms(signer.Public())
	if err != nil {
		return nil, err
	}
	signerInfo, err := buildSignerInfo(signerCert, signer, contentType, content, hashFunc, digestAlg, sigAlg)
	if err != nil {
		return nil, err
	}
	version := cmsVersion1
	if !contentType.Equal(oidCMSContentTypeData) {
		version = cmsVersion3
	}
	sd := cmsSignedData{
		Version:          version,
		DigestAlgorithms: []pkix.AlgorithmIdentifier{digestAlg},
		EncapContentInfo: eci,
		Certificates:     rawCerts,
		SignerInfos:      []cmsSignerInfo{signerInfo},
	}
	sdDER, err := asn1.Marshal(sd)
	if err != nil {
		return nil, fmt.Errorf("marshal PKINIT CMS SignedData: %w", err)
	}
	ciDER, err := asn1.Marshal(cmsContentInfo{
		ContentType: oidCMSContentTypeSignedData,
		Content: asn1.RawValue{
			Class:      asn1.ClassContextSpecific,
			Tag:        0,
			IsCompound: true,
			Bytes:      sdDER,
		},
	})
	if err != nil {
		return nil, fmt.Errorf("marshal PKINIT CMS ContentInfo: %w", err)
	}
	return ciDER, nil
}

func matchSignerCertificate(chain []*x509.Certificate, signer crypto.Signer) (*x509.Certificate, []asn1.RawValue, error) {
	pubDER, err := x509.MarshalPKIXPublicKey(signer.Public())
	if err != nil {
		return nil, nil, fmt.Errorf("marshal signer public key: %w", err)
	}
	rawCerts := make([]asn1.RawValue, 0, len(chain))
	var matched *x509.Certificate
	for _, cert := range chain {
		if cert == nil {
			continue
		}
		var rawCert asn1.RawValue
		if _, uerr := asn1.Unmarshal(cert.Raw, &rawCert); uerr != nil {
			return nil, nil, fmt.Errorf("parse signer chain certificate: %w", uerr)
		}
		rawCerts = append(rawCerts, rawCert)
		certPubDER, merr := x509.MarshalPKIXPublicKey(cert.PublicKey)
		if merr != nil {
			return nil, nil, fmt.Errorf("marshal chain certificate public key: %w", merr)
		}
		if bytes.Equal(pubDER, certPubDER) {
			matched = cert
		}
	}
	if matched == nil {
		return nil, nil, errors.New("no certificate in chain matches signer public key")
	}
	return matched, rawCerts, nil
}

func buildSignerInfo(
	cert *x509.Certificate,
	signer crypto.Signer,
	contentType asn1.ObjectIdentifier,
	content []byte,
	hashFunc crypto.Hash,
	digestAlg pkix.AlgorithmIdentifier,
	sigAlg pkix.AlgorithmIdentifier,
) (cmsSignerInfo, error) {
	sid, err := newIssuerAndSerialRaw(cert)
	if err != nil {
		return cmsSignerInfo{}, err
	}
	contentDigest := hashFunc.New()
	contentDigest.Write(content)

	ctAttr, err := newCMSAttribute(oidCMSAttrContentType, contentType)
	if err != nil {
		return cmsSignerInfo{}, err
	}
	mdAttr, err := newCMSAttribute(oidCMSAttrMessageDigest, contentDigest.Sum(nil))
	if err != nil {
		return cmsSignerInfo{}, err
	}
	stAttr, err := newCMSAttribute(oidCMSAttrSigningTime, time.Now().UTC().Truncate(time.Second))
	if err != nil {
		return cmsSignerInfo{}, err
	}
	attrs := cmsAttributes{ctAttr, mdAttr, stAttr}

	attrsToSign, err := attrs.marshalForSigning()
	if err != nil {
		return cmsSignerInfo{}, err
	}
	sigDigest := hashFunc.New()
	sigDigest.Write(attrsToSign)
	signature, err := signer.Sign(rand.Reader, sigDigest.Sum(nil), hashFunc)
	if err != nil {
		return cmsSignerInfo{}, fmt.Errorf("sign PKINIT CMS content: %w", err)
	}
	// Preserve canonical SET OF attribute order in the emitted SignerInfo.
	var canonicalAttrs cmsAttributes
	if _, err := asn1.UnmarshalWithParams(attrsToSign, &canonicalAttrs, "set"); err != nil {
		return cmsSignerInfo{}, fmt.Errorf("canonicalize CMS signed attributes: %w", err)
	}
	return cmsSignerInfo{
		Version:            cmsVersion1,
		SID:                sid,
		DigestAlgorithm:    digestAlg,
		SignedAttrs:        canonicalAttrs,
		SignatureAlgorithm: sigAlg,
		Signature:          signature,
	}, nil
}
