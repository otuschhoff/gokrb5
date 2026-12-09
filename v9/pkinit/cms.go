package pkinit

import (
	"bytes"
	"crypto"
	"crypto/subtle"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"fmt"

	goforkasn1 "github.com/jcmturner/gofork/encoding/asn1"
)

// VerifiedSignedData is CMS content whose signature and signed attributes
// have been cryptographically verified. Certificate trust is evaluated later.
type VerifiedSignedData struct {
	Content      []byte
	Signer       *x509.Certificate
	Certificates []*x509.Certificate
}

// SignSignedData creates a DER CMS SignedData value for a PKINIT content type.
func SignSignedData(
	contentType goforkasn1.ObjectIdentifier,
	content []byte,
	chain []*x509.Certificate,
	signer crypto.Signer,
) ([]byte, error) {
	if len(chain) == 0 || signer == nil {
		return nil, errors.New("PKINIT CMS signer and certificate chain are required")
	}
	return buildSignedData(asn1.ObjectIdentifier(contentType), content, chain, signer)
}

// VerifySignedData verifies a DER CMS SignedData value and its PKINIT content type.
func VerifySignedData(der []byte, expectedContentType goforkasn1.ObjectIdentifier) (*VerifiedSignedData, error) {
	signedData, err := decodeSignedData(der)
	if err != nil {
		return nil, err
	}
	content, err := signedDataContent(signedData, expectedContentType)
	if err != nil {
		return nil, err
	}
	certificates, err := signedData.x509Certificates()
	if err != nil {
		return nil, fmt.Errorf("decode PKINIT CMS certificates: %w", err)
	}
	signerInfo := signedData.SignerInfos[0]
	signer, err := signerInfo.findCertificate(certificates)
	if err != nil {
		return nil, fmt.Errorf("find PKINIT CMS signer certificate: %w", err)
	}
	if err := verifyCMSAttributes(signedData, signerInfo, content); err != nil {
		return nil, err
	}
	if err := verifyCMSSignature(signerInfo, signer); err != nil {
		return nil, err
	}
	return &VerifiedSignedData{Content: content, Signer: signer, Certificates: certificates}, nil
}

func decodeSignedData(der []byte) (*cmsSignedData, error) {
	var contentInfo cmsContentInfo
	rest, err := asn1.Unmarshal(der, &contentInfo)
	if err != nil || len(rest) != 0 {
		return nil, fmt.Errorf("decode PKINIT CMS ContentInfo: %w", cmsDecodeError(err, len(rest)))
	}
	canonical, err := asn1.Marshal(contentInfo)
	if err != nil || !bytes.Equal(canonical, der) {
		return nil, errors.New("PKINIT CMS ContentInfo is not DER encoded")
	}
	if !contentInfo.ContentType.Equal(oidCMSContentTypeSignedData) {
		return nil, fmt.Errorf("PKINIT CMS content type %v is not SignedData", contentInfo.ContentType)
	}
	var signedData cmsSignedData
	sdRest, err := asn1.Unmarshal(contentInfo.Content.Bytes, &signedData)
	if err != nil || len(sdRest) != 0 {
		return nil, fmt.Errorf("decode PKINIT CMS SignedData: %w", cmsDecodeError(err, len(sdRest)))
	}
	return &signedData, nil
}

func signedDataContent(
	signedData *cmsSignedData, expectedContentType goforkasn1.ObjectIdentifier,
) ([]byte, error) {
	if !signedData.EncapContentInfo.EContentType.Equal(asn1.ObjectIdentifier(expectedContentType)) {
		return nil, fmt.Errorf("unexpected PKINIT CMS eContentType %v", signedData.EncapContentInfo.EContentType)
	}
	if len(signedData.SignerInfos) != 1 {
		return nil, fmt.Errorf("PKINIT CMS SignedData has %d signers, want 1", len(signedData.SignerInfos))
	}
	if len(signedData.DigestAlgorithms) != 1 {
		return nil, fmt.Errorf("PKINIT CMS SignedData has %d digest algorithms, want 1", len(signedData.DigestAlgorithms))
	}
	content, err := signedData.EncapContentInfo.contentValue()
	if err != nil || content == nil {
		return nil, fmt.Errorf("decode PKINIT CMS eContent: %w", cmsDecodeError(err, 0))
	}
	return content, nil
}

func verifyCMSAttributes(signedData *cmsSignedData, signerInfo cmsSignerInfo, content []byte) error {
	attributeType, err := signerInfo.contentTypeAttribute()
	if err != nil || !attributeType.Equal(signedData.EncapContentInfo.EContentType) {
		return fmt.Errorf("verify PKINIT CMS content-type attribute: %w", cmsAttributeError(err))
	}
	hashFunc, err := digestOIDToHash(signerInfo.DigestAlgorithm.Algorithm)
	if err != nil || !hashFunc.Available() {
		return errors.New("unsupported PKINIT CMS digest algorithm")
	}
	if !signedData.DigestAlgorithms[0].Algorithm.Equal(signerInfo.DigestAlgorithm.Algorithm) {
		return errors.New("PKINIT CMS digest algorithm set does not match signer")
	}
	digest := hashFunc.New()
	digest.Write(content)
	declaredDigest, err := signerInfo.messageDigestAttribute()
	if err != nil || subtle.ConstantTimeCompare(digest.Sum(nil), declaredDigest) != 1 {
		return fmt.Errorf("verify PKINIT CMS message-digest attribute: %w", cmsAttributeError(err))
	}
	return nil
}

func verifyCMSSignature(signerInfo cmsSignerInfo, signer *x509.Certificate) error {
	signatureAlgorithm := cmsSignatureAlgorithm(
		signerInfo.SignatureAlgorithm.Algorithm,
		signerInfo.DigestAlgorithm.Algorithm,
	)
	if signatureAlgorithm == x509.UnknownSignatureAlgorithm {
		return errors.New("unsupported PKINIT CMS signature algorithm")
	}
	signedAttributes, err := signerInfo.SignedAttrs.marshalForVerification()
	if err != nil {
		return fmt.Errorf("marshal PKINIT CMS signed attributes: %w", err)
	}
	if err := signer.CheckSignature(signatureAlgorithm, signedAttributes, signerInfo.Signature); err != nil {
		return fmt.Errorf("verify PKINIT CMS signature: %w", err)
	}
	return nil
}

func isSelfSigned(cert *x509.Certificate) bool {
	return cert != nil && bytes.Equal(cert.RawSubject, cert.RawIssuer) &&
		cert.CheckSignature(cert.SignatureAlgorithm, cert.RawTBSCertificate, cert.Signature) == nil
}

func cmsDecodeError(err error, trailing int) error {
	if err != nil {
		return err
	}
	if trailing != 0 {
		return fmt.Errorf("%d trailing bytes", trailing)
	}
	return errors.New("content is absent")
}

func cmsAttributeError(err error) error {
	if err != nil {
		return err
	}
	return errors.New("attribute value does not match content")
}
