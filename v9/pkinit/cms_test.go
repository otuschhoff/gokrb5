package pkinit

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/asn1"
	"math/big"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestSignedDataRoundTripWithPKINITContentType(t *testing.T) {
	leaf, key := testSigningIdentity(t)
	content := []byte("auth-pack")
	der, err := SignSignedData(OIDPKINITAuthData(), content, []*x509.Certificate{leaf}, key)
	require.NoError(t, err)

	verified, err := VerifySignedData(der, OIDPKINITAuthData())
	require.NoError(t, err)
	require.Equal(t, content, verified.Content)
	require.Equal(t, leaf.Raw, verified.Signer.Raw)
	require.Len(t, verified.Certificates, 1)
}

func TestSignedDataRejectsUnexpectedContentTypeAndTrailingData(t *testing.T) {
	leaf, key := testSigningIdentity(t)
	der, err := SignSignedData(OIDPKINITAuthData(), []byte("auth-pack"), []*x509.Certificate{leaf}, key)
	require.NoError(t, err)
	_, err = VerifySignedData(der, OIDPKINITDHKeyData())
	require.ErrorContains(t, err, "unexpected PKINIT CMS eContentType")
	_, err = VerifySignedData(append(der, 0), OIDPKINITAuthData())
	require.ErrorContains(t, err, "trailing bytes")
}

func TestSignedDataRSARoundTripAndErrors(t *testing.T) {
	t.Parallel()

	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	now := time.Now().UTC()
	var tmpl x509.Certificate
	tmpl.SerialNumber = big.NewInt(10)
	tmpl.Subject.CommonName = "PKINIT RSA signer"
	tmpl.NotBefore = now.Add(-time.Hour)
	tmpl.NotAfter = now.Add(time.Hour)
	tmpl.KeyUsage = x509.KeyUsageDigitalSignature
	tmpl.SubjectKeyId = []byte{0x01, 0x02, 0x03, 0x04}
	certDER, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &rsaKey.PublicKey, rsaKey)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(certDER)
	require.NoError(t, err)

	content := []byte("rsa-auth-pack")
	der, err := SignSignedData(OIDPKINITAuthData(), content, []*x509.Certificate{cert}, rsaKey)
	require.NoError(t, err)

	verified, err := VerifySignedData(der, OIDPKINITAuthData())
	require.NoError(t, err)
	require.Equal(t, content, verified.Content)
	require.Equal(t, cert.Raw, verified.Signer.Raw)

	// Missing signer/chain rejected.
	_, err = SignSignedData(OIDPKINITAuthData(), content, nil, rsaKey)
	require.Error(t, err)
	_, err = SignSignedData(OIDPKINITAuthData(), content, []*x509.Certificate{cert}, nil)
	require.Error(t, err)

	// SubjectKeyIdentifier matching helper works for v3 SignerInfo.
	found, err := findCertBySKI(asn1.RawValue{
		Class: asn1.ClassContextSpecific,
		Tag:   0,
		Bytes: []byte{0x01, 0x02, 0x03, 0x04},
	}, []*x509.Certificate{cert})
	require.NoError(t, err)
	require.Equal(t, cert.Raw, found.Raw)

	// Tampered signature byte fails verification.
	tampered := append([]byte(nil), der...)
	tampered[len(tampered)-1] ^= 0xff
	_, err = VerifySignedData(tampered, OIDPKINITAuthData())
	require.Error(t, err)
}

func testSigningIdentity(t *testing.T) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	rootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	now := time.Now().UTC()
	var rootTemplate x509.Certificate
	rootTemplate.SerialNumber = big.NewInt(1)
	rootTemplate.Subject.CommonName = "PKINIT test root"
	rootTemplate.NotBefore = now.Add(-time.Hour)
	rootTemplate.NotAfter = now.Add(time.Hour)
	rootTemplate.IsCA = true
	rootTemplate.BasicConstraintsValid = true
	rootTemplate.KeyUsage = x509.KeyUsageCertSign
	rootDER, err := x509.CreateCertificate(rand.Reader, &rootTemplate, &rootTemplate, &rootKey.PublicKey, rootKey)
	require.NoError(t, err)
	root, err := x509.ParseCertificate(rootDER)
	require.NoError(t, err)
	var leafTemplate x509.Certificate
	leafTemplate.SerialNumber = big.NewInt(2)
	leafTemplate.Subject.CommonName = "PKINIT test signer"
	leafTemplate.NotBefore = now.Add(-time.Hour)
	leafTemplate.NotAfter = now.Add(time.Hour)
	leafTemplate.KeyUsage = x509.KeyUsageDigitalSignature
	leafDER, err := x509.CreateCertificate(rand.Reader, &leafTemplate, root, &leafKey.PublicKey, rootKey)
	require.NoError(t, err)
	leaf, err := x509.ParseCertificate(leafDER)
	require.NoError(t, err)
	return leaf, leafKey
}
