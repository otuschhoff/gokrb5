package gssapi

import (
	"crypto/md5" // #nosec G501 -- RFC 4121 section 4.1.1.2 fixes the channel-binding digest.
	"crypto/sha256"
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
)

// ChannelBindingAddress is a GSS channel-binding address.
type ChannelBindingAddress struct {
	AddressType uint32
	Address     []byte
}

// ChannelBindings contains the initiator, acceptor, and application data
// protected by the RFC 4121 authenticator checksum.
type ChannelBindings struct {
	InitiatorAddress ChannelBindingAddress
	AcceptorAddress  ChannelBindingAddress
	ApplicationData  []byte
}

const (
	tlsServerEndPointPrefix = "tls-server-end-point:"
	tlsUniquePrefix         = "tls-unique:"
)

func gssUint32Length(name string, length int) (uint32, error) {
	if length < 0 || uint64(length) > uint64(^uint32(0)) { // #nosec G115 -- nonnegative and bounded before conversion.
		return 0, fmt.Errorf("%s length %d exceeds uint32 range", name, length)
	}
	return uint32(length), nil // #nosec G115 -- bounded by uint32 range above.
}

func gssUint16Length(name string, length int) (uint16, error) {
	if length < 0 || length > int(^uint16(0)) {
		return 0, fmt.Errorf("%s length %d exceeds uint16 range", name, length)
	}
	return uint16(length), nil
}

// MD5Hash returns the RFC 4121 channel-binding digest.
func (c ChannelBindings) MD5Hash() ([md5.Size]byte, error) {
	var zero [md5.Size]byte
	applicationLength, err := gssUint32Length("application data", len(c.ApplicationData))
	if err != nil {
		return zero, err
	}
	h := md5.New() // #nosec G401 -- RFC 4121 specifies this field inside the authenticated checksum.
	if err := writeChannelBindingAddress(h, c.InitiatorAddress); err != nil {
		return zero, err
	}
	if err := writeChannelBindingAddress(h, c.AcceptorAddress); err != nil {
		return zero, err
	}
	var encoded [4]byte
	binary.LittleEndian.PutUint32(encoded[:], applicationLength)
	_, _ = h.Write(encoded[:])
	_, _ = h.Write(c.ApplicationData)
	var sum [md5.Size]byte
	h.Sum(sum[:0])
	return sum, nil
}

func writeChannelBindingAddress(h hash.Hash, address ChannelBindingAddress) error {
	length, err := gssUint32Length("channel binding address", len(address.Address))
	if err != nil {
		return err
	}
	var encoded [4]byte
	binary.LittleEndian.PutUint32(encoded[:], address.AddressType)
	_, _ = h.Write(encoded[:])
	binary.LittleEndian.PutUint32(encoded[:], length)
	_, _ = h.Write(encoded[:])
	_, _ = h.Write(address.Address)
	return nil
}

// TLSServerEndPoint creates a tls-server-end-point channel binding.
func TLSServerEndPoint(state tls.ConnectionState) (ChannelBindings, error) {
	if len(state.PeerCertificates) == 0 || state.PeerCertificates[0] == nil {
		return ChannelBindings{}, errors.New("TLS connection has no peer certificate")
	}
	certificate := state.PeerCertificates[0]
	var digest hash.Hash
	switch certificate.SignatureAlgorithm {
	case x509.SHA384WithRSA, x509.SHA384WithRSAPSS, x509.ECDSAWithSHA384:
		digest = sha512.New384()
	case x509.SHA512WithRSA, x509.SHA512WithRSAPSS, x509.ECDSAWithSHA512:
		digest = sha512.New()
	case x509.UnknownSignatureAlgorithm, x509.MD2WithRSA, x509.MD5WithRSA,
		x509.SHA1WithRSA, x509.SHA256WithRSA, x509.DSAWithSHA1, x509.DSAWithSHA256,
		x509.ECDSAWithSHA1, x509.ECDSAWithSHA256, x509.SHA256WithRSAPSS,
		x509.PureEd25519:
		digest = sha256.New()
	default:
		// Future x509.SignatureAlgorithm values retain the RFC 5929 SHA-256 default.
		digest = sha256.New()
	}
	_, _ = digest.Write(certificate.Raw)
	data := make([]byte, 0, len(tlsServerEndPointPrefix)+digest.Size())
	data = append(data, tlsServerEndPointPrefix...)
	return ChannelBindings{ApplicationData: digest.Sum(data)}, nil
}

// TLSUnique creates a tls-unique channel binding from the TLS Finished data.
func TLSUnique(state tls.ConnectionState) (ChannelBindings, error) {
	if len(state.TLSUnique) == 0 {
		return ChannelBindings{}, errors.New("TLS connection does not expose tls-unique data")
	}
	data := make([]byte, 0, len(tlsUniquePrefix)+len(state.TLSUnique))
	data = append(data, tlsUniquePrefix...)
	data = append(data, state.TLSUnique...)
	return ChannelBindings{ApplicationData: data}, nil
}
