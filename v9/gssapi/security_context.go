package gssapi

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"sync"

	"github.com/otuschhoff/gokrb5/v9/crypto"
	"github.com/otuschhoff/gokrb5/v9/crypto/etype"
	"github.com/otuschhoff/gokrb5/v9/iana/etypeid"
	"github.com/otuschhoff/gokrb5/v9/iana/keyusage"
	"github.com/otuschhoff/gokrb5/v9/types"
)

var (
	_ Context                  = (*SecurityContext)(nil)
	_ ExtendedMessageProtector = (*SecurityContext)(nil)
	_ SessionKeyProvider       = (*SecurityContext)(nil)
)

// SecurityContext implements RFC 4121 per-message protection for an
// established AES Kerberos context.
type SecurityContext struct {
	key             types.EncryptionKey
	initiator       bool
	acceptorSubkey  bool
	mu              sync.Mutex
	sendSequence    uint64
	receiveSequence uint64
}

// NewSecurityContext creates an established RFC 4121 security context.
func NewSecurityContext(
	key types.EncryptionKey,
	initiator bool,
	sendSequence, receiveSequence uint64,
	acceptorSubkey bool,
) (*SecurityContext, error) {
	etype, err := crypto.GetEtype(key.KeyType)
	if err != nil {
		return nil, fmt.Errorf("select RFC 4121 context enctype: %w", err)
	}
	switch key.KeyType {
	case etypeid.AES128_CTS_HMAC_SHA1_96, etypeid.AES256_CTS_HMAC_SHA1_96,
		etypeid.AES128_CTS_HMAC_SHA256_128, etypeid.AES256_CTS_HMAC_SHA384_192:
	default:
		return nil, fmt.Errorf("RFC 4121 context requires an AES key, got enctype %d", key.KeyType)
	}
	keySize := etype.GetKeyByteSize()
	if key.KeyType == etypeid.AES256_CTS_HMAC_SHA384_192 {
		keySize = aes256KeyByteSize
	}
	if len(key.KeyValue) != keySize {
		return nil, fmt.Errorf("invalid key length %d for enctype %d; want %d", len(key.KeyValue), key.KeyType, keySize)
	}
	key.KeyValue = append([]byte(nil), key.KeyValue...)
	result := new(SecurityContext)
	result.key = key
	result.initiator = initiator
	result.acceptorSubkey = acceptorSubkey
	result.sendSequence = sendSequence
	result.receiveSequence = receiveSequence
	return result, nil
}

const (
	aes256KeyByteSize   = 32
	bitsPerByte         = 8
	wrapExEC            = 16
	keyUsageByteSize    = 4
	encryptionKeyMarker = 0xAA
	integrityKeyMarker  = 0x55
)

// Wrap protects a message with integrity and optional confidentiality.
func (context *SecurityContext) Wrap(message []byte, confidential bool) ([]byte, error) {
	if context == nil {
		return nil, errors.New("RFC 4121 security context is nil")
	}
	context.mu.Lock()
	defer context.mu.Unlock()

	flags := context.senderFlags(confidential)
	header := wrapHeader(flags, 0, 0, context.sendSequence)
	etype, err := crypto.GetEtype(context.key.KeyType)
	if err != nil {
		return nil, fmt.Errorf("select RFC 4121 wrap enctype: %w", err)
	}
	if confidential {
		plaintext := append(append([]byte(nil), message...), header...)
		_, ciphertext, cerr := etype.EncryptMessage(context.key.KeyValue, plaintext, context.sendSealUsage())
		if cerr != nil {
			return nil, fmt.Errorf("encrypt RFC 4121 wrap token: %w", cerr)
		}
		context.sendSequence++
		return append(header, ciphertext...), nil
	}

	checksumLength, err := gssUint16Length("checksum", etype.GetHMACBitLength()/bitsPerByte)
	if err != nil {
		return nil, err
	}
	header = wrapHeader(flags, checksumLength, 0, context.sendSequence)
	checksumInput := append(append([]byte(nil), message...), checksumWrapHeader(header)...)
	checksum, err := etype.GetChecksumHash(context.key.KeyValue, checksumInput, context.sendSealUsage())
	if err != nil {
		return nil, fmt.Errorf("compute RFC 4121 wrap checksum: %w", err)
	}
	context.sendSequence++
	header = append(header, message...)
	return append(header, checksum...), nil
}

// Unwrap verifies and optionally decrypts a peer RFC 4121 wrap token.
func (context *SecurityContext) Unwrap(token []byte) ([]byte, bool, error) {
	if context == nil {
		return nil, false, errors.New("RFC 4121 security context is nil")
	}
	context.mu.Lock()
	defer context.mu.Unlock()

	if len(token) < HdrLen {
		return nil, false, errors.New("RFC 4121 wrap token is shorter than its header")
	}
	header := token[:HdrLen]
	if err := context.validateWrapHeader(header); err != nil {
		return nil, false, err
	}
	body := append([]byte(nil), token[HdrLen:]...)
	if len(body) == 0 {
		return nil, false, errors.New("invalid RFC 4121 wrap body")
	}
	rotateLeft(body, int(binary.BigEndian.Uint16(header[6:8])))

	enctype, err := crypto.GetEtype(context.key.KeyType)
	if err != nil {
		return nil, false, fmt.Errorf("select RFC 4121 unwrap enctype: %w", err)
	}
	confidential := header[2]&MICTokenFlagSealed != 0
	var message []byte
	if confidential {
		message, err = context.unwrapSealed(header, body, enctype)
	} else {
		message, err = context.verifyIntegrityWrap(header, body, enctype)
	}
	if err != nil {
		return nil, false, err
	}
	context.receiveSequence++
	return append([]byte(nil), message...), confidential, nil
}

// GetMIC returns an RFC 4121 MIC token for message.
func (context *SecurityContext) GetMIC(message []byte) ([]byte, error) {
	if context == nil {
		return nil, errors.New("RFC 4121 security context is nil")
	}
	context.mu.Lock()
	defer context.mu.Unlock()
	token := MICToken{
		Flags: context.senderFlags(false), SndSeqNum: context.sendSequence, Payload: message, Checksum: nil,
	}
	if err := token.SetChecksum(context.key, context.sendSignUsage()); err != nil {
		return nil, err
	}
	encoded, err := token.Marshal()
	if err == nil {
		context.sendSequence++
	}
	return encoded, err
}

// VerifyMIC verifies an RFC 4121 MIC token and its sequence number.
func (context *SecurityContext) VerifyMIC(message, encoded []byte) error {
	if context == nil {
		return errors.New("RFC 4121 security context is nil")
	}
	context.mu.Lock()
	defer context.mu.Unlock()
	var token MICToken
	if err := token.Unmarshal(encoded, context.initiator); err != nil {
		return err
	}
	if err := context.validatePeerFlags(token.Flags, false); err != nil {
		return err
	}
	if token.SndSeqNum != context.receiveSequence {
		return fmt.Errorf("RFC 4121 MIC sequence %d, want %d", token.SndSeqNum, context.receiveSequence)
	}
	token.Payload = message
	_, err := token.Verify(context.key, context.receiveSignUsage())
	if err != nil {
		return fmt.Errorf("invalid RFC 4121 MIC: %w", err)
	}
	context.receiveSequence++
	return nil
}

// SessionKey returns a copy of the negotiated context session key.
func (context *SecurityContext) SessionKey() (types.EncryptionKey, bool) {
	if context == nil {
		var key types.EncryptionKey
		return key, false
	}
	return cloneContextKey(context.key), true
}

// NegoExKey returns the key for locally generated NEGOEX VERIFY messages.
func (context *SecurityContext) NegoExKey() (types.EncryptionKey, bool) {
	return context.SessionKey()
}

// NegoExVerifyKey returns the key for peer NEGOEX VERIFY messages.
func (context *SecurityContext) NegoExVerifyKey() (types.EncryptionKey, bool) {
	return context.SessionKey()
}

// MICSize returns the exact byte length of a MIC token produced by GetMIC for
// this context's encryption type, or 0 if the context is nil.
func (context *SecurityContext) MICSize() int {
	if context == nil {
		return 0
	}
	enctype, err := crypto.GetEtype(context.key.KeyType)
	if err != nil {
		return 0
	}
	return HdrLen + enctype.GetHMACBitLength()/bitsPerByte
}

// WrapExSize returns the exact detached trailer byte length produced by WrapEx
// for this context's encryption type, or 0 if the context is nil.
func (context *SecurityContext) WrapExSize() int {
	if context == nil {
		return 0
	}
	enctype, err := crypto.GetEtype(context.key.KeyType)
	if err != nil {
		return 0
	}
	hmacLen := enctype.GetHMACBitLength() / bitsPerByte
	return HdrLen + enctype.GetConfounderByteSize() + wrapExEC + HdrLen + hmacLen
}

// WrapEx encrypts IOVBufferData buffers in-place while authenticating all
// buffers (both IOVBufferSignOnly and IOVBufferData) in order and returns the
// detached RFC 4121 Wrap token trailer rotated for DCE-style framing.
func (context *SecurityContext) WrapEx(buffers []IOVBuffer) ([]byte, error) {
	if context == nil {
		return nil, errors.New("RFC 4121 security context is nil")
	}
	context.mu.Lock()
	defer context.mu.Unlock()

	sealedLen, err := validateIOVBuffers(buffers)
	if err != nil {
		return nil, err
	}
	enctype, err := crypto.GetEtype(context.key.KeyType)
	if err != nil {
		return nil, fmt.Errorf("select RFC 4121 WrapEx enctype: %w", err)
	}

	confounderLen := enctype.GetConfounderByteSize()
	hmacLen := enctype.GetHMACBitLength() / bitsPerByte
	rrc, err := gssUint16Length("rotation", HdrLen+hmacLen)
	if err != nil {
		return nil, err
	}

	flags := context.senderFlags(true)
	wireHeader := wrapHeader(flags, wrapExEC, rrc, context.sendSequence)
	encHeader := wrapHeader(flags, wrapExEC, 0, context.sendSequence)

	confounder := make([]byte, confounderLen)
	if _, err := rand.Read(confounder); err != nil {
		return nil, fmt.Errorf("generate RFC 4121 WrapEx confounder: %w", err)
	}
	ecFiller := bytes.Repeat([]byte{FillerByte}, wrapExEC)

	cipherPlaintext := assembleWrapExPlaintext(confounder, buffers, sealedLen, ecFiller, encHeader)
	usage := context.sendSealUsage()
	ke, err := enctype.DeriveKey(context.key.KeyValue, keyUsageBytes(usage, encryptionKeyMarker))
	if err != nil {
		return nil, fmt.Errorf("derive RFC 4121 WrapEx encryption key: %w", err)
	}
	defer clear(ke)

	_, ciphertext, err := enctype.EncryptData(ke, cipherPlaintext)
	if err != nil {
		return nil, fmt.Errorf("encrypt RFC 4121 WrapEx buffers: %w", err)
	}
	encConfounder := ciphertext[:confounderLen]
	encSealed := ciphertext[confounderLen : confounderLen+sealedLen]
	encTail := ciphertext[confounderLen+sealedLen:]

	macData := cipherPlaintext[confounderLen : confounderLen+sealedLen]
	if isRFC8009EType(context.key.KeyType) {
		macData = encSealed
	}
	tag, err := context.computeWrapExMAC(
		enctype, usage, confounder, encConfounder, buffers, macData, ecFiller, encHeader, encTail,
	)
	if err != nil {
		return nil, err
	}

	scatterIOVData(buffers, encSealed)
	trailer := make([]byte, 0, HdrLen+len(encTail)+len(tag)+len(encConfounder))
	trailer = append(trailer, wireHeader...)
	trailer = append(trailer, encTail...)
	trailer = append(trailer, tag...)
	trailer = append(trailer, encConfounder...)

	context.sendSequence++
	return trailer, nil
}

// UnwrapEx verifies a detached RFC 4121 Wrap token trailer and decrypts all
// IOVBufferData buffers in-place while verifying associated IOVBufferSignOnly
// buffers and sequence numbers. On error, caller buffers and receive sequence
// state are left unmodified.
func (context *SecurityContext) UnwrapEx(buffers []IOVBuffer, trailer []byte) error {
	if context == nil {
		return errors.New("RFC 4121 security context is nil")
	}
	context.mu.Lock()
	defer context.mu.Unlock()

	sealedLen, err := validateIOVBuffers(buffers)
	if err != nil {
		return err
	}
	if len(trailer) < HdrLen {
		return errors.New("RFC 4121 WrapEx trailer is shorter than its header")
	}
	header := trailer[:HdrLen]
	if err := context.validateWrapHeader(header); err != nil {
		return err
	}
	if header[2]&MICTokenFlagSealed == 0 {
		return errors.New("RFC 4121 WrapEx token is not sealed")
	}

	enctype, err := crypto.GetEtype(context.key.KeyType)
	if err != nil {
		return fmt.Errorf("select RFC 4121 UnwrapEx enctype: %w", err)
	}
	confounderLen := enctype.GetConfounderByteSize()
	hmacLen := enctype.GetHMACBitLength() / bitsPerByte
	ec := int(binary.BigEndian.Uint16(header[4:6]))
	rrc := int(binary.BigEndian.Uint16(header[6:8]))

	trailerBody := trailer[HdrLen:]
	expectedBodyLen := confounderLen + ec + HdrLen + hmacLen
	if len(trailerBody) != expectedBodyLen {
		return fmt.Errorf("invalid RFC 4121 WrapEx trailer length %d, want %d", len(trailer), HdrLen+expectedBodyLen)
	}
	effectiveRRC, err := resolveWrapExRotation(rrc, ec, hmacLen)
	if err != nil {
		return err
	}

	body := make([]byte, 0, len(trailerBody)+sealedLen)
	body = append(body, trailerBody...)
	for _, buf := range buffers {
		if buf.Type == IOVBufferData {
			body = append(body, buf.Data...)
		}
	}
	rotateLeft(body, effectiveRRC)

	ciphertext := body[:len(body)-hmacLen]
	receivedTag := body[len(body)-hmacLen:]
	encConfounder := ciphertext[:confounderLen]
	encSealed := ciphertext[confounderLen : confounderLen+sealedLen]
	encTail := ciphertext[confounderLen+sealedLen:]

	usage := context.receiveSealUsage()
	if isRFC8009EType(context.key.KeyType) {
		expectedTag, macErr := context.computeWrapExMAC(
			enctype, usage, nil, encConfounder, buffers, encSealed, nil, nil, encTail,
		)
		if macErr != nil {
			return macErr
		}
		if !hmac.Equal(receivedTag, expectedTag) {
			return errors.New("invalid RFC 4121 WrapEx integrity tag")
		}
	}

	ke, err := enctype.DeriveKey(context.key.KeyValue, keyUsageBytes(usage, encryptionKeyMarker))
	if err != nil {
		return fmt.Errorf("derive RFC 4121 UnwrapEx decryption key: %w", err)
	}
	defer clear(ke)

	plaintext, err := enctype.DecryptData(ke, ciphertext)
	if err != nil {
		return fmt.Errorf("decrypt RFC 4121 WrapEx buffers: %w", err)
	}
	confounder := plaintext[:confounderLen]
	plainSealed := plaintext[confounderLen : confounderLen+sealedLen]
	plainEC := plaintext[confounderLen+sealedLen : confounderLen+sealedLen+ec]
	plainHeader := plaintext[confounderLen+sealedLen+ec:]

	if !isRFC8009EType(context.key.KeyType) {
		expectedTag, macErr := context.computeWrapExMAC(
			enctype, usage, confounder, nil, buffers, plainSealed, plainEC, plainHeader, nil,
		)
		if macErr != nil {
			return macErr
		}
		if !hmac.Equal(receivedTag, expectedTag) {
			return errors.New("invalid RFC 4121 WrapEx integrity tag")
		}
	}

	expectedHeader := append([]byte(nil), header...)
	expectedHeader[6], expectedHeader[7] = 0, 0
	if !hmac.Equal(plainHeader, expectedHeader) {
		return errors.New("RFC 4121 encrypted header mismatch")
	}

	scatterIOVData(buffers, plainSealed)
	context.receiveSequence++
	return nil
}

func validateIOVBuffers(buffers []IOVBuffer) (int, error) {
	var sealedLen int
	for _, buf := range buffers {
		switch buf.Type {
		case IOVBufferSignOnly:
		case IOVBufferData:
			sealedLen += len(buf.Data)
		default:
			return 0, fmt.Errorf("unsupported RFC 4121 IOV buffer type %d", buf.Type)
		}
	}
	return sealedLen, nil
}

func assembleWrapExPlaintext(
	confounder []byte,
	buffers []IOVBuffer,
	sealedLen int,
	ecFiller, encHeader []byte,
) []byte {
	out := make([]byte, 0, len(confounder)+sealedLen+len(ecFiller)+len(encHeader))
	out = append(out, confounder...)
	for _, buf := range buffers {
		if buf.Type == IOVBufferData {
			out = append(out, buf.Data...)
		}
	}
	out = append(out, ecFiller...)
	out = append(out, encHeader...)
	return out
}

func scatterIOVData(buffers []IOVBuffer, data []byte) {
	offset := 0
	for _, buf := range buffers {
		if buf.Type != IOVBufferData {
			continue
		}
		copy(buf.Data, data[offset:offset+len(buf.Data)])
		offset += len(buf.Data)
	}
}

func resolveWrapExRotation(rrc, ec, hmacLen int) (int, error) {
	// Windows SSPI and MIT krb5 DCE-style set RRC = HdrLen + hmacLen while
	// rotating EC + RRC bytes ahead of the confounder; strict RFC 4121 sets
	// RRC = EC + HdrLen + hmacLen directly.
	switch rrc {
	case HdrLen + hmacLen:
		return rrc + ec, nil
	case ec + HdrLen + hmacLen:
		return rrc, nil
	default:
		return 0, fmt.Errorf("invalid RFC 4121 WrapEx rotation count %d for EC %d", rrc, ec)
	}
}

func (context *SecurityContext) computeWrapExMAC(
	enctype etype.EType,
	usage uint32,
	confounder, encConfounder []byte,
	buffers []IOVBuffer,
	dataBytes, ecFiller, encHeader, encTail []byte,
) ([]byte, error) {
	ki, err := enctype.DeriveKey(context.key.KeyValue, keyUsageBytes(usage, integrityKeyMarker))
	if err != nil {
		return nil, fmt.Errorf("derive RFC 4121 WrapEx integrity key: %w", err)
	}
	defer clear(ki)

	mac := hmac.New(enctype.GetHashFunc(), ki)
	if isRFC8009EType(context.key.KeyType) {
		ivz := make([]byte, enctype.GetConfounderByteSize())
		mac.Write(ivz)
		mac.Write(encConfounder)
		writeIOVBuffersToMAC(mac, buffers, dataBytes)
		mac.Write(encTail)
	} else {
		mac.Write(confounder)
		writeIOVBuffersToMAC(mac, buffers, dataBytes)
		mac.Write(ecFiller)
		mac.Write(encHeader)
	}
	hmacLen := enctype.GetHMACBitLength() / bitsPerByte
	return mac.Sum(nil)[:hmacLen], nil
}

func writeIOVBuffersToMAC(mac interface{ Write([]byte) (int, error) }, buffers []IOVBuffer, dataBytes []byte) {
	offset := 0
	for _, buf := range buffers {
		if buf.Type == IOVBufferData {
			_, _ = mac.Write(dataBytes[offset : offset+len(buf.Data)])
			offset += len(buf.Data)
		} else {
			_, _ = mac.Write(buf.Data)
		}
	}
}

func keyUsageBytes(usage uint32, marker byte) []byte {
	buf := make([]byte, keyUsageByteSize+1)
	binary.BigEndian.PutUint32(buf, usage)
	buf[keyUsageByteSize] = marker
	return buf
}

func isRFC8009EType(keyType int32) bool {
	return keyType == etypeid.AES128_CTS_HMAC_SHA256_128 || keyType == etypeid.AES256_CTS_HMAC_SHA384_192
}

func (context *SecurityContext) validateWrapHeader(header []byte) error {
	if !bytes.Equal(header[:2], wrapTokenID()[:]) || header[3] != FillerByte {
		return errors.New("invalid RFC 4121 wrap token header")
	}
	if err := context.validatePeerFlags(header[2], true); err != nil {
		return err
	}
	sequence := binary.BigEndian.Uint64(header[8:16])
	if sequence != context.receiveSequence {
		return fmt.Errorf("RFC 4121 wrap sequence %d, want %d", sequence, context.receiveSequence)
	}
	return nil
}

func (context *SecurityContext) unwrapSealed(header, body []byte, enctype etype.EType) ([]byte, error) {
	minimumLength := enctype.GetHMACBitLength()/bitsPerByte + enctype.GetConfounderByteSize() + HdrLen
	if len(body) < minimumLength {
		return nil, errors.New("RFC 4121 encrypted body is too short")
	}
	plaintext, err := crypto.DecryptMessage(body, context.key, context.receiveSealUsage())
	if err != nil {
		return nil, fmt.Errorf("decrypt RFC 4121 wrap token: %w", err)
	}
	ec := int(binary.BigEndian.Uint16(header[4:6]))
	if len(plaintext) < HdrLen+ec {
		return nil, errors.New("invalid RFC 4121 wrap extra count")
	}
	encryptedHeader := append([]byte(nil), header...)
	encryptedHeader[6], encryptedHeader[7] = 0, 0
	if !hmac.Equal(plaintext[len(plaintext)-HdrLen:], encryptedHeader) {
		return nil, errors.New("RFC 4121 encrypted header mismatch")
	}
	return plaintext[:len(plaintext)-HdrLen-ec], nil
}

func (context *SecurityContext) verifyIntegrityWrap(header, body []byte, enctype etype.EType) ([]byte, error) {
	ec := int(binary.BigEndian.Uint16(header[4:6]))
	if ec <= 0 || ec > len(body) || ec != enctype.GetHMACBitLength()/bitsPerByte {
		return nil, errors.New("invalid RFC 4121 integrity wrap lengths")
	}
	message, checksum := body[:len(body)-ec], body[len(body)-ec:]
	checksumInput := append(append([]byte(nil), message...), checksumWrapHeader(header)...)
	expected, err := enctype.GetChecksumHash(context.key.KeyValue, checksumInput, context.receiveSealUsage())
	if err != nil {
		return nil, fmt.Errorf("compute RFC 4121 wrap checksum: %w", err)
	}
	if !hmac.Equal(checksum, expected) {
		return nil, errors.New("invalid RFC 4121 wrap checksum")
	}
	return message, nil
}

func (context *SecurityContext) senderFlags(confidential bool) byte {
	var flags byte
	if !context.initiator {
		flags |= MICTokenFlagSentByAcceptor
	}
	if confidential {
		flags |= MICTokenFlagSealed
	}
	if context.acceptorSubkey {
		flags |= MICTokenFlagAcceptorSubkey
	}
	return flags
}

func (context *SecurityContext) validatePeerFlags(flags byte, wrap bool) error {
	if (!wrap && flags&MICTokenFlagSealed != 0) ||
		(flags&MICTokenFlagSentByAcceptor != 0) != context.initiator ||
		(flags&MICTokenFlagAcceptorSubkey != 0) != context.acceptorSubkey {
		return fmt.Errorf("invalid RFC 4121 token flags 0x%02x", flags)
	}
	return nil
}

func (context *SecurityContext) sendSealUsage() uint32 {
	if context.initiator {
		return keyusage.GSSAPI_INITIATOR_SEAL
	}
	return keyusage.GSSAPI_ACCEPTOR_SEAL
}

func (context *SecurityContext) receiveSealUsage() uint32 {
	if context.initiator {
		return keyusage.GSSAPI_ACCEPTOR_SEAL
	}
	return keyusage.GSSAPI_INITIATOR_SEAL
}

func (context *SecurityContext) sendSignUsage() uint32 {
	if context.initiator {
		return keyusage.GSSAPI_INITIATOR_SIGN
	}
	return keyusage.GSSAPI_ACCEPTOR_SIGN
}

func (context *SecurityContext) receiveSignUsage() uint32 {
	if context.initiator {
		return keyusage.GSSAPI_ACCEPTOR_SIGN
	}
	return keyusage.GSSAPI_INITIATOR_SIGN
}

func wrapHeader(flags byte, ec, rrc uint16, sequence uint64) []byte {
	header := make([]byte, HdrLen)
	copy(header, wrapTokenID()[:])
	header[2], header[3] = flags, FillerByte
	binary.BigEndian.PutUint16(header[4:6], ec)
	binary.BigEndian.PutUint16(header[6:8], rrc)
	binary.BigEndian.PutUint64(header[8:16], sequence)
	return header
}

func checksumWrapHeader(header []byte) []byte {
	checksumHeader := append([]byte(nil), header...)
	for index := 4; index < 8; index++ {
		checksumHeader[index] = 0
	}
	return checksumHeader
}

func rotateLeft(value []byte, count int) {
	if len(value) == 0 {
		return
	}
	count %= len(value)
	rotated := append(append([]byte(nil), value[count:]...), value[:count]...)
	copy(value, rotated)
}

func rotateRight(value []byte, count int) {
	if len(value) == 0 {
		return
	}
	count %= len(value)
	rotateLeft(value, len(value)-count)
}

func cloneContextKey(key types.EncryptionKey) types.EncryptionKey {
	key.KeyValue = append([]byte(nil), key.KeyValue...)
	return key
}
