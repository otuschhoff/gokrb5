package gssapi

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"slices"
	"sync"
	"time"

	"github.com/otuschhoff/gokrb5/v9/crypto"
	"github.com/otuschhoff/gokrb5/v9/crypto/etype"
	"github.com/otuschhoff/gokrb5/v9/iana/etypeid"
	"github.com/otuschhoff/gokrb5/v9/iana/keyusage"
	"github.com/otuschhoff/gokrb5/v9/types"
)

var (
	_ Context                  = (*SecurityContext)(nil)
	_ ExtendedMessageProtector = (*SecurityContext)(nil)
	_ SplitMessageProtector    = (*SecurityContext)(nil)
	_ SessionKeyProvider       = (*SecurityContext)(nil)
	_ io.Closer                = (*SecurityContext)(nil)
)

// Per-message replay and sequence verification errors returned when replay
// window mode is enabled via [WithReplayDetection].
var (
	ErrDuplicateToken = errors.New("duplicate per-message token detected")
	ErrOldToken       = errors.New("timed-out per-message token detected")
	ErrUnseqToken     = errors.New("reordered (early) per-message token detected")
	ErrGapToken       = errors.New("skipped predecessor token(s) detected")
)

// SecurityContextOption configures optional behavior on a [SecurityContext].
type SecurityContextOption func(*SecurityContext)

// WithReplayDetection configures RFC 2743 / RFC 4121 64-bit sliding-window
// replay and sequence checking on incoming per-message tokens. When not
// provided, [SecurityContext] enforces strict sequential numbering.
func WithReplayDetection(replay, sequence bool) SecurityContextOption {
	return func(c *SecurityContext) {
		c.replayWindow = true
		c.replayDetect = replay
		c.sequenceDetect = sequence
	}
}

// WithExpiry records the expiration time of the established security context.
func WithExpiry(expiry time.Time) SecurityContextOption {
	return func(c *SecurityContext) {
		c.expiry = expiry
	}
}

// SecurityContext implements RFC 4121 per-message protection for an
// established AES Kerberos context.
type SecurityContext struct {
	key             types.EncryptionKey
	initiator       bool
	acceptorSubkey  bool
	expiry          time.Time
	mu              sync.Mutex
	closed          bool
	sendSequence    uint64
	receiveSequence uint64
	replayWindow    bool
	replayDetect    bool
	sequenceDetect  bool
	baseSequence    uint64
	nextRelative    uint64
	receiveMask     uint64
}

// NewSecurityContext creates an established RFC 4121 security context with
// strict sequential receive numbering.
func NewSecurityContext(
	key types.EncryptionKey,
	initiator bool,
	sendSequence, receiveSequence uint64,
	acceptorSubkey bool,
) (*SecurityContext, error) {
	return NewSecurityContextWithOptions(key, initiator, sendSequence, receiveSequence, acceptorSubkey)
}

// NewSecurityContextWithOptions creates an established RFC 4121 security
// context configured with opts.
func NewSecurityContextWithOptions(
	key types.EncryptionKey,
	initiator bool,
	sendSequence, receiveSequence uint64,
	acceptorSubkey bool,
	opts ...SecurityContextOption,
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
	result.baseSequence = receiveSequence
	for _, opt := range opts {
		if opt != nil {
			opt(result)
		}
	}
	return result, nil
}

// Expiry returns the context expiration time configured via [WithExpiry], or
// the zero time if unset or if context is nil.
func (context *SecurityContext) Expiry() time.Time {
	if context == nil {
		return time.Time{}
	}
	return context.expiry
}

// Close zeroes the context session key material in place and marks the context
// closed so subsequent protection operations fail closed.
func (context *SecurityContext) Close() error {
	if context == nil {
		return nil
	}
	context.mu.Lock()
	defer context.mu.Unlock()
	context.closed = true
	context.key.Clear()
	return nil
}

const (
	aes256KeyByteSize   = 32
	bitsPerByte         = 8
	wrapExEC            = 16
	keyUsageByteSize    = 4
	encryptionKeyMarker = 0xAA
	integrityKeyMarker  = 0x55
	maxMACDigestSize    = 64
	replayWindowBits    = 64

	wrapFlagsOffset  = 2
	wrapFillerOffset = 3
	wrapECOffset     = 4
	wrapRRCOffset    = 6
	wrapSeqOffset    = 8
)

var errSecurityContextClosed = errors.New("RFC 4121 security context is closed")

//nolint:ireturn // Returns the resolved etype.EType for the active context.
func (context *SecurityContext) activeEtype(op string) (etype.EType, error) {
	if context.closed {
		return nil, errSecurityContextClosed
	}
	enctype, err := crypto.GetEtype(context.key.KeyType)
	if err != nil {
		return nil, fmt.Errorf("select RFC 4121 %s enctype: %w", op, err)
	}
	return enctype, nil
}

// Wrap protects a message with integrity and optional confidentiality.
func (context *SecurityContext) Wrap(message []byte, confidential bool) ([]byte, error) {
	if context == nil {
		return nil, errors.New("RFC 4121 security context is nil")
	}
	context.mu.Lock()
	defer context.mu.Unlock()

	enctype, err := context.activeEtype("wrap")
	if err != nil {
		return nil, err
	}
	flags := context.senderFlags(confidential)
	if confidential {
		header := wrapHeader(flags, 0, 0, context.sendSequence)
		plaintext := make([]byte, len(message)+HdrLen)
		defer clear(plaintext)
		copy(plaintext, message)
		copy(plaintext[len(message):], header)
		_, ciphertext, cerr := enctype.EncryptMessage(context.key.KeyValue, plaintext, context.sendSealUsage())
		if cerr != nil {
			return nil, fmt.Errorf("encrypt RFC 4121 wrap token: %w", cerr)
		}
		context.sendSequence++
		return append(header, ciphertext...), nil
	}

	checksumLength, err := gssUint16Length("checksum", enctype.GetHMACBitLength()/bitsPerByte)
	if err != nil {
		return nil, err
	}
	checksumInput := make([]byte, len(message)+HdrLen)
	copy(checksumInput, message)
	writeWrapHeader(checksumInput[len(message):], flags, 0, 0, context.sendSequence)
	checksum, err := enctype.GetChecksumHash(context.key.KeyValue, checksumInput, context.sendSealUsage())
	if err != nil {
		return nil, fmt.Errorf("compute RFC 4121 wrap checksum: %w", err)
	}
	out := make([]byte, HdrLen+len(message)+len(checksum))
	writeWrapHeader(out[:HdrLen], flags, checksumLength, 0, context.sendSequence)
	copy(out[HdrLen:], message)
	copy(out[HdrLen+len(message):], checksum)
	context.sendSequence++
	return out, nil
}

// Unwrap verifies and optionally decrypts a peer RFC 4121 wrap token.
func (context *SecurityContext) Unwrap(token []byte) ([]byte, bool, error) {
	if context == nil {
		return nil, false, errors.New("RFC 4121 security context is nil")
	}
	context.mu.Lock()
	defer context.mu.Unlock()

	enctype, err := context.activeEtype("unwrap")
	if err != nil {
		return nil, false, err
	}
	if len(token) < HdrLen {
		return nil, false, errors.New("RFC 4121 wrap token is shorter than its header")
	}
	header := token[:HdrLen]
	if hdrErr := context.validateWrapHeader(header); hdrErr != nil {
		return nil, false, hdrErr
	}
	body := append([]byte(nil), token[HdrLen:]...)
	defer clear(body)
	if len(body) == 0 {
		return nil, false, errors.New("invalid RFC 4121 wrap body")
	}
	rotateLeft(body, int(binary.BigEndian.Uint16(header[wrapRRCOffset:wrapSeqOffset])))

	confidential := header[wrapFlagsOffset]&MICTokenFlagSealed != 0
	var message []byte
	if confidential {
		message, err = context.unwrapSealed(header, body, enctype)
	} else {
		message, err = context.verifyIntegrityWrap(header, body, enctype)
	}
	if err != nil {
		return nil, false, err
	}
	defer clear(message)
	context.commitReceiveSequence(binary.BigEndian.Uint64(header[wrapSeqOffset:HdrLen]))
	return append([]byte(nil), message...), confidential, nil
}

// GetMIC returns an RFC 4121 MIC token for message.
func (context *SecurityContext) GetMIC(message []byte) ([]byte, error) {
	if context == nil {
		return nil, errors.New("RFC 4121 security context is nil")
	}
	context.mu.Lock()
	defer context.mu.Unlock()
	if context.closed {
		return nil, errSecurityContextClosed
	}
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
	if context.closed {
		return errSecurityContextClosed
	}
	var token MICToken
	if err := token.Unmarshal(encoded, context.initiator); err != nil {
		return err
	}
	if err := context.validatePeerFlags(token.Flags, false); err != nil {
		return err
	}
	if err := context.checkReceiveSequence(token.SndSeqNum, "MIC"); err != nil {
		return err
	}
	token.Payload = message
	_, err := token.Verify(context.key, context.receiveSignUsage())
	if err != nil {
		return fmt.Errorf("invalid RFC 4121 MIC: %w", err)
	}
	context.commitReceiveSequence(token.SndSeqNum)
	return nil
}

// SessionKey returns a copy of the negotiated context session key, or false if
// context is nil or closed.
func (context *SecurityContext) SessionKey() (types.EncryptionKey, bool) {
	if context == nil {
		var key types.EncryptionKey
		return key, false
	}
	context.mu.Lock()
	defer context.mu.Unlock()
	if context.closed {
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

func (context *SecurityContext) wrapDimensions() (int, int, bool) {
	if context == nil {
		return 0, 0, false
	}
	enctype, err := crypto.GetEtype(context.key.KeyType)
	if err != nil {
		return 0, 0, false
	}
	return enctype.GetConfounderByteSize(), enctype.GetHMACBitLength() / bitsPerByte, true
}

// MICSize returns the exact byte length of a MIC token produced by GetMIC for
// this context's encryption type, or 0 if the context is nil.
func (context *SecurityContext) MICSize() int {
	_, hmacLen, ok := context.wrapDimensions()
	if !ok {
		return 0
	}
	return HdrLen + hmacLen
}

// WrapExSize returns the exact detached trailer byte length produced by WrapEx
// for this context's encryption type, or 0 if the context is nil.
func (context *SecurityContext) WrapExSize() int {
	confounderLen, hmacLen, ok := context.wrapDimensions()
	if !ok {
		return 0
	}
	return HdrLen + confounderLen + wrapExEC + HdrLen + hmacLen
}

// WrapOverhead returns the exact security header length produced by WrapSplit
// for sealed messages with this context's AES encryption type
// (HdrLen + confounderLen + HdrLen + hmacLen: 60 for AES-SHA1, 64 for
// AES128-SHA256, 72 for AES256-SHA384), or 0 if the context is nil.
func (context *SecurityContext) WrapOverhead() int {
	confounderLen, hmacLen, ok := context.wrapDimensions()
	if !ok {
		return 0
	}
	return HdrLen + confounderLen + HdrLen + hmacLen
}

// WrapSplit protects message using RFC 4121 and splits the wire token into a
// security header and payload of equal length to message.
// For confidential messages, EC is 0 and RRC is HdrLen + hmacLen so header has
// length WrapOverhead() and len(payload) == len(message).
// For integrity-only messages, EC and RRC equal hmacLen so header has length
// HdrLen + hmacLen and payload is a copy of message.
func (context *SecurityContext) WrapSplit(message []byte, confidential bool) ([]byte, []byte, error) {
	if context == nil {
		return nil, nil, errors.New("RFC 4121 security context is nil")
	}
	context.mu.Lock()
	defer context.mu.Unlock()

	enctype, err := context.activeEtype("split wrap")
	if err != nil {
		return nil, nil, err
	}
	if confidential {
		return context.wrapSplitSealed(message, enctype)
	}
	return context.wrapSplitIntegrity(message, enctype)
}

func (context *SecurityContext) wrapSplitSealed(message []byte, enctype etype.EType) ([]byte, []byte, error) {
	confounderLen := enctype.GetConfounderByteSize()
	hmacLen := enctype.GetHMACBitLength() / bitsPerByte
	rrc, err := gssUint16Length("rotation", HdrLen+hmacLen)
	if err != nil {
		return nil, nil, err
	}

	flags := context.senderFlags(true)
	plaintext := make([]byte, len(message)+HdrLen)
	defer clear(plaintext)
	copy(plaintext, message)
	writeWrapHeader(plaintext[len(message):], flags, 0, 0, context.sendSequence)

	_, body, err := enctype.EncryptMessage(context.key.KeyValue, plaintext, context.sendSealUsage())
	if err != nil {
		return nil, nil, fmt.Errorf("encrypt RFC 4121 split wrap token: %w", err)
	}
	expectedBodyLen := confounderLen + len(message) + HdrLen + hmacLen
	if len(body) != expectedBodyLen {
		return nil, nil, fmt.Errorf("unexpected RFC 4121 split wrap body length %d, want %d", len(body), expectedBodyLen)
	}

	// Right-rotate body by RRC = HdrLen + hmacLen so the security header holds
	// wireHeader || E(encHeader) || HMAC || E(confounder) and payload holds E(message).
	tailStart := confounderLen + len(message)
	header := make([]byte, HdrLen+HdrLen+hmacLen+confounderLen)
	writeWrapHeader(header[:HdrLen], flags, 0, rrc, context.sendSequence)
	pos := HdrLen
	pos += copy(header[pos:], body[tailStart:])
	copy(header[pos:], body[:confounderLen])

	payload := make([]byte, len(message))
	copy(payload, body[confounderLen:tailStart])

	context.sendSequence++
	return header, payload, nil
}

func (context *SecurityContext) wrapSplitIntegrity(message []byte, enctype etype.EType) ([]byte, []byte, error) {
	hmacLen := enctype.GetHMACBitLength() / bitsPerByte
	checksumLength, err := gssUint16Length("checksum", hmacLen)
	if err != nil {
		return nil, nil, err
	}

	flags := context.senderFlags(false)
	checksumInput := make([]byte, len(message)+HdrLen)
	copy(checksumInput, message)
	writeWrapHeader(checksumInput[len(message):], flags, 0, 0, context.sendSequence)

	checksum, err := enctype.GetChecksumHash(context.key.KeyValue, checksumInput, context.sendSealUsage())
	if err != nil {
		return nil, nil, fmt.Errorf("compute RFC 4121 split wrap checksum: %w", err)
	}

	header := make([]byte, HdrLen+len(checksum))
	writeWrapHeader(header[:HdrLen], flags, checksumLength, checksumLength, context.sendSequence)
	copy(header[HdrLen:], checksum)

	payload := make([]byte, len(message))
	copy(payload, message)

	context.sendSequence++
	return header, payload, nil
}

// UnwrapSplit verifies and optionally decrypts a split RFC 4121 wrap token
// (header + payload). On any error, receiveSequence is left unmodified.
func (context *SecurityContext) UnwrapSplit(header, payload []byte) ([]byte, bool, error) {
	if context == nil {
		return nil, false, errors.New("RFC 4121 security context is nil")
	}
	context.mu.Lock()
	defer context.mu.Unlock()
	if context.closed {
		return nil, false, errSecurityContextClosed
	}

	if len(header) < HdrLen {
		return nil, false, errors.New("RFC 4121 split wrap header is shorter than 16 bytes")
	}
	wireHeader := header[:HdrLen]
	if err := context.validateWrapHeader(wireHeader); err != nil {
		return nil, false, err
	}
	enctype, err := crypto.GetEtype(context.key.KeyType)
	if err != nil {
		return nil, false, fmt.Errorf("select RFC 4121 split unwrap enctype: %w", err)
	}

	confidential := wireHeader[wrapFlagsOffset]&MICTokenFlagSealed != 0
	ec := int(binary.BigEndian.Uint16(wireHeader[wrapECOffset:wrapRRCOffset]))
	rrc := int(binary.BigEndian.Uint16(wireHeader[wrapRRCOffset:wrapSeqOffset]))
	hmacLen := enctype.GetHMACBitLength() / bitsPerByte

	if lenErr := validateSplitWrapHeaderLen(
		len(header), confidential, ec, enctype.GetConfounderByteSize(), hmacLen,
	); lenErr != nil {
		return nil, false, lenErr
	}

	body := make([]byte, len(header)-HdrLen+len(payload))
	defer clear(body)
	copy(body, header[HdrLen:])
	copy(body[len(header)-HdrLen:], payload)
	rotateLeft(body, rrc)

	var message []byte
	if confidential {
		message, err = context.unwrapSealed(wireHeader, body, enctype)
	} else {
		message, err = context.verifyIntegrityWrap(wireHeader, body, enctype)
	}
	if err != nil {
		return nil, false, err
	}
	defer clear(message)
	context.commitReceiveSequence(binary.BigEndian.Uint64(wireHeader[wrapSeqOffset:HdrLen]))
	out := make([]byte, len(message))
	copy(out, message)
	return out, confidential, nil
}

func validateSplitWrapHeaderLen(headerLen int, confidential bool, ec, confounderLen, hmacLen int) error {
	if confidential {
		expected := HdrLen + confounderLen + ec + HdrLen + hmacLen
		if headerLen != expected {
			return fmt.Errorf("invalid RFC 4121 split wrap header length %d, want %d", headerLen, expected)
		}
		return nil
	}
	if ec != hmacLen || headerLen != HdrLen+hmacLen {
		return fmt.Errorf("invalid RFC 4121 split integrity header length %d, want %d", headerLen, HdrLen+hmacLen)
	}
	return nil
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

	enctype, err := context.activeEtype("WrapEx")
	if err != nil {
		return nil, err
	}
	sealedLen, err := validateIOVBuffers(buffers)
	if err != nil {
		return nil, err
	}

	confounderLen := enctype.GetConfounderByteSize()
	hmacLen := enctype.GetHMACBitLength() / bitsPerByte
	rrc, err := gssUint16Length("rotation", HdrLen+hmacLen)
	if err != nil {
		return nil, err
	}

	flags := context.senderFlags(true)
	totalPlainLen := confounderLen + sealedLen + wrapExEC + HdrLen
	cipherPlaintext := make([]byte, totalPlainLen)
	defer clear(cipherPlaintext)

	confounder := cipherPlaintext[:confounderLen]
	if _, randErr := rand.Read(confounder); randErr != nil {
		return nil, fmt.Errorf("generate RFC 4121 WrapEx confounder: %w", randErr)
	}
	offset := confounderLen
	for _, buf := range buffers {
		if buf.Type == IOVBufferData {
			offset += copy(cipherPlaintext[offset:], buf.Data)
		}
	}
	ecFiller := cipherPlaintext[offset : offset+wrapExEC]
	for i := range ecFiller {
		ecFiller[i] = FillerByte
	}
	encHeader := cipherPlaintext[offset+wrapExEC : offset+wrapExEC+HdrLen]
	writeWrapHeader(encHeader, flags, wrapExEC, 0, context.sendSequence)

	usage := context.sendSealUsage()
	var encUsage [keyUsageByteSize + 1]byte
	fillKeyUsageBytes(&encUsage, usage, encryptionKeyMarker)
	ke, err := enctype.DeriveKey(context.key.KeyValue, encUsage[:])
	if err != nil {
		return nil, fmt.Errorf("derive RFC 4121 WrapEx encryption key: %w", err)
	}
	defer clear(ke)

	_, ciphertext, err := enctype.EncryptData(ke, cipherPlaintext)
	if err != nil {
		return nil, fmt.Errorf("encrypt RFC 4121 WrapEx buffers: %w", err)
	}
	if len(ciphertext) != totalPlainLen {
		return nil, fmt.Errorf("unexpected RFC 4121 WrapEx ciphertext length %d, want %d", len(ciphertext), totalPlainLen)
	}
	encConfounder := ciphertext[:confounderLen]
	encSealed := ciphertext[confounderLen : confounderLen+sealedLen]
	encTail := ciphertext[confounderLen+sealedLen:]

	var tagBuf [maxMACDigestSize]byte
	var tag []byte
	if isRFC8009EType(context.key.KeyType) {
		tag, err = context.computeWrapExMACRFC8009(enctype, usage, encConfounder, buffers, encSealed, encTail, &tagBuf)
	} else {
		plainSealed := cipherPlaintext[confounderLen : confounderLen+sealedLen]
		tag, err = context.computeWrapExMACRFC3962(
			enctype, usage, confounder, buffers, plainSealed, ecFiller, encHeader, &tagBuf,
		)
	}
	if err != nil {
		return nil, err
	}

	scatterIOVData(buffers, encSealed)
	trailer := make([]byte, HdrLen+len(encTail)+len(tag)+len(encConfounder))
	writeWrapHeader(trailer[:HdrLen], flags, wrapExEC, rrc, context.sendSequence)
	pos := HdrLen
	pos += copy(trailer[pos:], encTail)
	pos += copy(trailer[pos:], tag)
	copy(trailer[pos:], encConfounder)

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

	enctype, err := context.activeEtype("UnwrapEx")
	if err != nil {
		return err
	}
	sealedLen, err := validateIOVBuffers(buffers)
	if err != nil {
		return err
	}
	parts, err := context.parseWrapExTrailer(trailer, enctype)
	if err != nil {
		return err
	}

	confounderLen := enctype.GetConfounderByteSize()
	ciphertext := assembleWrapExCiphertext(parts.encConfounder, buffers, sealedLen, parts.encTail)
	encConfounder := ciphertext[:confounderLen]
	encSealed := ciphertext[confounderLen : confounderLen+sealedLen]
	encTail := ciphertext[confounderLen+sealedLen:]

	usage := context.receiveSealUsage()
	var tagBuf [maxMACDigestSize]byte
	if isRFC8009EType(context.key.KeyType) {
		expectedTag, macErr := context.computeWrapExMACRFC8009(
			enctype, usage, encConfounder, buffers, encSealed, encTail, &tagBuf,
		)
		if macErr != nil {
			return macErr
		} else if !hmac.Equal(parts.receivedTag, expectedTag) {
			return errors.New("invalid RFC 4121 WrapEx integrity tag")
		}
	}

	plaintext, err := context.decryptWrapExCiphertext(enctype, usage, ciphertext)
	if err != nil {
		return err
	}
	defer clear(plaintext)

	confounder := plaintext[:confounderLen]
	plainSealed := plaintext[confounderLen : confounderLen+sealedLen]
	plainEC := plaintext[confounderLen+sealedLen : confounderLen+sealedLen+parts.ec]
	plainHeader := plaintext[confounderLen+sealedLen+parts.ec:]

	if !isRFC8009EType(context.key.KeyType) {
		expectedTag, macErr := context.computeWrapExMACRFC3962(
			enctype, usage, confounder, buffers, plainSealed, plainEC, plainHeader, &tagBuf,
		)
		if macErr != nil {
			return macErr
		} else if !hmac.Equal(parts.receivedTag, expectedTag) {
			return errors.New("invalid RFC 4121 WrapEx integrity tag")
		}
	}
	if headerErr := verifyWrapExEncryptedHeader(parts.header, plainHeader); headerErr != nil {
		return headerErr
	}

	scatterIOVData(buffers, plainSealed)
	context.commitReceiveSequence(binary.BigEndian.Uint64(parts.header[wrapSeqOffset:HdrLen]))
	return nil
}

type wrapExTrailerParts struct {
	header        []byte
	ec            int
	encTail       []byte
	receivedTag   []byte
	encConfounder []byte
}

func (context *SecurityContext) parseWrapExTrailer(
	trailer []byte, enctype etype.EType,
) (wrapExTrailerParts, error) {
	if len(trailer) < HdrLen {
		return wrapExTrailerParts{}, errors.New("RFC 4121 WrapEx trailer is shorter than its header")
	}
	header := trailer[:HdrLen]
	if err := context.validateWrapHeader(header); err != nil {
		return wrapExTrailerParts{}, err
	}
	if header[wrapFlagsOffset]&MICTokenFlagSealed == 0 {
		return wrapExTrailerParts{}, errors.New("RFC 4121 WrapEx token is not sealed")
	}
	confounderLen := enctype.GetConfounderByteSize()
	hmacLen := enctype.GetHMACBitLength() / bitsPerByte
	ec := int(binary.BigEndian.Uint16(header[wrapECOffset:wrapRRCOffset]))
	rrc := int(binary.BigEndian.Uint16(header[wrapRRCOffset:wrapSeqOffset]))

	trailerBody := trailer[HdrLen:]
	expectedBodyLen := confounderLen + ec + HdrLen + hmacLen
	if len(trailerBody) != expectedBodyLen {
		return wrapExTrailerParts{}, fmt.Errorf(
			"invalid RFC 4121 WrapEx trailer length %d, want %d", len(trailer), HdrLen+expectedBodyLen,
		)
	}
	if _, err := resolveWrapExRotation(rrc, ec, hmacLen); err != nil {
		return wrapExTrailerParts{}, err
	}

	// Trailer body layout after rotation by (ec + HdrLen + hmacLen):
	// encTail (ec + HdrLen) || receivedTag (hmacLen) || encConfounder (confounderLen).
	tailLen := ec + HdrLen
	return wrapExTrailerParts{
		header:        header,
		ec:            ec,
		encTail:       trailerBody[:tailLen],
		receivedTag:   trailerBody[tailLen : tailLen+hmacLen],
		encConfounder: trailerBody[tailLen+hmacLen:],
	}, nil
}

func assembleWrapExCiphertext(encConfounder []byte, buffers []IOVBuffer, sealedLen int, encTail []byte) []byte {
	ciphertext := make([]byte, len(encConfounder)+sealedLen+len(encTail))
	offset := copy(ciphertext, encConfounder)
	for _, buf := range buffers {
		if buf.Type == IOVBufferData {
			offset += copy(ciphertext[offset:], buf.Data)
		}
	}
	copy(ciphertext[offset:], encTail)
	return ciphertext
}

func (context *SecurityContext) decryptWrapExCiphertext(
	enctype etype.EType, usage uint32, ciphertext []byte,
) ([]byte, error) {
	var encUsage [keyUsageByteSize + 1]byte
	fillKeyUsageBytes(&encUsage, usage, encryptionKeyMarker)
	ke, err := enctype.DeriveKey(context.key.KeyValue, encUsage[:])
	if err != nil {
		return nil, fmt.Errorf("derive RFC 4121 UnwrapEx decryption key: %w", err)
	}
	defer clear(ke)

	plaintext, err := enctype.DecryptData(ke, ciphertext)
	if err != nil {
		return nil, fmt.Errorf("decrypt RFC 4121 WrapEx buffers: %w", err)
	}
	if len(plaintext) != len(ciphertext) {
		clear(plaintext)
		return nil, fmt.Errorf(
			"unexpected RFC 4121 WrapEx plaintext length %d, want %d", len(plaintext), len(ciphertext),
		)
	}
	return plaintext, nil
}

func verifyWrapExEncryptedHeader(header, plainHeader []byte) error {
	var expectedHeader [HdrLen]byte
	copy(expectedHeader[:], header)
	expectedHeader[wrapRRCOffset], expectedHeader[wrapRRCOffset+1] = 0, 0
	if !hmac.Equal(plainHeader, expectedHeader[:]) {
		return errors.New("RFC 4121 encrypted header mismatch")
	}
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

func (context *SecurityContext) computeWrapExMACRFC3962(
	enctype etype.EType,
	usage uint32,
	confounder []byte,
	buffers []IOVBuffer,
	plainSealed, ecFiller, encHeader []byte,
	dst *[maxMACDigestSize]byte,
) ([]byte, error) {
	var kiUsage [keyUsageByteSize + 1]byte
	fillKeyUsageBytes(&kiUsage, usage, integrityKeyMarker)
	ki, err := enctype.DeriveKey(context.key.KeyValue, kiUsage[:])
	if err != nil {
		return nil, fmt.Errorf("derive RFC 4121 WrapEx integrity key: %w", err)
	}
	defer clear(ki)

	mac := hmac.New(enctype.GetHashFunc(), ki)
	mac.Write(confounder)
	writeIOVBuffersToMAC(mac, buffers, plainSealed)
	mac.Write(ecFiller)
	mac.Write(encHeader)
	hmacLen := enctype.GetHMACBitLength() / bitsPerByte
	return mac.Sum(dst[:0])[:hmacLen], nil
}

func (context *SecurityContext) computeWrapExMACRFC8009(
	enctype etype.EType,
	usage uint32,
	encConfounder []byte,
	buffers []IOVBuffer,
	encSealed, encTail []byte,
	dst *[maxMACDigestSize]byte,
) ([]byte, error) {
	var kiUsage [keyUsageByteSize + 1]byte
	fillKeyUsageBytes(&kiUsage, usage, integrityKeyMarker)
	ki, err := enctype.DeriveKey(context.key.KeyValue, kiUsage[:])
	if err != nil {
		return nil, fmt.Errorf("derive RFC 4121 WrapEx integrity key: %w", err)
	}
	defer clear(ki)

	var zeroIV [16]byte
	mac := hmac.New(enctype.GetHashFunc(), ki)
	mac.Write(zeroIV[:enctype.GetConfounderByteSize()])
	mac.Write(encConfounder)
	writeIOVBuffersToMAC(mac, buffers, encSealed)
	mac.Write(encTail)
	hmacLen := enctype.GetHMACBitLength() / bitsPerByte
	return mac.Sum(dst[:0])[:hmacLen], nil
}

func writeIOVBuffersToMAC(mac io.Writer, buffers []IOVBuffer, dataBytes []byte) {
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

func fillKeyUsageBytes(dst *[keyUsageByteSize + 1]byte, usage uint32, marker byte) {
	binary.BigEndian.PutUint32(dst[:keyUsageByteSize], usage)
	dst[keyUsageByteSize] = marker
}

func isRFC8009EType(keyType int32) bool {
	return keyType == etypeid.AES128_CTS_HMAC_SHA256_128 || keyType == etypeid.AES256_CTS_HMAC_SHA384_192
}

func (context *SecurityContext) validateWrapHeader(header []byte) error {
	if !bytes.Equal(header[:wrapFlagsOffset], wrapTokenID()[:]) || header[wrapFillerOffset] != FillerByte {
		return errors.New("invalid RFC 4121 wrap token header")
	}
	if err := context.validatePeerFlags(header[wrapFlagsOffset], true); err != nil {
		return err
	}
	sequence := binary.BigEndian.Uint64(header[wrapSeqOffset:HdrLen])
	return context.checkReceiveSequence(sequence, "wrap")
}

func (context *SecurityContext) checkReceiveSequence(sequence uint64, kind string) error {
	if !context.replayWindow {
		if sequence != context.receiveSequence {
			return fmt.Errorf("RFC 4121 %s sequence %d, want %d", kind, sequence, context.receiveSequence)
		}
		return nil
	}
	if !context.replayDetect && !context.sequenceDetect {
		return nil
	}
	relative := sequence - context.baseSequence
	if relative >= context.nextRelative {
		if relative > context.nextRelative && context.sequenceDetect {
			return ErrGapToken
		}
		return nil
	}
	offset := context.nextRelative - relative
	if offset > replayWindowBits {
		if context.sequenceDetect {
			return ErrUnseqToken
		}
		return ErrOldToken
	}
	bit := uint64(1) << (offset - 1)
	if context.replayDetect && context.receiveMask&bit != 0 {
		return ErrDuplicateToken
	}
	if context.sequenceDetect {
		return ErrUnseqToken
	}
	return nil
}

func (context *SecurityContext) commitReceiveSequence(sequence uint64) {
	if !context.replayWindow {
		context.receiveSequence++
		return
	}
	if !context.replayDetect && !context.sequenceDetect {
		return
	}
	relative := sequence - context.baseSequence
	if relative >= context.nextRelative {
		offset := relative - context.nextRelative
		if offset >= replayWindowBits {
			context.receiveMask = 1
		} else {
			context.receiveMask = (context.receiveMask << (offset + 1)) | 1
		}
		context.nextRelative = relative + 1
		return
	}
	offset := context.nextRelative - relative
	if offset <= replayWindowBits {
		context.receiveMask |= uint64(1) << (offset - 1)
	}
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
	ec := int(binary.BigEndian.Uint16(header[wrapECOffset:wrapRRCOffset]))
	if len(plaintext) < HdrLen+ec {
		clear(plaintext)
		return nil, errors.New("invalid RFC 4121 wrap extra count")
	}
	var expectedHeader [HdrLen]byte
	copy(expectedHeader[:], header)
	expectedHeader[wrapRRCOffset], expectedHeader[wrapRRCOffset+1] = 0, 0
	if !hmac.Equal(plaintext[len(plaintext)-HdrLen:], expectedHeader[:]) {
		clear(plaintext)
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
	writeWrapHeader(header, flags, ec, rrc, sequence)
	return header
}

func writeWrapHeader(header []byte, flags byte, ec, rrc uint16, sequence uint64) {
	copy(header, wrapTokenID()[:])
	header[2], header[3] = flags, FillerByte
	binary.BigEndian.PutUint16(header[4:6], ec)
	binary.BigEndian.PutUint16(header[6:8], rrc)
	binary.BigEndian.PutUint64(header[8:16], sequence)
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
	if count == 0 {
		return
	}
	slices.Reverse(value[:count])
	slices.Reverse(value[count:])
	slices.Reverse(value)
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
