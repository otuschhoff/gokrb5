package gssapi

import (
	"crypto/aes"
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
	_ AppendMessageProtector   = (*SecurityContext)(nil)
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
	enctype         etype.EType
	sendSealKe      []byte
	sendSealKi      []byte
	recvSealKe      []byte
	recvSealKi      []byte
	sendSealKc      []byte
	recvSealKc      []byte
	sendSignKc      []byte
	recvSignKc      []byte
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
	result.enctype = etype
	result.initiator = initiator
	result.acceptorSubkey = acceptorSubkey
	result.sendSequence = sendSequence
	result.receiveSequence = receiveSequence
	result.baseSequence = receiveSequence
	if err := result.initDerivedKeys(); err != nil {
		result.key.Clear()
		return nil, err
	}
	for _, opt := range opts {
		if opt != nil {
			opt(result)
		}
	}
	return result, nil
}

func (context *SecurityContext) initDerivedKeys() error {
	var err error
	targets := []struct {
		dst    *[]byte
		usage  uint32
		marker byte
	}{
		{&context.sendSealKe, context.sendSealUsage(), encryptionKeyMarker},
		{&context.sendSealKi, context.sendSealUsage(), integrityKeyMarker},
		{&context.recvSealKe, context.receiveSealUsage(), encryptionKeyMarker},
		{&context.recvSealKi, context.receiveSealUsage(), integrityKeyMarker},
		{&context.sendSealKc, context.sendSealUsage(), checksumKeyMarker},
		{&context.recvSealKc, context.receiveSealUsage(), checksumKeyMarker},
		{&context.sendSignKc, context.sendSignUsage(), checksumKeyMarker},
		{&context.recvSignKc, context.receiveSignUsage(), checksumKeyMarker},
	}
	for _, t := range targets {
		if *t.dst, err = deriveUsageKey(context.enctype, context.key.KeyValue, t.usage, t.marker); err != nil {
			context.clearDerivedKeys()
			return err
		}
	}
	return nil
}

func (context *SecurityContext) clearDerivedKeys() {
	for _, slot := range []*[]byte{
		&context.sendSealKe, &context.sendSealKi,
		&context.recvSealKe, &context.recvSealKi,
		&context.sendSealKc, &context.recvSealKc,
		&context.sendSignKc, &context.recvSignKc,
	} {
		clear(*slot)
		*slot = nil
	}
}

func deriveUsageKey(enctype etype.EType, key []byte, usage uint32, marker byte) ([]byte, error) {
	var usageBuf [keyUsageByteSize + 1]byte
	fillKeyUsageBytes(&usageBuf, usage, marker)
	derived, err := enctype.DeriveKey(key, usageBuf[:])
	if err != nil {
		return nil, fmt.Errorf("derive RFC 4121 key for usage %d: %w", usage, err)
	}
	return derived, nil
}

func (context *SecurityContext) sealMessage(enctype etype.EType, plaintext []byte) ([]byte, error) {
	if !context.cachedKeyMatches(enctype, context.sendSealKe) || len(context.sendSealKi) == 0 {
		_, ciphertext, err := enctype.EncryptMessage(context.key.KeyValue, plaintext, context.sendSealUsage())
		if err != nil {
			return nil, fmt.Errorf("encrypt RFC 4121 message: %w", err)
		}
		return ciphertext, nil
	}
	confounderSize := enctype.GetConfounderByteSize()
	plainBytes := make([]byte, confounderSize+len(plaintext))
	defer clear(plainBytes)
	if _, err := rand.Read(plainBytes[:confounderSize]); err != nil {
		return nil, fmt.Errorf("generate random confounder: %w", err)
	}
	copy(plainBytes[confounderSize:], plaintext)

	_, encrypted, err := enctype.EncryptData(context.sendSealKe, plainBytes)
	if err != nil {
		return nil, fmt.Errorf("encrypt RFC 4121 data: %w", err)
	}
	hmacLen := enctype.GetHMACBitLength() / bitsPerByte
	out := slices.Grow(encrypted, hmacLen)
	if isRFC8009EType(enctype.GetETypeID()) {
		var ivz [aes.BlockSize]byte
		return computeTruncatedHMAC(enctype, context.sendSealKi, ivz[:confounderSize], encrypted, out), nil
	}
	return computeTruncatedHMAC(enctype, context.sendSealKi, plainBytes, nil, out), nil
}

func (context *SecurityContext) unsealMessage(enctype etype.EType, body []byte) ([]byte, error) {
	if !context.cachedKeyMatches(enctype, context.recvSealKe) || len(context.recvSealKi) == 0 {
		pt, err := crypto.DecryptMessage(body, context.key, context.receiveSealUsage())
		if err != nil {
			return nil, fmt.Errorf("decrypt RFC 4121 message: %w", err)
		}
		return pt, nil
	}
	hmacLen := enctype.GetHMACBitLength() / bitsPerByte
	confounderSize := enctype.GetConfounderByteSize()
	if hmacLen <= 0 || len(body) < hmacLen+confounderSize {
		return nil, errors.New("ciphertext is too short")
	}
	ct := body[:len(body)-hmacLen]
	tag := body[len(body)-hmacLen:]

	if isRFC8009EType(enctype.GetETypeID()) {
		var ivz [aes.BlockSize]byte
		var expectedBuf [maxMACDigestSize]byte
		expected := computeTruncatedHMAC(enctype, context.recvSealKi, ivz[:confounderSize], ct, expectedBuf[:0])
		if !hmac.Equal(tag, expected) {
			return nil, errors.New("integrity checksum incorrect")
		}
		pt, err := enctype.DecryptData(context.recvSealKe, ct)
		if err != nil {
			return nil, fmt.Errorf("decrypt RFC 4121 data: %w", err)
		}
		clear(pt[:confounderSize])
		return pt[confounderSize:], nil
	}

	pt, err := enctype.DecryptData(context.recvSealKe, ct)
	if err != nil {
		return nil, fmt.Errorf("decrypt RFC 4121 data: %w", err)
	}
	var expectedBuf [maxMACDigestSize]byte
	expected := computeTruncatedHMAC(enctype, context.recvSealKi, pt, nil, expectedBuf[:0])
	if !hmac.Equal(tag, expected) {
		clear(pt)
		return nil, errors.New("integrity checksum incorrect")
	}
	clear(pt[:confounderSize])
	return pt[confounderSize:], nil
}

func computeTruncatedHMAC(enctype etype.EType, derivedKey, part1, part2 []byte, dst []byte) []byte {
	mac := hmac.New(enctype.GetHashFunc(), derivedKey)
	mac.Write(part1)
	mac.Write(part2)
	var sumBuf [maxMACDigestSize]byte
	sum := mac.Sum(sumBuf[:0])
	hmacLen := enctype.GetHMACBitLength() / bitsPerByte
	return append(dst, sum[:hmacLen]...)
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
	context.clearDerivedKeys()
	return nil
}

const (
	aes256KeyByteSize   = 32
	bitsPerByte         = 8
	wrapExEC            = 16
	keyUsageByteSize    = 4
	checksumKeyMarker   = 0x99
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
	if context.enctype != nil && context.enctype.GetETypeID() == context.key.KeyType {
		return context.enctype, nil
	}
	enctype, err := crypto.GetEtype(context.key.KeyType)
	if err != nil {
		return nil, fmt.Errorf("select RFC 4121 %s enctype: %w", op, err)
	}
	return enctype, nil
}

// cachedKeyMatches reports whether the pre-derived checksum key can be reused
// for the current session key. It validates context.key.KeyValue's length
// (rather than derived's length, which is 24 bytes for AES256-SHA384) so
// callers/tests mutating context.key.KeyValue fall back to live derivation.
func (context *SecurityContext) cachedKeyMatches(enctype etype.EType, derived []byte) bool {
	if len(derived) == 0 {
		return false
	}
	expected := enctype.GetKeyByteSize()
	if enctype.GetETypeID() == etypeid.AES256_CTS_HMAC_SHA384_192 {
		expected = aes256KeyByteSize
	}
	return len(context.key.KeyValue) == expected
}

// Wrap protects a message with integrity and optional confidentiality.
func (context *SecurityContext) Wrap(message []byte, confidential bool) ([]byte, error) {
	return context.AppendWrap(nil, message, confidential)
}

// AppendWrap appends an RFC 4121 wrap token protecting message to dst and
// returns the extended slice.
func (context *SecurityContext) AppendWrap(dst, message []byte, confidential bool) ([]byte, error) {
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
		var header [HdrLen]byte
		writeWrapHeader(header[:], flags, 0, 0, context.sendSequence)
		plaintext := make([]byte, len(message)+HdrLen)
		defer clear(plaintext)
		copy(plaintext, message)
		copy(plaintext[len(message):], header[:])
		ciphertext, cerr := context.sealMessage(enctype, plaintext)
		if cerr != nil {
			return nil, fmt.Errorf("encrypt RFC 4121 wrap token: %w", cerr)
		}
		context.sendSequence++
		out := slices.Grow(dst, HdrLen+len(ciphertext))
		out = append(out, header[:]...)
		out = append(out, ciphertext...)
		return out, nil
	}

	hmacLen := enctype.GetHMACBitLength() / bitsPerByte
	checksumLength, err := gssUint16Length("checksum", hmacLen)
	if err != nil {
		return nil, err
	}
	var zeroHeader [HdrLen]byte
	writeWrapHeader(zeroHeader[:], flags, 0, 0, context.sendSequence)
	var header [HdrLen]byte
	writeWrapHeader(header[:], flags, checksumLength, 0, context.sendSequence)
	if !context.cachedKeyMatches(enctype, context.sendSealKc) {
		checksumInput := make([]byte, len(message)+HdrLen)
		defer clear(checksumInput)
		copy(checksumInput, message)
		copy(checksumInput[len(message):], zeroHeader[:])
		checksum, cerr := enctype.GetChecksumHash(context.key.KeyValue, checksumInput, context.sendSealUsage())
		if cerr != nil {
			return nil, fmt.Errorf("compute RFC 4121 wrap checksum: %w", cerr)
		}
		out := slices.Grow(dst, HdrLen+len(message)+len(checksum))
		out = append(out, header[:]...)
		out = append(out, message...)
		out = append(out, checksum...)
		context.sendSequence++
		return out, nil
	}
	out := slices.Grow(dst, HdrLen+len(message)+hmacLen)
	out = append(out, header[:]...)
	out = append(out, message...)
	out = computeTruncatedHMAC(enctype, context.sendSealKc, message, zeroHeader[:], out)
	context.sendSequence++
	return out, nil
}

// Unwrap verifies and optionally decrypts a peer RFC 4121 wrap token.
func (context *SecurityContext) Unwrap(token []byte) ([]byte, bool, error) {
	return context.AppendUnwrap(nil, token)
}

// AppendUnwrap verifies and optionally decrypts a peer RFC 4121 wrap token,
// appending the plaintext to dst and returning the extended slice.
func (context *SecurityContext) AppendUnwrap(dst, token []byte) ([]byte, bool, error) {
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
	out := slices.Grow(dst, len(message))
	out = append(out, message...)
	return out, confidential, nil
}

// GetMIC returns an RFC 4121 MIC token for message.
func (context *SecurityContext) GetMIC(message []byte) ([]byte, error) {
	if context == nil {
		return nil, errors.New("RFC 4121 security context is nil")
	}
	context.mu.Lock()
	defer context.mu.Unlock()
	enctype, err := context.activeEtype("MIC")
	if err != nil {
		return nil, err
	}
	token := MICToken{
		Flags: context.senderFlags(false), SndSeqNum: context.sendSequence,
	}
	if !context.cachedKeyMatches(enctype, context.sendSignKc) {
		token.Payload = message
		if err := token.SetChecksum(context.key, context.sendSignUsage()); err != nil {
			return nil, err
		}
		encoded, err := token.Marshal()
		if err == nil {
			context.sendSequence++
		}
		return encoded, err
	}
	hmacLen := enctype.GetHMACBitLength() / bitsPerByte
	out := make([]byte, micHdrLen, micHdrLen+hmacLen)
	token.writeHeader(out[:micHdrLen])
	out = computeTruncatedHMAC(enctype, context.sendSignKc, message, out[:micHdrLen], out)
	context.sendSequence++
	return out, nil
}

// VerifyMIC verifies an RFC 4121 MIC token and its sequence number.
func (context *SecurityContext) VerifyMIC(message, encoded []byte) error {
	if context == nil {
		return errors.New("RFC 4121 security context is nil")
	}
	context.mu.Lock()
	defer context.mu.Unlock()
	enctype, err := context.activeEtype("MIC")
	if err != nil {
		return err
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
	var hdr [micHdrLen]byte
	token.writeHeader(hdr[:])
	var expectedBuf [maxMACDigestSize]byte
	expected := computeTruncatedHMAC(enctype, context.recvSignKc, message, hdr[:], expectedBuf[:0])
	if !hmac.Equal(token.Checksum, expected) {
		return errors.New("invalid RFC 4121 MIC: checksum mismatch")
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
	enctype := context.enctype
	if enctype == nil {
		var err error
		enctype, err = crypto.GetEtype(context.key.KeyType)
		if err != nil {
			return 0, 0, false
		}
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

func (context *SecurityContext) validateWrapHeader(header []byte) error {
	if string(header[:wrapFlagsOffset]) != wrapTokenID || header[wrapFillerOffset] != FillerByte {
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
	plaintext, err := context.unsealMessage(enctype, body)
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
	ec := int(binary.BigEndian.Uint16(header[wrapECOffset:wrapRRCOffset]))
	if ec <= 0 || ec > len(body) || ec != enctype.GetHMACBitLength()/bitsPerByte {
		return nil, errors.New("invalid RFC 4121 integrity wrap lengths")
	}
	message, checksum := body[:len(body)-ec], body[len(body)-ec:]
	var zeroHeader [HdrLen]byte
	copy(zeroHeader[:], header)
	clear(zeroHeader[wrapECOffset:wrapSeqOffset])
	var expected []byte
	if !context.cachedKeyMatches(enctype, context.recvSealKc) {
		checksumInput := make([]byte, len(message)+HdrLen)
		defer clear(checksumInput)
		copy(checksumInput, message)
		copy(checksumInput[len(message):], zeroHeader[:])
		var err error
		expected, err = enctype.GetChecksumHash(context.key.KeyValue, checksumInput, context.receiveSealUsage())
		if err != nil {
			return nil, fmt.Errorf("compute RFC 4121 wrap checksum: %w", err)
		}
	} else {
		var expectedBuf [maxMACDigestSize]byte
		expected = computeTruncatedHMAC(enctype, context.recvSealKc, message, zeroHeader[:], expectedBuf[:0])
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
	copy(header, wrapTokenID)
	header[wrapFlagsOffset], header[wrapFillerOffset] = flags, FillerByte
	binary.BigEndian.PutUint16(header[wrapECOffset:wrapRRCOffset], ec)
	binary.BigEndian.PutUint16(header[wrapRRCOffset:wrapSeqOffset], rrc)
	binary.BigEndian.PutUint64(header[wrapSeqOffset:HdrLen], sequence)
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
