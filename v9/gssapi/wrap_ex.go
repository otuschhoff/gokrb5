package gssapi

import (
	"crypto/hmac"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"

	"github.com/otuschhoff/gokrb5/v9/crypto/etype"
	"github.com/otuschhoff/gokrb5/v9/iana/etypeid"
)

// WrapExSize returns the exact detached trailer byte length produced by WrapEx
// for this context's encryption type, or 0 if the context is nil.
func (context *SecurityContext) WrapExSize() int {
	confounderLen, hmacLen, ok := context.wrapDimensions()
	if !ok {
		return 0
	}
	return HdrLen + confounderLen + wrapExEC + HdrLen + hmacLen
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
	ciphertext, err := context.encryptWrapExPlaintext(enctype, usage, cipherPlaintext)
	if err != nil {
		return nil, err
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

func (context *SecurityContext) encryptWrapExPlaintext(
	enctype etype.EType, usage uint32, plain []byte,
) ([]byte, error) {
	ke, ownedKe, err := context.resolveWrapExKey(
		enctype, context.sendSealKe, usage, encryptionKeyMarker, "WrapEx encryption",
	)
	if err != nil {
		return nil, err
	}
	if ownedKe {
		defer clear(ke)
	}

	_, ciphertext, err := enctype.EncryptData(ke, plain)
	if err != nil {
		return nil, fmt.Errorf("encrypt RFC 4121 WrapEx buffers: %w", err)
	}
	if len(ciphertext) != len(plain) {
		return nil, fmt.Errorf("unexpected RFC 4121 WrapEx ciphertext length %d, want %d", len(ciphertext), len(plain))
	}
	return ciphertext, nil
}

func (context *SecurityContext) decryptWrapExCiphertext(
	enctype etype.EType, usage uint32, ciphertext []byte,
) ([]byte, error) {
	ke, ownedKe, err := context.resolveWrapExKey(
		enctype, context.recvSealKe, usage, encryptionKeyMarker, "UnwrapEx decryption",
	)
	if err != nil {
		return nil, err
	}
	if ownedKe {
		defer clear(ke)
	}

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

// maxWrapExSealedBytes bounds the total sealed IOV payload size in a single
// WrapEx/UnwrapEx call to prevent unbounded memory allocation.
const maxWrapExSealedBytes = 64 << 20

func validateIOVBuffers(buffers []IOVBuffer) (int, error) {
	var sealedLen int
	for _, buf := range buffers {
		switch buf.Type {
		case IOVBufferSignOnly:
		case IOVBufferData:
			if len(buf.Data) > maxWrapExSealedBytes-sealedLen {
				return 0, fmt.Errorf("RFC 4121 WrapEx sealed payload exceeds maximum %d bytes", maxWrapExSealedBytes)
			}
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

func (context *SecurityContext) cachedSealIntegrityKey(usage uint32) []byte {
	if usage == context.sendSealUsage() {
		return context.sendSealKi
	}
	if usage == context.receiveSealUsage() {
		return context.recvSealKi
	}
	return nil
}

func (context *SecurityContext) resolveWrapExKey(
	enctype etype.EType, cached []byte, usage uint32, marker byte, label string,
) ([]byte, bool, error) {
	if context.cachedKeyMatches(enctype, cached) {
		return cached, false, nil
	}
	var usageBuf [keyUsageByteSize + 1]byte
	fillKeyUsageBytes(&usageBuf, usage, marker)
	derived, err := enctype.DeriveKey(context.key.KeyValue, usageBuf[:])
	if err != nil {
		return nil, false, fmt.Errorf("derive RFC 4121 %s key: %w", label, err)
	}
	return derived, true, nil
}

func (context *SecurityContext) computeWrapExMACRFC3962(
	enctype etype.EType,
	usage uint32,
	confounder []byte,
	buffers []IOVBuffer,
	plainSealed, ecFiller, encHeader []byte,
	dst *[maxMACDigestSize]byte,
) ([]byte, error) {
	ki, ownedKi, err := context.resolveWrapExKey(
		enctype, context.cachedSealIntegrityKey(usage), usage, integrityKeyMarker, "WrapEx integrity",
	)
	if err != nil {
		return nil, err
	}
	if ownedKi {
		defer clear(ki)
	}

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
	ki, ownedKi, err := context.resolveWrapExKey(
		enctype, context.cachedSealIntegrityKey(usage), usage, integrityKeyMarker, "WrapEx integrity",
	)
	if err != nil {
		return nil, err
	}
	if ownedKi {
		defer clear(ki)
	}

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
