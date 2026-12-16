package gssapi

import (
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/otuschhoff/gokrb5/v9/crypto/etype"
)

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
	defer clear(checksumInput)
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

	enctype, err := context.activeEtype("split unwrap")
	if err != nil {
		return nil, false, err
	}
	if len(header) < HdrLen {
		return nil, false, errors.New("RFC 4121 split wrap header is shorter than 16 bytes")
	}
	wireHeader := header[:HdrLen]
	if hdrErr := context.validateWrapHeader(wireHeader); hdrErr != nil {
		return nil, false, hdrErr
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
