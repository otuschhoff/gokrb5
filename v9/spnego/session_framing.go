package spnego

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"mime"
	"strconv"
	"strings"

	"github.com/otuschhoff/gokrb5/v9/gssapi"
)

const (
	// SessionEncryptedProtocol is the MIME protocol parameter defined by
	// MS-WSMV §2.2.9.1 for HTTP SPNEGO session encryption.
	SessionEncryptedProtocol = "application/HTTP-SPNEGO-session-encrypted"

	defaultEncryptedBoundary = "Encrypted Boundary"
	maxBoundaryLength        = 70
	headerLengthPrefixBytes  = 4
	maxFramingOverheadBytes  = 4096
	estimatedMIMEHeaderBytes = 256
	maxAllowedPlaintextSize  = math.MaxInt - maxFramingOverheadBytes - 1024
)

// SessionMessageFramer seals and opens HTTP messages using the
// multipart/encrypted (application/HTTP-SPNEGO-session-encrypted) framing
// defined in MS-WSMV §2.2.9.1 over any [gssapi.SplitMessageProtector].
type SessionMessageFramer struct {
	protector           gssapi.SplitMessageProtector
	originalContentType string
	expectedMediaType   string
	maxPlaintextSize    int
	boundary            string
	contentType         string
}

// NewSessionMessageFramer creates a framer bound to protector, the expected
// originalContentType (for example "application/soap+xml;charset=UTF-8"), and
// a positive maxPlaintextSize limit in bytes.
func NewSessionMessageFramer(
	protector gssapi.SplitMessageProtector,
	originalContentType string,
	maxPlaintextSize int,
) (*SessionMessageFramer, error) {
	if protector == nil {
		return nil, errors.New("split message protector is nil")
	}
	mediaType, _, err := mime.ParseMediaType(originalContentType)
	if err != nil {
		return nil, fmt.Errorf("parse original content type %q: %w", originalContentType, err)
	}
	if maxPlaintextSize <= 0 || maxPlaintextSize > maxAllowedPlaintextSize {
		return nil, fmt.Errorf("max plaintext size %d is out of allowed range", maxPlaintextSize)
	}
	return &SessionMessageFramer{
		protector:           protector,
		originalContentType: strings.TrimSpace(originalContentType),
		expectedMediaType:   strings.ToLower(mediaType),
		maxPlaintextSize:    maxPlaintextSize,
		boundary:            defaultEncryptedBoundary,
		contentType: fmt.Sprintf(
			`multipart/encrypted;protocol=%q;boundary=%q`,
			SessionEncryptedProtocol,
			defaultEncryptedBoundary,
		),
	}, nil
}

// SealHTTPMessage is a convenience wrapper around [NewSessionMessageFramer]
// and [SessionMessageFramer.Seal].
func SealHTTPMessage(
	protector gssapi.SplitMessageProtector,
	originalContentType string,
	maxPlaintextSize int,
	plaintext []byte,
) (string, []byte, error) {
	framer, err := NewSessionMessageFramer(protector, originalContentType, maxPlaintextSize)
	if err != nil {
		return "", nil, err
	}
	return framer.Seal(plaintext)
}

// OpenHTTPMessage is a convenience wrapper around [NewSessionMessageFramer]
// and [SessionMessageFramer.Open].
func OpenHTTPMessage(
	protector gssapi.SplitMessageProtector,
	expectedContentType string,
	maxPlaintextSize int,
	contentType string,
	body []byte,
) ([]byte, error) {
	framer, err := NewSessionMessageFramer(protector, expectedContentType, maxPlaintextSize)
	if err != nil {
		return nil, err
	}
	return framer.Open(contentType, body)
}

// Seal encrypts plaintext with the framer's [gssapi.SplitMessageProtector] and
// encodes the resulting multipart/encrypted HTTP Content-Type and body.
func (f *SessionMessageFramer) Seal(plaintext []byte) (string, []byte, error) {
	if f == nil || f.protector == nil {
		return "", nil, errors.New("session message framer is nil")
	}
	if len(plaintext) > f.maxPlaintextSize {
		return "", nil, fmt.Errorf(
			"plaintext length %d exceeds maximum %d", len(plaintext), f.maxPlaintextSize,
		)
	}
	header, payload, err := f.protector.WrapSplit(plaintext, true)
	if err != nil {
		return "", nil, fmt.Errorf("wrap HTTP session message: %w", err)
	}
	if overhead := f.protector.WrapOverhead(); overhead > 0 && len(header) != overhead {
		return "", nil, fmt.Errorf("unexpected wrap header length %d, want %d", len(header), overhead)
	}
	if len(header) > math.MaxUint32 {
		return "", nil, fmt.Errorf("wrap header length %d exceeds uint32", len(header))
	}

	var buf bytes.Buffer
	buf.Grow(len(header) + len(payload) + estimatedMIMEHeaderBytes)
	buf.WriteString("--")
	buf.WriteString(f.boundary)
	buf.WriteString("\r\nContent-Type: ")
	buf.WriteString(SessionEncryptedProtocol)
	buf.WriteString("\r\nOriginalContent: type=")
	buf.WriteString(f.originalContentType)
	buf.WriteString(";Length=")
	var lenBuf [20]byte
	buf.Write(strconv.AppendInt(lenBuf[:0], int64(len(plaintext)), 10))
	buf.WriteString("\r\n--")
	buf.WriteString(f.boundary)
	buf.WriteString("\r\nContent-Type: application/octet-stream\r\n")
	var hdrLenPrefix [headerLengthPrefixBytes]byte
	// #nosec G115 -- len(header) is bounds-checked against math.MaxUint32 above.
	binary.LittleEndian.PutUint32(hdrLenPrefix[:], uint32(len(header)))
	buf.Write(hdrLenPrefix[:])
	buf.Write(header)
	buf.Write(payload)
	buf.WriteString("--")
	buf.WriteString(f.boundary)
	buf.WriteString("--\r\n")

	return f.contentType, buf.Bytes(), nil
}

// Open validates the multipart/encrypted HTTP Content-Type and body, decrypts
// the split GSS-Wrap token, and verifies that the decrypted payload is
// confidential and matches the declared OriginalContent length.
func (f *SessionMessageFramer) Open(contentType string, body []byte) ([]byte, error) {
	if f == nil || f.protector == nil {
		return nil, errors.New("session message framer is nil")
	}
	boundary, err := parseEncryptedContentType(contentType)
	if err != nil {
		return nil, err
	}
	maxBody := f.maxPlaintextSize + f.protector.WrapOverhead() + maxFramingOverheadBytes
	if len(body) > maxBody {
		return nil, fmt.Errorf("encrypted HTTP body length %d exceeds maximum %d", len(body), maxBody)
	}

	metaPart, octetPart, err := splitEncryptedMultipartBody(body, boundary)
	if err != nil {
		return nil, err
	}
	declaredLen, err := f.parseMetadataPart(metaPart)
	if err != nil {
		return nil, err
	}
	header, payload, err := parseOctetStreamPart(octetPart)
	if err != nil {
		return nil, err
	}
	if len(payload) != declaredLen {
		return nil, fmt.Errorf(
			"encrypted HTTP session payload length %d does not match declared length %d",
			len(payload), declaredLen,
		)
	}

	plaintext, confidential, err := f.protector.UnwrapSplit(header, payload)
	if err != nil {
		return nil, fmt.Errorf("unwrap HTTP session message: %w", err)
	}
	if !confidential {
		return nil, errors.New("HTTP session message was not confidentially sealed")
	}
	if len(plaintext) != declaredLen {
		return nil, fmt.Errorf(
			"decrypted HTTP session message length %d does not match declared length %d",
			len(plaintext), declaredLen,
		)
	}
	return plaintext, nil
}

func parseEncryptedContentType(contentType string) (string, error) {
	mediaType, params, err := mime.ParseMediaType(contentType)
	if err != nil {
		return "", fmt.Errorf("parse multipart/encrypted content type: %w", err)
	}
	if !strings.EqualFold(mediaType, "multipart/encrypted") {
		return "", fmt.Errorf("unexpected content type %q, want multipart/encrypted", mediaType)
	}
	if !strings.EqualFold(params["protocol"], SessionEncryptedProtocol) {
		return "", fmt.Errorf("unexpected encryption protocol %q", params["protocol"])
	}
	boundary := params["boundary"]
	if !isValidMIMEBoundary(boundary) {
		return "", fmt.Errorf("invalid multipart boundary %q", boundary)
	}
	return boundary, nil
}

func isValidMIMEBoundary(boundary string) bool {
	if len(boundary) == 0 || len(boundary) > maxBoundaryLength {
		return false
	}
	if boundary[len(boundary)-1] == ' ' {
		return false
	}
	for i := range len(boundary) {
		c := boundary[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') {
			continue
		}
		if strings.IndexByte(`'()+_,-./:=? `, c) < 0 {
			return false
		}
	}
	return true
}

func splitEncryptedMultipartBody(body []byte, boundary string) ([]byte, []byte, error) {
	delim := []byte("--" + boundary)
	closeDelim := []byte("--" + boundary + "--")

	rest, ok := bytes.CutPrefix(body, delim)
	if !ok {
		return nil, nil, errors.New("encrypted body does not start with opening boundary")
	}
	rest, ok = trimLeadingCRLF(rest)
	if !ok {
		return nil, nil, errors.New("missing line break after opening boundary")
	}

	idx := bytes.Index(rest, delim)
	if idx < 0 {
		return nil, nil, errors.New("missing second boundary in multipart/encrypted body")
	}
	metaPart := rest[:idx]
	afterSecond := rest[idx+len(delim):]
	if bytes.HasPrefix(afterSecond, []byte("--")) {
		return nil, nil, errors.New("unexpected closing boundary before encrypted payload part")
	}
	afterSecond, ok = trimLeadingCRLF(afterSecond)
	if !ok {
		return nil, nil, errors.New("missing line break after second boundary")
	}

	closeIdx := bytes.LastIndex(afterSecond, closeDelim)
	if closeIdx < 0 {
		return nil, nil, errors.New("missing closing boundary in multipart/encrypted body")
	}
	octetPart := afterSecond[:closeIdx]
	trailing := bytes.TrimSpace(afterSecond[closeIdx+len(closeDelim):])
	if len(trailing) != 0 {
		return nil, nil, errors.New("unexpected trailing data after closing boundary")
	}
	return metaPart, octetPart, nil
}

func trimLeadingCRLF(b []byte) ([]byte, bool) {
	if rest, ok := bytes.CutPrefix(b, []byte("\r\n")); ok {
		return rest, true
	}
	if rest, ok := bytes.CutPrefix(b, []byte("\n")); ok {
		return rest, true
	}
	return nil, false
}

func (f *SessionMessageFramer) parseMetadataPart(metaPart []byte) (int, error) {
	var state metadataParseState
	for rawLine := range strings.SplitSeq(string(metaPart), "\n") {
		line := strings.TrimSpace(strings.TrimSuffix(rawLine, "\r"))
		if line == "" {
			continue
		}
		if err := f.parseMetadataHeaderLine(line, &state); err != nil {
			return 0, err
		}
	}
	if !state.seenContentType {
		return 0, errors.New("missing Content-Type in multipart/encrypted metadata part")
	}
	if !state.seenOriginal {
		return 0, errors.New("missing OriginalContent in multipart/encrypted metadata part")
	}
	return state.declaredLen, nil
}

type metadataParseState struct {
	seenContentType bool
	seenOriginal    bool
	declaredLen     int
}

func (f *SessionMessageFramer) parseMetadataHeaderLine(line string, state *metadataParseState) error {
	name, val, ok := strings.Cut(line, ":")
	if !ok {
		return fmt.Errorf("malformed metadata header line %q", line)
	}
	val = strings.TrimSpace(val)
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "content-type":
		mediaType, _, err := mime.ParseMediaType(val)
		if err != nil || !strings.EqualFold(mediaType, SessionEncryptedProtocol) {
			return fmt.Errorf("invalid metadata Content-Type %q", val)
		}
		state.seenContentType = true
	case "originalcontent":
		length, err := f.parseOriginalContent(val)
		if err != nil {
			return err
		}
		state.declaredLen = length
		state.seenOriginal = true
	}
	return nil
}

func (f *SessionMessageFramer) parseOriginalContent(val string) (int, error) {
	var typeVal string
	var lengthStr string
	var hasLength bool

	for part := range strings.SplitSeq(val, ";") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		k, v, ok := strings.Cut(part, "=")
		if !ok {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(k)) {
		case "type":
			typeVal = strings.TrimSpace(v)
		case "length":
			lengthStr = strings.TrimSpace(v)
			hasLength = true
		}
	}
	if typeVal == "" {
		return 0, errors.New("OriginalContent is missing type parameter")
	}
	mediaType, _, err := mime.ParseMediaType(typeVal)
	if err != nil || !strings.EqualFold(mediaType, f.expectedMediaType) {
		return 0, fmt.Errorf("OriginalContent type %q does not match expected %q", typeVal, f.expectedMediaType)
	}
	if !hasLength {
		return 0, errors.New("OriginalContent is missing Length parameter")
	}
	length, err := strconv.Atoi(lengthStr)
	if err != nil || length < 0 || length > f.maxPlaintextSize {
		return 0, fmt.Errorf("invalid OriginalContent Length %q (max %d)", lengthStr, f.maxPlaintextSize)
	}
	return length, nil
}

func parseOctetStreamPart(part []byte) ([]byte, []byte, error) {
	lineEnd := bytes.IndexByte(part, '\n')
	if lineEnd < 0 {
		return nil, nil, errors.New("missing Content-Type header in encrypted payload part")
	}
	headerLine := strings.TrimSpace(strings.TrimSuffix(string(part[:lineEnd]), "\r"))
	name, val, ok := strings.Cut(headerLine, ":")
	if !ok || !strings.EqualFold(strings.TrimSpace(name), "content-type") {
		return nil, nil, fmt.Errorf("invalid encrypted payload part header %q", headerLine)
	}
	mediaType, _, err := mime.ParseMediaType(strings.TrimSpace(val))
	if err != nil || !strings.EqualFold(mediaType, "application/octet-stream") {
		return nil, nil, fmt.Errorf("unexpected encrypted payload Content-Type %q", val)
	}

	raw := part[lineEnd+1:]
	// Accept an optional blank line between MIME headers and binary payload.
	if rest, hasBlank := trimLeadingCRLF(raw); hasBlank {
		raw = rest
	}
	if len(raw) < headerLengthPrefixBytes {
		return nil, nil, errors.New("encrypted payload part is shorter than 4-byte header length prefix")
	}
	hdrLen := int(binary.LittleEndian.Uint32(raw[:headerLengthPrefixBytes]))
	if hdrLen <= 0 || headerLengthPrefixBytes+hdrLen > len(raw) {
		return nil, nil, fmt.Errorf("invalid encrypted payload header length %d for %d-byte part", hdrLen, len(raw))
	}
	header := raw[headerLengthPrefixBytes : headerLengthPrefixBytes+hdrLen]
	payload := raw[headerLengthPrefixBytes+hdrLen:]
	return header, payload, nil
}
