package gssapi

import (
	"bytes"
	"crypto/hmac"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"

	"github.com/otuschhoff/gokrb5/v9/crypto"
	"github.com/otuschhoff/gokrb5/v9/iana/keyusage"
	"github.com/otuschhoff/gokrb5/v9/types"
)

// RFC 4121, section 4.2.6.2

const (
	// HdrLen is the length of the Wrap Token's header
	HdrLen = 16
	// FillerByte is a filler in the WrapToken structure
	FillerByte byte = 0xFF
)

// WrapToken represents a GSS API Wrap token, as defined in RFC 4121.
// It contains the header fields, the payload and the checksum, and provides
// the logic for converting to/from bytes plus computing and verifying checksums
type WrapToken struct {
	// const GSS Token ID: 0x0504
	Flags byte // contains three flags: acceptor, sealed, acceptor subkey
	// const Filler: 0xFF
	EC        uint16 // checksum length. big-endian
	RRC       uint16 // right rotation count. big-endian
	SndSeqNum uint64 // sender's sequence number. big-endian
	Payload   []byte // your data! :)
	CheckSum  []byte // authenticated checksum of { payload | header }
}

// NewInitiatorWrapToken builds and authenticates a token sent by the initiator.
// The flags, rotation count, and sequence number are initialized to zero.
func NewInitiatorWrapToken(payload []byte, key types.EncryptionKey) (*WrapToken, error) {
	encType, err := crypto.GetEtype(key.KeyType)
	if err != nil {
		return nil, fmt.Errorf("select initiator wrap enctype: %w", err)
	}

	checksumLength, err := gssUint16Length("wrap checksum", encType.GetHMACBitLength()/bitsPerByte)
	if err != nil {
		return nil, err
	}
	var token WrapToken
	token.EC = checksumLength
	token.Payload = payload
	if err := token.SetCheckSum(key, keyusage.GSSAPI_INITIATOR_SEAL); err != nil {
		return nil, err
	}
	return &token, nil
}

// Marshal the WrapToken into a byte slice.
// The payload should have been set and the checksum computed, otherwise an error is returned.
func (wt *WrapToken) Marshal() ([]byte, error) {
	return wt.AppendMarshal(nil)
}

// AppendMarshal appends the wire-encoded WrapToken to dst and returns the
// extended slice, allowing callers to reuse buffers on the per-message hot path.
func (wt *WrapToken) AppendMarshal(dst []byte) ([]byte, error) {
	sealed := wt.Flags&MICTokenFlagSealed != 0
	if !sealed && wt.CheckSum == nil {
		return nil, errors.New("checksum has not been set")
	}
	if !sealed && len(wt.CheckSum) != int(wt.EC) {
		return nil, errors.New("checksum length does not match EC")
	}
	if sealed && wt.CheckSum != nil {
		return nil, errors.New("sealed tokens do not have a separate checksum")
	}
	if wt.Payload == nil {
		return nil, errors.New("payload has not been set")
	}

	hdr := wrapHeader(wt.Flags, wt.EC, wt.RRC, wt.SndSeqNum)
	bodyLen := len(wt.Payload)
	if !sealed {
		bodyLen += len(wt.CheckSum)
	}
	out := slices.Grow(dst, len(hdr)+bodyLen)
	out = append(out, hdr...)
	bodyStart := len(out)
	out = append(out, wt.Payload...)
	if !sealed {
		out = append(out, wt.CheckSum...)
	}
	rotateRight(out[bodyStart:], int(wt.RRC))
	return out, nil
}

// SetCheckSum uses the passed encryption key and key usage to compute the checksum over the payload and
// the header, and sets the CheckSum field of this WrapToken.
// If the payload has not been set or the checksum has already been set, an error is returned.
func (wt *WrapToken) SetCheckSum(key types.EncryptionKey, keyUsage uint32) error {
	if wt.Flags&MICTokenFlagSealed != 0 {
		return errors.New("sealed tokens do not have a separate checksum")
	}
	if wt.Payload == nil {
		return errors.New("payload has not been set")
	}
	if wt.CheckSum != nil {
		return errors.New("checksum has already been computed")
	}
	chkSum, cErr := wt.computeCheckSum(key, keyUsage)
	if cErr != nil {
		return cErr
	}
	wt.CheckSum = chkSum
	return nil
}

// Verify computes the token's checksum with the provided key and usage,
// and compares it to the checksum present in the token.
// In case of any failure, (false, Err) is returned, with Err an explanatory error.
func (wt *WrapToken) Verify(key types.EncryptionKey, keyUsage uint32) (bool, error) {
	if wt.Flags&MICTokenFlagSealed != 0 {
		return false, errors.New("sealed tokens must be unwrapped to verify integrity")
	}
	computed, cErr := wt.computeCheckSum(key, keyUsage)
	if cErr != nil {
		return false, cErr
	}
	if !hmac.Equal(computed, wt.CheckSum) {
		return false, errors.New("checksum mismatch")
	}
	return true, nil
}

// Unmarshal bytes into the corresponding WrapToken.
// If expectFromAcceptor is true, we expect the token to have been emitted by the gss acceptor,
// and will check the according flag, returning an error if the token does not match the expectation.
func (wt *WrapToken) Unmarshal(b []byte, expectFromAcceptor bool) error {
	if len(b) < HdrLen {
		return errors.New("bytes shorter than header length")
	}
	if err := validateWrapTokenHeader(b[:HdrLen], expectFromAcceptor); err != nil {
		return err
	}
	flags := b[2]
	ec := binary.BigEndian.Uint16(b[4:6])
	rrc := binary.BigEndian.Uint16(b[6:8])
	body := append([]byte(nil), b[HdrLen:]...)
	rotateLeft(body, int(rrc))
	if flags&MICTokenFlagSealed == 0 && int(ec) > len(body) {
		return fmt.Errorf("inconsistent checksum length: %d bytes to parse, checksum length is %d", len(b), ec)
	}

	wt.Flags = flags
	wt.EC = ec
	wt.RRC = rrc
	wt.SndSeqNum = binary.BigEndian.Uint64(b[8:16])
	if flags&MICTokenFlagSealed != 0 {
		wt.Payload = body
		wt.CheckSum = nil
	} else {
		wt.Payload = body[:len(body)-int(ec)]
		wt.CheckSum = body[len(body)-int(ec):]
	}
	return nil
}

func validateWrapTokenHeader(b []byte, expectFromAcceptor bool) error {
	if !bytes.Equal(wrapTokenID()[:], b[0:2]) {
		return fmt.Errorf("wrong Token ID. Expected %s, was %s",
			hex.EncodeToString(wrapTokenID()[:]),
			hex.EncodeToString(b[0:2]))
	}
	isFromAcceptor := b[2]&MICTokenFlagSentByAcceptor != 0
	if isFromAcceptor && !expectFromAcceptor {
		return errors.New("unexpected acceptor flag is set: not expecting a token from the acceptor")
	}
	if !isFromAcceptor && expectFromAcceptor {
		return errors.New("expected acceptor flag is not set: expecting a token from the acceptor, not the initiator")
	}
	if b[3] != FillerByte {
		return fmt.Errorf("unexpected filler byte: expecting 0xFF, was %s ", hex.EncodeToString(b[3:4]))
	}
	return nil
}

// computeCheckSum computes the checksum without updating the token.
func (wt *WrapToken) computeCheckSum(key types.EncryptionKey, keyUsage uint32) ([]byte, error) {
	if wt.Payload == nil {
		return nil, errors.New("cannot compute checksum with uninitialized payload")
	}
	checksumMe := make([]byte, HdrLen+len(wt.Payload))
	copy(checksumMe, wt.Payload)
	copy(checksumMe[len(wt.Payload):], wrapHeader(wt.Flags, 0, 0, wt.SndSeqNum))

	encType, err := crypto.GetEtype(key.KeyType)
	if err != nil {
		return nil, fmt.Errorf("select wrap checksum enctype: %w", err)
	}
	checksum, err := encType.GetChecksumHash(key.KeyValue, checksumMe, keyUsage)
	if err != nil {
		return nil, fmt.Errorf("compute wrap token checksum: %w", err)
	}
	return checksum, nil
}

func wrapTokenID() *[2]byte {
	return &[2]byte{0x05, 0x04}
}
