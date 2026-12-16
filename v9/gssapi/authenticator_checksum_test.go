package gssapi

import (
	"crypto/md5" // #nosec G501 -- independent check of the RFC 4121 channel-binding field.
	"encoding/binary"
	"encoding/hex"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestGSSWireLengthBounds(t *testing.T) {
	if _, err := gssUint16Length("test", -1); err == nil {
		t.Fatal("negative uint16 length accepted")
	}
	if _, err := gssUint16Length("test", 1<<16); err == nil {
		t.Fatal("uint16 overflow accepted")
	}
	if _, err := gssUint32Length("test", -1); err == nil {
		t.Fatal("negative uint32 length accepted")
	}
}

func TestChannelBindingsMD5Hash(t *testing.T) {
	bindings := ChannelBindings{
		InitiatorAddress: ChannelBindingAddress{AddressType: 2, Address: []byte{127, 0, 0, 1}},
		AcceptorAddress:  ChannelBindingAddress{AddressType: 2, Address: []byte{127, 0, 0, 2}},
		ApplicationData:  []byte("tls-server-end-point:test"),
	}
	got, err := bindings.MD5Hash()
	if err != nil {
		t.Fatal(err)
	}
	want, err := hex.DecodeString("ea865cf8a6583ce11690cc9d416760ca")
	if err != nil {
		t.Fatal(err)
	}
	assert.Equal(t, want, got[:])
	assert.Len(t, got, md5.Size)
}

func TestAuthenticatorChecksumRoundTrip(t *testing.T) {
	var bindings ChannelBindings
	bindings.ApplicationData = []byte("binding")
	want, err := NewAuthenticatorChecksum(&bindings, ContextFlagDeleg, ContextFlagMutual, ContextFlagInteg)
	if err != nil {
		t.Fatal(err)
	}
	want.DelegationOption = 1
	want.Deleg = []byte{1, 2, 3, 4}
	want.Exts = []AuthenticatorChecksumExtension{{Type: 7, Data: []byte("ext")}}
	b, err := want.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	var got AuthenticatorChecksum
	if err := got.Unmarshal(b); err != nil {
		t.Fatal(err)
	}
	assert.Equal(t, want, got)
}

func TestAuthenticatorChecksumRejectsTruncation(t *testing.T) {
	checksum, err := NewAuthenticatorChecksum(nil, ContextFlagDeleg)
	if err != nil {
		t.Fatal(err)
	}
	b, err := checksum.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	assert.Error(t, new(AuthenticatorChecksum).Unmarshal(b[:len(b)-1]))
	assert.Error(t, new(AuthenticatorChecksum).Unmarshal(make([]byte, 23)))
}

func TestAuthenticatorChecksumRejectsInvalidValues(t *testing.T) {
	var oversizedDelegation AuthenticatorChecksum
	oversizedDelegation.Flags = ContextFlagDeleg
	oversizedDelegation.Deleg = make([]byte, 1<<16)
	_, err := oversizedDelegation.Marshal()
	assert.Error(t, err)

	var unflaggedDelegation AuthenticatorChecksum
	unflaggedDelegation.Deleg = []byte{1}
	_, err = unflaggedDelegation.Marshal()
	assert.Error(t, err)

	badBindingLength := make([]byte, 24)
	binary.LittleEndian.PutUint32(badBindingLength[:4], 15)
	assert.Error(t, new(AuthenticatorChecksum).Unmarshal(badBindingLength))

	truncatedDeleg := make([]byte, 28)
	binary.LittleEndian.PutUint32(truncatedDeleg[:4], authenticatorChecksumBindingLength)
	binary.LittleEndian.PutUint32(truncatedDeleg[20:24], ContextFlagDeleg)
	binary.LittleEndian.PutUint16(truncatedDeleg[26:28], 1)
	assert.Error(t, new(AuthenticatorChecksum).Unmarshal(truncatedDeleg))

	truncatedExtensionHeader := make([]byte, 25)
	binary.LittleEndian.PutUint32(truncatedExtensionHeader[:4], authenticatorChecksumBindingLength)
	assert.Error(t, new(AuthenticatorChecksum).Unmarshal(truncatedExtensionHeader))

	truncatedExtensionData := make([]byte, 32)
	binary.LittleEndian.PutUint32(truncatedExtensionData[:4], authenticatorChecksumBindingLength)
	binary.LittleEndian.PutUint32(truncatedExtensionData[28:32], 1)
	assert.Error(t, new(AuthenticatorChecksum).Unmarshal(truncatedExtensionData))
}
