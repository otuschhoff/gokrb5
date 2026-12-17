package messages

import (
	"bytes"
	"encoding/asn1"
	"fmt"
	"time"

	"github.com/otuschhoff/gokrb5/v9/crypto"
	"github.com/otuschhoff/gokrb5/v9/iana"
	"github.com/otuschhoff/gokrb5/v9/iana/asnapptag"
	"github.com/otuschhoff/gokrb5/v9/iana/keyusage"
	"github.com/otuschhoff/gokrb5/v9/iana/msgtype"
	"github.com/otuschhoff/gokrb5/v9/internal/asn1tools"
	"github.com/otuschhoff/gokrb5/v9/krberror"
	"github.com/otuschhoff/gokrb5/v9/types"
)

// KRBPriv implements RFC 4120 type: https://tools.ietf.org/html/rfc4120#section-5.7.1.
type KRBPriv struct {
	PVNO    int                 `asn1:"explicit,tag:0"`
	MsgType int                 `asn1:"explicit,tag:1"`
	EncPart types.EncryptedData `asn1:"explicit,tag:3"`
	// DecryptedEncPart is local state and is not required on the wire.
	DecryptedEncPart EncKrbPrivPart `asn1:"optional,omitempty"`
}

// EncKrbPrivPart is the encrypted part of KRB_PRIV.
type EncKrbPrivPart struct {
	UserData       []byte            `asn1:"explicit,tag:0"`
	Timestamp      time.Time         `asn1:"generalized,optional,explicit,tag:1"`
	Usec           int               `asn1:"optional,explicit,tag:2"`
	SequenceNumber int64             `asn1:"optional,explicit,tag:3"`
	SAddress       types.HostAddress `asn1:"explicit,tag:4"`
	RAddress       types.HostAddress `asn1:"optional,explicit,tag:5"`
}

// NewKRBPriv returns a new KRBPriv type.
func NewKRBPriv(part EncKrbPrivPart) KRBPriv {
	var encrypted types.EncryptedData
	return KRBPriv{
		PVNO:             iana.PVNO,
		MsgType:          msgtype.KRB_PRIV,
		EncPart:          encrypted,
		DecryptedEncPart: part,
	}
}

// Unmarshal bytes b into the KRBPriv struct.
func (k *KRBPriv) Unmarshal(b []byte) error {
	_, err := asn1.UnmarshalWithParams(b, k, "application,explicit,tag:21")
	if err != nil {
		return processUnmarshalReplyError(b, err)
	}
	expectedMsgType := msgtype.KRB_PRIV
	if k.MsgType != expectedMsgType {
		return krberror.Newf(
			krberror.ErrKRBMsg, "message ID does not indicate a KRB_PRIV. Expected: %v; Actual: %v",
			expectedMsgType, k.MsgType,
		)
	}
	return nil
}

// Unmarshal bytes b into the EncKrbPrivPart struct.
func (k *EncKrbPrivPart) Unmarshal(b []byte) error {
	_, err := asn1.UnmarshalWithParams(b, k, "application,explicit,tag:28")
	if err != nil {
		return krberror.Wrap(krberror.ErrEncoding, err, "KRB_PRIV unmarshal error")
	}
	return nil
}

// Marshal the KRBPriv.
func (k *KRBPriv) Marshal() ([]byte, error) {
	var decrypted EncKrbPrivPart
	tk := KRBPriv{
		PVNO:             k.PVNO,
		MsgType:          k.MsgType,
		EncPart:          k.EncPart,
		DecryptedEncPart: decrypted,
	}
	b, err := asn1.Marshal(tk)
	if err != nil {
		return nil, fmt.Errorf("encode KRB-PRIV: %w", err)
	}
	b = asn1tools.AddASNAppTag(b, asnapptag.KRBPriv)
	return b, nil
}

// EncryptEncPart encrypts the DecryptedEncPart within the KRBPriv.
// Use to prepare for marshaling.
func (k *KRBPriv) EncryptEncPart(key types.EncryptionKey) error {
	b, err := asn1.Marshal(k.DecryptedEncPart)
	if err != nil {
		return fmt.Errorf("encode KRB-PRIV encrypted part: %w", err)
	}
	defer clear(b)
	tagged := asn1tools.AddASNAppTag(b, asnapptag.EncKrbPrivPart)
	defer clear(tagged)
	k.EncPart, err = crypto.GetEncryptedData(tagged, key, keyusage.KRB_PRIV_ENCPART, 1)
	if err != nil {
		return fmt.Errorf("encrypt KRB-PRIV encrypted part: %w", err)
	}
	return nil
}

// DecryptEncPart decrypts the encrypted part of the KRBPriv message.
func (k *KRBPriv) DecryptEncPart(key types.EncryptionKey) error {
	b, err := crypto.DecryptEncPart(k.EncPart, key, keyusage.KRB_PRIV_ENCPART)
	if err != nil {
		return fmt.Errorf("error decrypting KRBPriv EncPart: %w", err)
	}
	defer clear(b)
	err = k.DecryptedEncPart.Unmarshal(b)
	if err != nil {
		return fmt.Errorf("error unmarshaling encrypted part: %w", err)
	}
	k.DecryptedEncPart.UserData = bytes.Clone(k.DecryptedEncPart.UserData)
	k.DecryptedEncPart.SAddress.Address = bytes.Clone(k.DecryptedEncPart.SAddress.Address)
	k.DecryptedEncPart.RAddress.Address = bytes.Clone(k.DecryptedEncPart.RAddress.Address)
	return nil
}
