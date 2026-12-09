package messages

import (
	"encoding/asn1"
	"fmt"
	"time"

	"github.com/otuschhoff/gokrb5/v9/crypto"
	"github.com/otuschhoff/gokrb5/v9/iana"
	"github.com/otuschhoff/gokrb5/v9/iana/asnapptag"
	"github.com/otuschhoff/gokrb5/v9/iana/errorcode"
	"github.com/otuschhoff/gokrb5/v9/iana/keyusage"
	"github.com/otuschhoff/gokrb5/v9/iana/msgtype"
	"github.com/otuschhoff/gokrb5/v9/internal/asn1tools"
	"github.com/otuschhoff/gokrb5/v9/keytab"
	"github.com/otuschhoff/gokrb5/v9/krberror"
	"github.com/otuschhoff/gokrb5/v9/types"
)

type marshalAPReq struct {
	PVNO      int            `asn1:"explicit,tag:0"`
	MsgType   int            `asn1:"explicit,tag:1"`
	APOptions asn1.BitString `asn1:"explicit,tag:2"`
	// Ticket needs to be a raw value as it is wrapped in an APPLICATION tag
	Ticket                 asn1.RawValue       `asn1:"explicit,tag:3"`
	EncryptedAuthenticator types.EncryptedData `asn1:"explicit,tag:4"`
}

// APReq implements RFC 4120 KRB_AP_REQ: https://tools.ietf.org/html/rfc4120#section-5.5.1.
type APReq struct {
	PVNO                   int                 `asn1:"explicit,tag:0"`
	MsgType                int                 `asn1:"explicit,tag:1"`
	APOptions              asn1.BitString      `asn1:"explicit,tag:2"`
	Ticket                 Ticket              `asn1:"explicit,tag:3"`
	EncryptedAuthenticator types.EncryptedData `asn1:"explicit,tag:4"`
	Authenticator          types.Authenticator `asn1:"optional"`
}

// NewAPReq generates a new KRB_AP_REQ struct.
func NewAPReq(tkt Ticket, sessionKey types.EncryptionKey, auth types.Authenticator) (APReq, error) {
	return NewAPReqWithKeyUsage(tkt, sessionKey, auth, authenticatorKeyUsage(tkt.SName))
}

// NewAPReqWithKeyUsage generates a new KRB_AP_REQ using the specified
// authenticator key usage.
func NewAPReqWithKeyUsage(
	tkt Ticket, sessionKey types.EncryptionKey, auth types.Authenticator, usage uint32,
) (APReq, error) {
	var a APReq
	ed, err := encryptAuthenticator(auth, sessionKey, tkt, usage)
	if err != nil {
		return a, krberror.Errorf(err, krberror.KRBMsgError, "error creating Authenticator for AP_REQ")
	}
	var authenticator types.Authenticator
	a = APReq{
		PVNO:                   iana.PVNO,
		MsgType:                msgtype.KRB_AP_REQ,
		APOptions:              types.NewKrbFlags(),
		Ticket:                 tkt,
		EncryptedAuthenticator: ed,
		Authenticator:          authenticator,
	}
	return a, nil
}

// Encrypt Authenticator
func encryptAuthenticator(
	a types.Authenticator, sessionKey types.EncryptionKey, tkt Ticket, usage uint32,
) (types.EncryptedData, error) {
	var ed types.EncryptedData
	m, err := a.Marshal()
	if err != nil {
		return ed, krberror.Errorf(err, krberror.EncodingError, "marshaling error of EncryptedData form of Authenticator")
	}
	ed, err = crypto.GetEncryptedData(m, sessionKey, usage, tkt.EncPart.KVNO)
	if err != nil {
		return ed, krberror.Errorf(err, krberror.EncryptingError, "error encrypting Authenticator")
	}
	return ed, nil
}

// DecryptAuthenticator decrypts the Authenticator within the AP_REQ.
// sessionKey may simply be the key within the decrypted EncPart of the ticket within the AP_REQ.
func (a *APReq) DecryptAuthenticator(sessionKey types.EncryptionKey) error {
	return a.DecryptAuthenticatorWithKeyUsage(sessionKey, authenticatorKeyUsage(a.Ticket.SName))
}

// DecryptAuthenticatorWithKeyUsage decrypts the Authenticator using the
// specified protocol key usage.
func (a *APReq) DecryptAuthenticatorWithKeyUsage(sessionKey types.EncryptionKey, usage uint32) error {
	ab, e := crypto.DecryptEncPart(a.EncryptedAuthenticator, sessionKey, usage)
	if e != nil {
		return fmt.Errorf("error decrypting authenticator: %w", e)
	}
	err := a.Authenticator.Unmarshal(ab)
	if err != nil {
		return fmt.Errorf("error unmarshaling authenticator: %w", err)
	}
	return nil
}

func authenticatorKeyUsage(pn types.PrincipalName) uint32 {
	if pn.NameString[0] == ticketGrantingService {
		return keyusage.TGS_REQ_PA_TGS_REQ_AP_REQ_AUTHENTICATOR
	}
	return keyusage.AP_REQ_AUTHENTICATOR
}

// Unmarshal bytes b into the APReq struct.
func (a *APReq) Unmarshal(b []byte) error {
	pvno, msgType, apOptions, ticketBytes, encAuth, err := unmarshalAPReqDER(b)
	if err != nil {
		return krberror.Errorf(err, krberror.EncodingError, "unmarshal error of AP_REQ")
	}
	if msgType != msgtype.KRB_AP_REQ {
		var principal types.PrincipalName
		return NewKRBError(principal, "", errorcode.KRB_AP_ERR_MSG_TYPE, errorcode.Lookup(errorcode.KRB_AP_ERR_MSG_TYPE))
	}
	tkt, err := unmarshalTicketDER(ticketBytes)
	if err != nil {
		return krberror.Errorf(err, krberror.EncodingError, "unmarshaling error of Ticket within AP_REQ")
	}
	a.PVNO = pvno
	a.MsgType = msgType
	a.APOptions = apOptions
	a.EncryptedAuthenticator = encAuth
	a.Ticket = tkt
	return nil
}

// AppendMarshal appends the DER-encoded AP_REQ to dst and returns the extended slice.
func (a *APReq) AppendMarshal(dst []byte) ([]byte, error) {
	b, err := a.Marshal()
	if err != nil {
		return dst, err
	}
	return append(dst, b...), nil
}

// Marshal APReq struct.
func (a *APReq) Marshal() ([]byte, error) {
	b, err := a.Ticket.Marshal()
	if err != nil {
		return b, err
	}
	const ticketTag = 3
	m := marshalAPReq{
		PVNO:      a.PVNO,
		MsgType:   a.MsgType,
		APOptions: a.APOptions,
		Ticket: asn1.RawValue{
			Class:      asn1.ClassContextSpecific,
			IsCompound: true,
			Tag:        ticketTag,
			Bytes:      b,
			FullBytes:  nil,
		},
		EncryptedAuthenticator: a.EncryptedAuthenticator,
	}
	mk, err := asn1tools.Marshal(m)
	if err != nil {
		return mk, krberror.Errorf(err, krberror.EncodingError, "marshaling error of AP_REQ")
	}
	mk = asn1tools.AddASNAppTag(mk, asnapptag.APREQ)
	return mk, nil
}

// Verify an AP_REQ using service's keytab, spn and max acceptable clock skew duration.
// The service ticket encrypted part and authenticator will be decrypted as part of this operation.
func (a *APReq) Verify(
	kt *keytab.Keytab, d time.Duration, cAddr types.HostAddress, snameOverride *types.PrincipalName,
) (bool, error) {
	// Decrypt ticket's encrypted part with service key
	// TODO decrypt with service's session key from its TGT is use-to-user. Need to figure out how to get TGT.
	// if types.IsFlagSet(&a.APOptions, flags.APOptionUseSessionKey) {
	//	err := a.Ticket.Decrypt(tgt.DecryptedEncPart.Key)
	//	if err != nil {
	//		return false, krberror.Errorf(err, krberror.DecryptingError,
	//			"error decrypting encpart of ticket provided using session key")
	//	}
	// } else {
	//	err := a.Ticket.DecryptEncPart(*kt, &a.Ticket.SName)
	//	if err != nil {
	//		return false, krberror.Errorf(err, krberror.DecryptingError, "error decrypting encpart of service ticket provided")
	//	}
	// }
	sname := &a.Ticket.SName
	if snameOverride != nil {
		sname = snameOverride
	}
	err := a.Ticket.DecryptEncPart(kt, sname)
	if err != nil {
		return false, krberror.Errorf(err, krberror.DecryptingError, "error decrypting encpart of service ticket provided")
	}

	// Check time validity of ticket
	ok, err := a.Ticket.Valid(d)
	if err != nil || !ok {
		return ok, err
	}

	if err = a.verifyClientAddress(cAddr); err != nil {
		return false, err
	}

	// Decrypt authenticator with session key from ticket's encrypted part
	err = a.DecryptAuthenticator(a.Ticket.DecryptedEncPart.Key)
	if err != nil {
		return false, NewKRBError(
			a.Ticket.SName, a.Ticket.Realm, errorcode.KRB_AP_ERR_BAD_INTEGRITY, "could not decrypt authenticator",
		)
	}

	// Check CName in authenticator is the same as that in the ticket
	if !a.Authenticator.CName.Equal(a.Ticket.DecryptedEncPart.CName) {
		return false, NewKRBError(
			a.Ticket.SName, a.Ticket.Realm, errorcode.KRB_AP_ERR_BADMATCH,
			"CName in Authenticator does not match that in service ticket",
		)
	}

	// Check the clock skew between the client and the service server
	ct := a.Authenticator.CTime.Add(time.Duration(a.Authenticator.Cusec) * time.Microsecond)
	t := time.Now().UTC()
	if t.Sub(ct) > d || ct.Sub(t) > d {
		return false, NewKRBError(
			a.Ticket.SName, a.Ticket.Realm, errorcode.KRB_AP_ERR_SKEW,
			fmt.Sprintf("clock skew with client too large. greater than %v seconds", d),
		)
	}
	return true, nil
}

func (a *APReq) verifyClientAddress(address types.HostAddress) error {
	addresses := a.Ticket.DecryptedEncPart.CAddr
	if len(addresses) == 0 || types.HostAddressesContains(addresses, address) {
		return nil
	}
	return NewKRBError(
		a.Ticket.SName, a.Ticket.Realm, errorcode.KRB_AP_ERR_BADADDR,
		"client address not within the list contained in the service ticket",
	)
}
