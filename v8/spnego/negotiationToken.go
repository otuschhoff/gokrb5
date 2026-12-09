package spnego

import (
	"context"
	stdasn1 "encoding/asn1"
	"errors"
	"fmt"

	"github.com/jcmturner/gofork/encoding/asn1"
	"golang.org/x/crypto/cryptobyte"
	cbasn1 "golang.org/x/crypto/cryptobyte/asn1"

	"github.com/otuschhoff/gokrb5/v8/client"
	"github.com/otuschhoff/gokrb5/v8/gssapi"
	"github.com/otuschhoff/gokrb5/v8/iana/keyusage"
	"github.com/otuschhoff/gokrb5/v8/messages"
	"github.com/otuschhoff/gokrb5/v8/service"
	"github.com/otuschhoff/gokrb5/v8/types"
)

// https://msdn.microsoft.com/en-us/library/ms995330.aspx

// Negotiation state values.
const (
	NegStateAcceptCompleted  NegState = 0
	NegStateAcceptIncomplete NegState = 1
	NegStateReject           NegState = 2
	NegStateRequestMIC       NegState = 3
)

const (
	negTokenContextClass  = 2
	negTokenInitChoiceTag = cbasn1.Tag(0xa0)
	negTokenRespChoiceTag = cbasn1.Tag(0xa1)
)

// NegState is a type to indicate the SPNEGO negotiation state.
type NegState int

// NegTokenInit implements Negotiation Token of type Init.
type NegTokenInit struct {
	MechTypes      []asn1.ObjectIdentifier
	ReqFlags       asn1.BitString
	MechTokenBytes []byte
	NegHints       *NegHints
	MechListMIC    []byte
	mechToken      gssapi.ContextToken
	settings       *service.Settings
}

// NegHints contains the optional hints carried by a NegTokenInit2 token.
type NegHints struct {
	HintName    string `asn1:"generalstring,explicit,optional,tag:0"`
	HintAddress []byte `asn1:"explicit,optional,omitempty,tag:1"`
}

type marshalNegTokenInit struct {
	MechTypes      []asn1.ObjectIdentifier `asn1:"explicit,tag:0"`
	ReqFlags       asn1.BitString          `asn1:"explicit,optional,tag:1"`
	MechTokenBytes []byte                  `asn1:"explicit,optional,omitempty,tag:2"`
	MechListMIC    []byte                  `asn1:"explicit,optional,omitempty,tag:3"`
}

type marshalNegTokenInit2 struct {
	MechTypes      []asn1.ObjectIdentifier `asn1:"explicit,optional,tag:0"`
	ReqFlags       asn1.BitString          `asn1:"explicit,optional,tag:1"`
	MechTokenBytes []byte                  `asn1:"explicit,optional,omitempty,tag:2"`
	NegHints       NegHints                `asn1:"explicit,optional,tag:3"`
	MechListMIC    []byte                  `asn1:"explicit,optional,omitempty,tag:4"`
}

// NegTokenResp implements Negotiation Token of type Resp/Targ
type NegTokenResp struct {
	NegState      asn1.Enumerated
	SupportedMech asn1.ObjectIdentifier
	ResponseToken []byte
	MechListMIC   []byte
	mechToken     gssapi.ContextToken
	settings      *service.Settings
}

type marshalNegTokenResp struct {
	NegState      asn1.Enumerated       `asn1:"explicit,tag:0"`
	SupportedMech asn1.ObjectIdentifier `asn1:"explicit,optional,tag:1"`
	ResponseToken []byte                `asn1:"explicit,optional,omitempty,tag:2"`
	MechListMIC   []byte                `asn1:"explicit,optional,omitempty,tag:3"`
}

// NegTokenTarg implements Negotiation Token of type Resp/Targ
type NegTokenTarg NegTokenResp

// NewNegTokenInitKRB5 creates new Init negotiation token for Kerberos 5
func NewNegTokenInitKRB5(cl *client.Client, tkt messages.Ticket, sessionKey types.EncryptionKey) (NegTokenInit, error) {
	return NewNegTokenInitKRB5WithOptions(cl, tkt, sessionKey, defaultKerberosTokenOptions())
}

func defaultKerberosTokenOptions() KRB5TokenAPREQOptions {
	var options KRB5TokenAPREQOptions
	options.GSSAPIFlags = []int{gssapi.ContextFlagInteg, gssapi.ContextFlagConf}
	return options
}

// NewNegTokenInitKRB5WithOptions creates a Kerberos NegTokenInit with explicit context options.
func NewNegTokenInitKRB5WithOptions(
	cl *client.Client,
	tkt messages.Ticket,
	sessionKey types.EncryptionKey,
	options KRB5TokenAPREQOptions,
) (NegTokenInit, error) {
	mt, err := NewKRB5TokenAPREQWithOptions(cl, tkt, sessionKey, options)
	if err != nil {
		return NegTokenInit{}, fmt.Errorf("error getting KRB5 token; %w", err)
	}
	mtb, err := mt.Marshal()
	if err != nil {
		return NegTokenInit{}, fmt.Errorf("error marshalling KRB5 token; %w", err)
	}
	mechTypes := append([]asn1.ObjectIdentifier(nil), options.MechTypes...)
	if len(mechTypes) == 0 {
		mechTypes = []asn1.ObjectIdentifier{gssapi.OIDKRB5.OID()}
	}
	for _, oid := range mechTypes {
		if !isKerberosMech(oid) {
			return NegTokenInit{}, fmt.Errorf("unsupported SPNEGO mechanism %s", oid.String())
		}
	}
	var token NegTokenInit
	token.MechTypes = mechTypes
	token.MechTokenBytes = mtb
	token.mechToken = &mt
	return token, nil
}

// MarshalMechTypeList returns the DER encoding protected by mechListMIC.
func MarshalMechTypeList(mechTypes []asn1.ObjectIdentifier) ([]byte, error) {
	b, err := asn1.Marshal(mechTypes)
	if err != nil {
		return b, fmt.Errorf("marshal SPNEGO mechanism list: %w", err)
	}
	return b, nil
}

func makeMechListMIC(
	mechTypes []asn1.ObjectIdentifier,
	key types.EncryptionKey,
	flags byte,
	sequenceNumber uint64,
	keyUsage uint32,
) ([]byte, error) {
	payload, err := MarshalMechTypeList(mechTypes)
	if err != nil {
		return nil, fmt.Errorf("could not marshal MechTypeList: %w", err)
	}
	token := gssapi.MICToken{Flags: flags, SndSeqNum: sequenceNumber, Payload: payload, Checksum: nil}
	if signErr := token.SetChecksum(key, keyUsage); signErr != nil {
		return nil, fmt.Errorf("could not sign MechTypeList: %w", signErr)
	}
	b, err := token.Marshal()
	if err != nil {
		return b, fmt.Errorf("marshal mechListMIC: %w", err)
	}
	return b, nil
}

func verifyMechListMIC(
	mechTypes []asn1.ObjectIdentifier,
	mic []byte,
	key types.EncryptionKey,
	expectFromAcceptor bool,
	keyUsage uint32,
) error {
	if len(mic) == 0 {
		return errors.New("mechListMIC is missing")
	}
	var token gssapi.MICToken
	if err := token.Unmarshal(mic, expectFromAcceptor); err != nil {
		return fmt.Errorf("invalid mechListMIC token: %w", err)
	}
	payload, err := MarshalMechTypeList(mechTypes)
	if err != nil {
		return fmt.Errorf("could not marshal MechTypeList: %w", err)
	}
	token.Payload = payload
	verified, err := token.Verify(key, keyUsage)
	if err != nil {
		return fmt.Errorf("could not verify mechListMIC: %w", err)
	}
	if !verified {
		return errors.New("mechListMIC verification failed")
	}
	return nil
}

// SetMechListMIC signs this initiator's DER-encoded MechTypeList.
func (n *NegTokenInit) SetMechListMIC(key types.EncryptionKey, sequenceNumber uint64) error {
	return n.setMechListMIC(key, sequenceNumber, false)
}

// VerifyMechListMIC verifies this initiator's protected mechanism list.
func (n *NegTokenInit) VerifyMechListMIC(key types.EncryptionKey) error {
	return verifyMechListMIC(n.MechTypes, n.MechListMIC, key, false, keyusage.GSSAPI_INITIATOR_SIGN)
}

// SetMechListMIC signs the initiator's DER-encoded MechTypeList for an acceptor response.
func (n *NegTokenResp) SetMechListMIC(
	mechTypes []asn1.ObjectIdentifier,
	key types.EncryptionKey,
	sequenceNumber uint64,
	acceptorSubkey bool,
) error {
	flags := byte(gssapi.MICTokenFlagSentByAcceptor)
	if acceptorSubkey {
		flags |= gssapi.MICTokenFlagAcceptorSubkey
	}
	mic, err := makeMechListMIC(mechTypes, key, flags, sequenceNumber, keyusage.GSSAPI_ACCEPTOR_SIGN)
	if err != nil {
		return err
	}
	n.MechListMIC = mic
	return nil
}

// VerifyMechListMIC verifies an acceptor's MIC over the initiator's mechanism list.
func (n *NegTokenResp) VerifyMechListMIC(mechTypes []asn1.ObjectIdentifier, key types.EncryptionKey) error {
	return verifyMechListMIC(mechTypes, n.MechListMIC, key, true, keyusage.GSSAPI_ACCEPTOR_SIGN)
}

// Marshal an Init negotiation token
func (n *NegTokenInit) Marshal() ([]byte, error) {
	var b []byte
	var err error
	if n.NegHints != nil {
		b, err = asn1.Marshal(marshalNegTokenInit2{
			MechTypes: n.MechTypes, ReqFlags: n.ReqFlags, MechTokenBytes: n.MechTokenBytes,
			NegHints: *n.NegHints, MechListMIC: n.MechListMIC,
		})
	} else {
		b, err = asn1.Marshal(marshalNegTokenInit{
			MechTypes: n.MechTypes, ReqFlags: n.ReqFlags, MechTokenBytes: n.MechTokenBytes, MechListMIC: n.MechListMIC,
		})
	}
	if err != nil {
		return nil, fmt.Errorf("marshal NegTokenInit payload: %w", err)
	}
	nt := asn1.RawValue{
		Tag:        0,
		Class:      negTokenContextClass,
		IsCompound: true,
		Bytes:      b,
		FullBytes:  nil,
	}
	nb, err := asn1.Marshal(nt)
	if err != nil {
		return nil, fmt.Errorf("wrap NegTokenInit payload: %w", err)
	}
	return nb, nil
}

// Unmarshal an Init negotiation token
func (n *NegTokenInit) Unmarshal(b []byte) error {
	init, nt, err := UnmarshalNegToken(b)
	if err != nil {
		return err
	}
	if !init {
		return errors.New("bytes were not that of a NegTokenInit")
	}
	nInit, ok := nt.(NegTokenInit)
	if !ok {
		return errors.New("bytes decoded as an unexpected NegTokenInit value")
	}
	n.MechTokenBytes = nInit.MechTokenBytes
	n.NegHints = nInit.NegHints
	n.MechListMIC = nInit.MechListMIC
	n.MechTypes = nInit.MechTypes
	n.ReqFlags = nInit.ReqFlags
	return nil
}

// Verify an Init negotiation token
func (n *NegTokenInit) Verify() (bool, gssapi.Status) {
	// Check if supported mechanisms are in the MechTypeList
	var mtSupported bool
	for _, m := range n.MechTypes {
		if m.Equal(gssapi.OIDKRB5.OID()) || m.Equal(gssapi.OIDMSLegacyKRB5.OID()) {
			if n.mechToken == nil && n.MechTokenBytes == nil {
				return false, gssapi.Status{Code: gssapi.StatusContinueNeeded, Message: ""}
			}
			mtSupported = true
			break
		}
	}
	if !mtSupported {
		return false, gssapi.Status{Code: gssapi.StatusBadMech, Message: "no supported mechanism specified in negotiation"}
	}
	// There should be some mechtoken bytes for a KRB5Token (other mech types are not supported)
	mt := new(KRB5Token)
	mt.settings = n.settings
	if n.mechToken == nil {
		err := mt.Unmarshal(n.MechTokenBytes)
		if err != nil {
			return false, gssapi.Status{Code: gssapi.StatusDefectiveToken, Message: err.Error()}
		}
		n.mechToken = mt
	} else {
		var ok bool
		mt, ok = n.mechToken.(*KRB5Token)
		if !ok {
			return false, gssapi.Status{Code: gssapi.StatusDefectiveToken, Message: "MechToken is not a KRB5 token as expected"}
		}
	}
	mt.settings = n.settings
	// Verify the mechtoken
	return n.mechToken.Verify()
}

// Context returns the SPNEGO context which will contain any verify user identity information.
func (n *NegTokenInit) Context() context.Context {
	if n.mechToken != nil {
		mt, ok := n.mechToken.(*KRB5Token)
		if !ok {
			return nil
		}
		return mt.Context()
	}
	return nil
}

func (n *NegTokenInit) setMechListMIC(key types.EncryptionKey, sequenceNumber uint64, acceptorSubkey bool) error {
	var flags byte
	if acceptorSubkey {
		flags = gssapi.MICTokenFlagAcceptorSubkey
	}
	mic, err := makeMechListMIC(n.MechTypes, key, flags, sequenceNumber, keyusage.GSSAPI_INITIATOR_SIGN)
	if err != nil {
		return err
	}
	n.MechListMIC = mic
	return nil
}

// Marshal a Resp/Targ negotiation token
func (n *NegTokenResp) Marshal() ([]byte, error) {
	m := marshalNegTokenResp{
		NegState:      n.NegState,
		SupportedMech: n.SupportedMech,
		ResponseToken: n.ResponseToken,
		MechListMIC:   n.MechListMIC,
	}
	b, err := asn1.Marshal(m)
	if err != nil {
		return nil, fmt.Errorf("marshal NegTokenResp payload: %w", err)
	}
	nt := asn1.RawValue{
		Tag:        1,
		Class:      negTokenContextClass,
		IsCompound: true,
		Bytes:      b,
		FullBytes:  nil,
	}
	nb, err := asn1.Marshal(nt)
	if err != nil {
		return nil, fmt.Errorf("wrap NegTokenResp payload: %w", err)
	}
	return nb, nil
}

// Unmarshal a Resp/Targ negotiation token
func (n *NegTokenResp) Unmarshal(b []byte) error {
	init, nt, err := UnmarshalNegToken(b)
	if err != nil {
		return err
	}
	if init {
		return errors.New("bytes were not that of a NegTokenResp")
	}
	nResp, ok := nt.(NegTokenResp)
	if !ok {
		return errors.New("bytes decoded as an unexpected NegTokenResp value")
	}
	n.MechListMIC = nResp.MechListMIC
	n.NegState = nResp.NegState
	n.ResponseToken = nResp.ResponseToken
	n.SupportedMech = nResp.SupportedMech
	return nil
}

// Verify a Resp/Targ negotiation token
func (n *NegTokenResp) Verify() (bool, gssapi.Status) {
	if !isKerberosMech(n.SupportedMech) {
		return false, gssapi.Status{
			Code:    gssapi.StatusBadMech,
			Message: "no supported mechanism specified in negotiation",
		}
	}
	if n.mechToken == nil && n.ResponseToken == nil {
		return false, gssapi.Status{Code: gssapi.StatusContinueNeeded, Message: ""}
	}
	if n.mechToken == nil {
		mt := new(KRB5Token)
		mt.settings = n.settings
		if err := mt.Unmarshal(n.ResponseToken); err != nil {
			return false, gssapi.Status{Code: gssapi.StatusDefectiveToken, Message: err.Error()}
		}
		n.mechToken = mt
	}
	mt, ok := n.mechToken.(*KRB5Token)
	if !ok {
		return false, gssapi.Status{
			Code:    gssapi.StatusDefectiveToken,
			Message: "MechToken is not a KRB5 token as expected",
		}
	}
	if mt == nil {
		return false, gssapi.Status{Code: gssapi.StatusContinueNeeded, Message: ""}
	}
	mt.settings = n.settings
	return mt.Verify()
}

// State returns the negotiation state of the negotiation response.
func (n *NegTokenResp) State() NegState {
	return NegState(n.NegState)
}

// Context returns the SPNEGO context which will contain any verify user identity information.
func (n *NegTokenResp) Context() context.Context {
	if n.mechToken != nil {
		mt, ok := n.mechToken.(*KRB5Token)
		if !ok {
			return nil
		}
		return mt.Context()
	}
	return nil
}

// UnmarshalNegToken unmarshals and returns either a NegTokenInit or a NegTokenResp.
//
// The boolean indicates if the response is a NegTokenInit.
// If error is nil and the boolean is false the response is a NegTokenResp.
func UnmarshalNegToken(b []byte) (bool, any, error) {
	input := cryptobyte.String(b)
	var body cryptobyte.String
	var tag cbasn1.Tag
	if !input.ReadAnyASN1(&body, &tag) {
		return false, nil, errors.New("error unmarshalling NegotiationToken: invalid ASN.1 structure")
	}
	if tag == negTokenInitChoiceTag {
		nt, err := unmarshalNegTokenInit(body)
		if err != nil {
			return false, nil, fmt.Errorf("error unmarshalling NegotiationToken type 0 (Init): %w", err)
		}
		return true, nt, nil
	}
	if tag == negTokenRespChoiceTag {
		nt, err := unmarshalNegTokenResp(body)
		if err != nil {
			return false, nil, fmt.Errorf("error unmarshalling NegotiationToken type 1 (Resp/Targ): %w", err)
		}
		return false, nt, nil
	}
	return false, nil, errors.New("unknown choice type for NegotiationToken")
}

func unmarshalNegTokenInit(body cryptobyte.String) (NegTokenInit, error) {
	var seq cryptobyte.String
	if !body.ReadASN1(&seq, cbasn1.SEQUENCE) {
		return NegTokenInit{}, errors.New("expected SEQUENCE")
	}
	var nt NegTokenInit
	hasMechTypes, err := readOptionalMechTypes(&seq, &nt.MechTypes)
	if err != nil {
		return NegTokenInit{}, err
	}
	if err = readOptionalInitFlagsAndToken(&seq, &nt); err != nil {
		return NegTokenInit{}, err
	}
	isInit2, err := readOptionalInitTag3(&seq, &nt)
	if err != nil {
		return NegTokenInit{}, err
	}
	hasTag4, err := readOptionalInitTag4(&seq, &nt)
	if err != nil {
		return NegTokenInit{}, err
	}
	if !hasMechTypes && !isInit2 && !hasTag4 {
		return NegTokenInit{}, errors.New("missing required mechTypes")
	}
	return nt, nil
}

func readOptionalExplicitOctetString(seq *cryptobyte.String, tagNum cbasn1.Tag, dst *[]byte) (bool, error) {
	var field cryptobyte.String
	var present bool
	if !seq.ReadOptionalASN1(&field, &present, tagNum.ContextSpecific().Constructed()) {
		return false, errors.New("invalid explicit OCTET STRING wrapper")
	}
	if !present {
		return false, nil
	}
	var val cryptobyte.String
	if !field.ReadASN1(&val, cbasn1.OCTET_STRING) {
		return false, errors.New("invalid OCTET STRING")
	}
	*dst = []byte(val)
	return true, nil
}

func readOptionalMechTypes(seq *cryptobyte.String, dst *[]asn1.ObjectIdentifier) (bool, error) {
	var field cryptobyte.String
	var present bool
	if !seq.ReadOptionalASN1(&field, &present, cbasn1.Tag(0).ContextSpecific().Constructed()) {
		return false, errors.New("invalid mechTypes wrapper")
	}
	if !present {
		return false, nil
	}
	var list cryptobyte.String
	if !field.ReadASN1(&list, cbasn1.SEQUENCE) {
		return false, errors.New("invalid mechTypes SEQUENCE")
	}
	var oids []asn1.ObjectIdentifier
	for !list.Empty() {
		var oid stdasn1.ObjectIdentifier
		if !list.ReadASN1ObjectIdentifier(&oid) {
			return false, errors.New("invalid mechType OID")
		}
		oids = append(oids, asn1.ObjectIdentifier(oid))
	}
	*dst = oids
	return true, nil
}

func readOptionalInitFlagsAndToken(seq *cryptobyte.String, nt *NegTokenInit) error {
	var field cryptobyte.String
	var present bool
	if !seq.ReadOptionalASN1(&field, &present, cbasn1.Tag(1).ContextSpecific().Constructed()) {
		return errors.New("invalid reqFlags wrapper")
	}
	if present {
		var bs stdasn1.BitString
		if !field.ReadASN1BitString(&bs) {
			return errors.New("invalid reqFlags BIT STRING")
		}
		nt.ReqFlags = asn1.BitString{Bytes: bs.Bytes, BitLength: bs.BitLength}
	}
	_, err := readOptionalExplicitOctetString(seq, 2, &nt.MechTokenBytes)
	return err
}

func readOptionalInitTag3(seq *cryptobyte.String, nt *NegTokenInit) (bool, error) {
	var field cryptobyte.String
	var present bool
	if !seq.ReadOptionalASN1(&field, &present, cbasn1.Tag(3).ContextSpecific().Constructed()) {
		return false, errors.New("invalid tag 3 wrapper")
	}
	if !present {
		return false, nil
	}
	if field.PeekASN1Tag(cbasn1.SEQUENCE) {
		hints, err := unmarshalNegHints(field)
		if err != nil {
			return false, err
		}
		nt.NegHints = &hints
		return true, nil
	}
	var mic cryptobyte.String
	if !field.ReadASN1(&mic, cbasn1.OCTET_STRING) {
		return false, errors.New("invalid mechListMIC OCTET STRING")
	}
	nt.MechListMIC = []byte(mic)
	return false, nil
}

func readOptionalInitTag4(seq *cryptobyte.String, nt *NegTokenInit) (bool, error) {
	present, err := readOptionalExplicitOctetString(seq, 4, &nt.MechListMIC)
	if err != nil || !present {
		return false, err
	}
	if nt.NegHints == nil {
		nt.NegHints = new(NegHints)
	}
	return true, nil
}

func unmarshalNegHints(field cryptobyte.String) (NegHints, error) {
	var seq cryptobyte.String
	if !field.ReadASN1(&seq, cbasn1.SEQUENCE) {
		return NegHints{}, errors.New("invalid NegHints SEQUENCE")
	}
	var hints NegHints
	var inner cryptobyte.String
	var present bool
	if !seq.ReadOptionalASN1(&inner, &present, cbasn1.Tag(0).ContextSpecific().Constructed()) {
		return NegHints{}, errors.New("invalid NegHints hintName wrapper")
	}
	if present {
		var name cryptobyte.String
		if !inner.ReadASN1(&name, cbasn1.GeneralString) {
			return NegHints{}, errors.New("invalid NegHints hintName GeneralString")
		}
		hints.HintName = string(name)
	}
	if _, err := readOptionalExplicitOctetString(&seq, 1, &hints.HintAddress); err != nil {
		return NegHints{}, err
	}
	return hints, nil
}

func unmarshalNegTokenResp(body cryptobyte.String) (NegTokenResp, error) {
	var seq cryptobyte.String
	if !body.ReadASN1(&seq, cbasn1.SEQUENCE) {
		return NegTokenResp{}, errors.New("expected SEQUENCE")
	}
	var nt NegTokenResp
	if err := readRespNegState(&seq, &nt.NegState); err != nil {
		return NegTokenResp{}, err
	}
	if err := readOptionalSupportedMech(&seq, &nt.SupportedMech); err != nil {
		return NegTokenResp{}, err
	}
	if _, err := readOptionalExplicitOctetString(&seq, 2, &nt.ResponseToken); err != nil {
		return NegTokenResp{}, err
	}
	if _, err := readOptionalExplicitOctetString(&seq, 3, &nt.MechListMIC); err != nil {
		return NegTokenResp{}, err
	}
	return nt, nil
}

func readRespNegState(seq *cryptobyte.String, dst *asn1.Enumerated) error {
	var field cryptobyte.String
	var present bool
	if !seq.ReadOptionalASN1(&field, &present, cbasn1.Tag(0).ContextSpecific().Constructed()) {
		return errors.New("invalid negState wrapper")
	}
	if !present {
		return errors.New("missing required negState")
	}
	var state int
	if !field.ReadASN1Enum(&state) {
		return errors.New("invalid negState ENUMERATED")
	}
	*dst = asn1.Enumerated(state)
	return nil
}

func readOptionalSupportedMech(seq *cryptobyte.String, dst *asn1.ObjectIdentifier) error {
	var field cryptobyte.String
	var present bool
	if !seq.ReadOptionalASN1(&field, &present, cbasn1.Tag(1).ContextSpecific().Constructed()) {
		return errors.New("invalid supportedMech wrapper")
	}
	if !present {
		return nil
	}
	var oid stdasn1.ObjectIdentifier
	if !field.ReadASN1ObjectIdentifier(&oid) {
		return errors.New("invalid supportedMech OID")
	}
	*dst = asn1.ObjectIdentifier(oid)
	return nil
}

func isKerberosMech(oid asn1.ObjectIdentifier) bool {
	return oid.Equal(gssapi.OIDKRB5.OID()) || oid.Equal(gssapi.OIDMSLegacyKRB5.OID())
}
