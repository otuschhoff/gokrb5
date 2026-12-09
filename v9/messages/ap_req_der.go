package messages

import (
	"encoding/asn1"

	"golang.org/x/crypto/cryptobyte"
	cbasn1 "golang.org/x/crypto/cryptobyte/asn1"

	"github.com/otuschhoff/gokrb5/v9/iana/asnapptag"
	"github.com/otuschhoff/gokrb5/v9/types"
)

const (
	appTagTicket = cbasn1.Tag(0x60 | asnapptag.Ticket)
	appTagAPReq  = cbasn1.Tag(0x60 | asnapptag.APREQ)
)

func asn1SyntaxErr(msg string) error {
	return asn1.SyntaxError{Msg: msg}
}

func unmarshalAPReqDER(b []byte) (int, int, asn1.BitString, []byte, types.EncryptedData, error) {
	input := cryptobyte.String(b)
	var appBody, seq cryptobyte.String
	if !input.ReadASN1(&appBody, appTagAPReq) || !appBody.ReadASN1(&seq, cbasn1.SEQUENCE) {
		return 0, 0, asn1.BitString{}, nil, types.EncryptedData{}, asn1SyntaxErr("invalid AP_REQ APPLICATION/SEQUENCE wrapper")
	}

	var pvno, msgType int
	if err := readExplicitInt(&seq, 0, &pvno); err != nil {
		return 0, 0, asn1.BitString{}, nil, types.EncryptedData{}, err
	}
	if err := readExplicitInt(&seq, 1, &msgType); err != nil {
		return 0, 0, asn1.BitString{}, nil, types.EncryptedData{}, err
	}
	apOpts, err := readExplicitBitString(&seq, 2)
	if err != nil {
		return 0, 0, asn1.BitString{}, nil, types.EncryptedData{}, err
	}
	var ticketRaw cryptobyte.String
	if !seq.ReadASN1(&ticketRaw, cbasn1.Tag(3).ContextSpecific().Constructed()) {
		return 0, 0, asn1.BitString{}, nil, types.EncryptedData{}, asn1SyntaxErr("invalid AP_REQ ticket wrapper")
	}
	var encAuthField cryptobyte.String
	if !seq.ReadASN1(&encAuthField, cbasn1.Tag(4).ContextSpecific().Constructed()) {
		return 0, 0, asn1.BitString{}, nil, types.EncryptedData{}, asn1SyntaxErr("invalid AP_REQ authenticator wrapper")
	}
	encAuth, err := readEncryptedData(encAuthField)
	if err != nil {
		return 0, 0, asn1.BitString{}, nil, types.EncryptedData{}, err
	}
	return pvno, msgType, apOpts, []byte(ticketRaw), encAuth, nil
}

func unmarshalTicketDER(b []byte) (Ticket, error) {
	input := cryptobyte.String(b)
	var appBody, seq cryptobyte.String
	if !input.ReadASN1(&appBody, appTagTicket) || !appBody.ReadASN1(&seq, cbasn1.SEQUENCE) {
		return Ticket{}, asn1SyntaxErr("invalid Ticket APPLICATION/SEQUENCE wrapper")
	}
	var t Ticket
	if err := readExplicitInt(&seq, 0, &t.TktVNO); err != nil {
		return Ticket{}, err
	}
	realm, err := readExplicitKerberosString(&seq, 1)
	if err != nil {
		return Ticket{}, err
	}
	t.Realm = realm
	sname, err := readExplicitPrincipalName(&seq, 2)
	if err != nil {
		return Ticket{}, err
	}
	t.SName = sname
	var encField cryptobyte.String
	if !seq.ReadASN1(&encField, cbasn1.Tag(3).ContextSpecific().Constructed()) {
		return Ticket{}, asn1SyntaxErr("invalid Ticket enc-part wrapper")
	}
	encPart, err := readEncryptedData(encField)
	if err != nil {
		return Ticket{}, err
	}
	t.EncPart = encPart
	return t, nil
}

func readExplicitInt(seq *cryptobyte.String, tagNum cbasn1.Tag, dst *int) error {
	var field cryptobyte.String
	if !seq.ReadASN1(&field, tagNum.ContextSpecific().Constructed()) || !field.ReadASN1Integer(dst) {
		return asn1SyntaxErr("invalid explicit INTEGER field")
	}
	return nil
}

func readExplicitInt32(seq *cryptobyte.String, tagNum cbasn1.Tag, dst *int32) error {
	var field cryptobyte.String
	if !seq.ReadASN1(&field, tagNum.ContextSpecific().Constructed()) || !field.ReadASN1Integer(dst) {
		return asn1SyntaxErr("invalid explicit int32 field")
	}
	return nil
}

func readExplicitBitString(seq *cryptobyte.String, tagNum cbasn1.Tag) (asn1.BitString, error) {
	var field cryptobyte.String
	var bs asn1.BitString
	if !seq.ReadASN1(&field, tagNum.ContextSpecific().Constructed()) || !field.ReadASN1BitString(&bs) {
		return asn1.BitString{}, asn1SyntaxErr("invalid explicit BIT STRING field")
	}
	return bs, nil
}

func readKerberosStringValue(s *cryptobyte.String) (string, error) {
	var val cryptobyte.String
	var tag cbasn1.Tag
	if !s.ReadAnyASN1(&val, &tag) {
		return "", asn1SyntaxErr("invalid Kerberos string")
	}
	if tag != cbasn1.GeneralString && tag != cbasn1.PrintableString &&
		tag != cbasn1.IA5String && tag != cbasn1.UTF8String && tag != cbasn1.T61String {
		return "", asn1SyntaxErr("unexpected ASN.1 string tag")
	}
	return string(val), nil
}

func readExplicitKerberosString(seq *cryptobyte.String, tagNum cbasn1.Tag) (string, error) {
	var field cryptobyte.String
	if !seq.ReadASN1(&field, tagNum.ContextSpecific().Constructed()) {
		return "", asn1SyntaxErr("invalid explicit string wrapper")
	}
	return readKerberosStringValue(&field)
}

func readExplicitPrincipalName(seq *cryptobyte.String, tagNum cbasn1.Tag) (types.PrincipalName, error) {
	var field, pnSeq, nameSeq cryptobyte.String
	if !seq.ReadASN1(&field, tagNum.ContextSpecific().Constructed()) || !field.ReadASN1(&pnSeq, cbasn1.SEQUENCE) {
		return types.PrincipalName{}, asn1SyntaxErr("invalid PrincipalName wrapper")
	}
	var pn types.PrincipalName
	if err := readExplicitInt32(&pnSeq, 0, &pn.NameType); err != nil {
		return types.PrincipalName{}, err
	}
	var namesField cryptobyte.String
	if !pnSeq.ReadASN1(&namesField, cbasn1.Tag(1).ContextSpecific().Constructed()) ||
		!namesField.ReadASN1(&nameSeq, cbasn1.SEQUENCE) {
		return types.PrincipalName{}, asn1SyntaxErr("invalid PrincipalName name-string")
	}
	var parts []string
	for !nameSeq.Empty() {
		part, err := readKerberosStringValue(&nameSeq)
		if err != nil {
			return types.PrincipalName{}, err
		}
		parts = append(parts, part)
	}
	pn.NameString = parts
	return pn, nil
}

func readEncryptedData(field cryptobyte.String) (types.EncryptedData, error) {
	var seq cryptobyte.String
	if !field.ReadASN1(&seq, cbasn1.SEQUENCE) {
		return types.EncryptedData{}, asn1SyntaxErr("invalid EncryptedData SEQUENCE")
	}
	var ed types.EncryptedData
	if err := readExplicitInt32(&seq, 0, &ed.EType); err != nil {
		return types.EncryptedData{}, err
	}
	var kvnoField cryptobyte.String
	var hasKVNO bool
	if !seq.ReadOptionalASN1(&kvnoField, &hasKVNO, cbasn1.Tag(1).ContextSpecific().Constructed()) {
		return types.EncryptedData{}, asn1SyntaxErr("invalid EncryptedData kvno wrapper")
	}
	if hasKVNO {
		if !kvnoField.ReadASN1Integer(&ed.KVNO) {
			return types.EncryptedData{}, asn1SyntaxErr("invalid EncryptedData kvno INTEGER")
		}
	}
	var cipherField, cipherBytes cryptobyte.String
	if !seq.ReadASN1(&cipherField, cbasn1.Tag(2).ContextSpecific().Constructed()) ||
		!cipherField.ReadASN1(&cipherBytes, cbasn1.OCTET_STRING) {
		return types.EncryptedData{}, asn1SyntaxErr("invalid EncryptedData cipher OCTET STRING")
	}
	ed.Cipher = []byte(cipherBytes)
	return ed, nil
}
