// Package messages implements Kerberos 5 message types and methods.
package messages

import (
	"errors"
	"fmt"
	"time"

	"github.com/jcmturner/gofork/encoding/asn1"

	"github.com/otuschhoff/gokrb5/v9/iana"
	"github.com/otuschhoff/gokrb5/v9/iana/asnapptag"
	"github.com/otuschhoff/gokrb5/v9/iana/errorcode"
	"github.com/otuschhoff/gokrb5/v9/iana/msgtype"
	"github.com/otuschhoff/gokrb5/v9/iana/ntstatus"
	"github.com/otuschhoff/gokrb5/v9/internal/asn1tools"
	"github.com/otuschhoff/gokrb5/v9/krberror"
	"github.com/otuschhoff/gokrb5/v9/types"
)

// KRBError implements RFC 4120 KRB_ERROR: https://tools.ietf.org/html/rfc4120#section-5.9.1.
type KRBError struct {
	PVNO      int                 `asn1:"explicit,tag:0"`
	MsgType   int                 `asn1:"explicit,tag:1"`
	CTime     time.Time           `asn1:"generalized,optional,explicit,tag:2"`
	Cusec     int                 `asn1:"optional,explicit,tag:3"`
	STime     time.Time           `asn1:"generalized,explicit,tag:4"`
	Susec     int                 `asn1:"explicit,tag:5"`
	ErrorCode int32               `asn1:"explicit,tag:6"`
	CRealm    string              `asn1:"generalstring,optional,explicit,tag:7"`
	CName     types.PrincipalName `asn1:"optional,explicit,tag:8"`
	Realm     string              `asn1:"generalstring,explicit,tag:9"`
	SName     types.PrincipalName `asn1:"explicit,tag:10"`
	EText     string              `asn1:"generalstring,optional,explicit,tag:11"`
	EData     []byte              `asn1:"optional,explicit,tag:12"`
}

// NewKRBError creates a new KRBError.
func NewKRBError(sname types.PrincipalName, realm string, code int32, etext string) KRBError {
	t := time.Now().UTC()
	const microsecondsPerSecond = int64(time.Second / time.Microsecond)
	var client types.PrincipalName
	return KRBError{
		PVNO:      iana.PVNO,
		MsgType:   msgtype.KRB_ERROR,
		CTime:     time.Time{},
		Cusec:     0,
		STime:     t,
		Susec:     int(t.UnixNano()/int64(time.Microsecond) - t.Unix()*microsecondsPerSecond),
		ErrorCode: code,
		CRealm:    "",
		CName:     client,
		SName:     sname,
		Realm:     realm,
		EText:     etext,
		EData:     nil,
	}
}

// Unmarshal bytes b into the KRBError struct.
func (k *KRBError) Unmarshal(b []byte) error {
	_, err := asn1.UnmarshalWithParams(b, k, fmt.Sprintf("application,explicit,tag:%v", asnapptag.KRBError))
	if err != nil {
		return krberror.Errorf(err, krberror.EncodingError, "KRB_ERROR unmarshal error")
	}
	expectedMsgType := msgtype.KRB_ERROR
	if k.MsgType != expectedMsgType {
		return krberror.NewErrorf(
			krberror.KRBMsgError, "message ID does not indicate a KRB_ERROR. Expected: %v; Actual: %v",
			expectedMsgType, k.MsgType,
		)
	}
	return nil
}

// Marshal a KRBError into bytes.
func (k *KRBError) Marshal() ([]byte, error) {
	b, err := asn1.Marshal(*k)
	if err != nil {
		return b, krberror.Errorf(err, krberror.EncodingError, "error marshaling KRBError")
	}
	b = asn1tools.AddASNAppTag(b, asnapptag.KRBError)
	return b, nil
}

// Error method implementing error interface on KRBError struct.
func (k KRBError) Error() string {
	etxt := "KRB Error: " + errorcode.Lookup(k.ErrorCode)
	if k.EText != "" {
		etxt = fmt.Sprintf("%s - %s", etxt, k.EText)
	}
	if status, ok := k.NTStatus(); ok {
		etxt = fmt.Sprintf("%s - %s", etxt, status)
	}
	return etxt
}

// MethodData decodes e-data as METHOD-DATA for pre-authentication errors.
func (k KRBError) MethodData() (types.PADataSequence, error) {
	if k.ErrorCode != errorcode.KDC_ERR_PREAUTH_REQUIRED &&
		k.ErrorCode != errorcode.KDC_ERR_PREAUTH_FAILED &&
		k.ErrorCode != errorcode.KDC_ERR_MORE_PREAUTH_DATA_REQUIRED &&
		k.ErrorCode != errorcode.KDC_ERR_PREAUTH_EXPIRED {
		return nil, fmt.Errorf("KRB-ERROR code %d does not carry METHOD-DATA", k.ErrorCode)
	}
	var methodData types.PADataSequence
	rest, err := asn1.Unmarshal(k.EData, &methodData)
	if err != nil {
		return nil, fmt.Errorf("decode KRB-ERROR METHOD-DATA: %w", err)
	}
	if len(rest) != 0 {
		return nil, fmt.Errorf("decode KRB-ERROR METHOD-DATA: %d trailing bytes", len(rest))
	}
	return methodData, nil
}

// KerbErrorData decodes the singular MS-KILE KERB-ERROR-DATA value. The
// result is a slice for API compatibility with other typed-data consumers.
func (k KRBError) KerbErrorData() ([]types.KerbErrorData, error) {
	var data types.KerbErrorData
	if err := data.Unmarshal(k.EData); err != nil {
		return nil, fmt.Errorf("decode KRB-ERROR-DATA: %w", err)
	}
	return []types.KerbErrorData{data}, nil
}

// NTStatus returns the first extended NTSTATUS carried in KERB-ERROR-DATA.
func (k KRBError) NTStatus() (ntstatus.Code, bool) {
	data, err := k.KerbErrorData()
	if err != nil {
		return 0, false
	}
	for i := range data {
		ext, err := data[i].GetKerbExtError()
		if err == nil {
			return ext.Status, true
		}
	}
	return 0, false
}

func processUnmarshalReplyError(b []byte, err error) error {
	if _, ok := errors.AsType[asn1.StructuralError](err); ok {
		var krberr KRBError
		if decodeErr := krberr.Unmarshal(b); decodeErr == nil {
			return krberr
		}
	}
	return krberror.Errorf(err, krberror.EncodingError, "failed to unmarshal KDC's reply")
}
