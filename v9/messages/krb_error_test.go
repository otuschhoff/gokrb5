package messages

import (
	"bytes"
	"encoding/asn1"
	"encoding/hex"
	"errors"
	"fmt"
	"reflect"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"

	"github.com/otuschhoff/gokrb5/v9/iana"
	"github.com/otuschhoff/gokrb5/v9/iana/errorcode"
	"github.com/otuschhoff/gokrb5/v9/iana/msgtype"
	"github.com/otuschhoff/gokrb5/v9/iana/nametype"
	"github.com/otuschhoff/gokrb5/v9/iana/ntstatus"
	"github.com/otuschhoff/gokrb5/v9/iana/patype"
	"github.com/otuschhoff/gokrb5/v9/internal/test/testdata"
	"github.com/otuschhoff/gokrb5/v9/krberror"
	"github.com/otuschhoff/gokrb5/v9/types"
)

func TestProcessUnmarshalReplyErrorRetainsClassificationAndCause(t *testing.T) {
	kdcError := NewKRBError(
		types.NewPrincipalName(2, "krbtgt/EXAMPLE.COM"),
		"EXAMPLE.COM",
		errorcode.KDC_ERR_PREAUTH_REQUIRED,
		"challenge",
	)
	wire, err := kdcError.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	structural := fmt.Errorf("outer decode context: %w", asn1.StructuralError{Msg: "unexpected application tag"})
	got := processUnmarshalReplyError(wire, structural)
	if typed, ok := errors.AsType[KRBError](got); !ok || typed.ErrorCode != kdcError.ErrorCode {
		t.Fatalf("wrapped structural KRB error = %v", got)
	}
	for _, tt := range []struct {
		name  string
		wire  []byte
		cause error
	}{
		{name: "invalid reply retains first decode error", wire: []byte{0}, cause: structural},
		{name: "non-structural error is not reclassified", wire: wire, cause: errors.New("first failure")},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got := processUnmarshalReplyError(tt.wire, tt.cause)
			if !errors.Is(got, tt.cause) {
				t.Fatalf("first cause lost: %v", got)
			}
		})
	}
}

func TestKRBErrorMethodData(t *testing.T) {
	want := types.PADataSequence{{PADataType: patype.PA_FX_COOKIE, PADataValue: []byte("cookie")}}
	b, err := asn1.Marshal(want)
	if err != nil {
		t.Fatal(err)
	}
	var k KRBError
	k.ErrorCode = errorcode.KDC_ERR_PREAUTH_REQUIRED
	k.EData = b
	got, err := k.MethodData()
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("MethodData = %#v, want %#v", got, want)
	}
	k.ErrorCode = errorcode.KDC_ERR_MORE_PREAUTH_DATA_REQUIRED
	if _, err := k.MethodData(); err != nil {
		t.Fatalf("KDC_ERR_MORE_PREAUTH_DATA_REQUIRED METHOD-DATA: %v", err)
	}
	k.ErrorCode = errorcode.KRB_ERR_GENERIC
	if _, err := k.MethodData(); err == nil {
		t.Fatal("non-preauth KRB-ERROR accepted as METHOD-DATA")
	}
	k.ErrorCode = errorcode.KDC_ERR_PREAUTH_REQUIRED
	b = append(b, 0)
	k.EData = b
	if _, err := k.MethodData(); err == nil {
		t.Fatal("METHOD-DATA with trailing bytes was accepted")
	}
}

func TestKRBErrorNTStatus(t *testing.T) {
	k := accountDisabledKRBError(t)
	status, ok := k.NTStatus()
	if !ok || status != ntstatus.STATUS_ACCOUNT_DISABLED {
		t.Fatalf("NTStatus = %v, %v", status, ok)
	}
	if !bytes.Contains([]byte(k.Error()), []byte("STATUS_ACCOUNT_DISABLED")) {
		t.Fatalf("Error text does not include NTSTATUS: %s", k.Error())
	}
	k.EData = []byte{0x30, 0x00}
	if _, ok := k.NTStatus(); ok {
		t.Fatal("invalid KERB-ERROR-DATA returned an NTSTATUS")
	}
}

func TestWrappedKRBErrorExposesNTStatus(t *testing.T) {
	want := accountDisabledKRBError(t)
	wrapped := krberror.Wrap(krberror.ErrKDC, want, "KDC rejected request")
	if _, ok := errors.AsType[KRBError](wrapped); !ok {
		t.Fatal("wrapped KRBError was not discoverable with errors.As")
	}
	typed, ok := errors.AsType[*krberror.Error](wrapped)
	if !ok {
		t.Fatal("wrapped error was not *krberror.Error")
	}
	status, ok := typed.NTStatus()
	if !ok || status != ntstatus.STATUS_ACCOUNT_DISABLED {
		t.Fatalf("wrapped NTStatus = %v, %v", status, ok)
	}
	if !bytes.Contains([]byte(wrapped.Error()), []byte("STATUS_ACCOUNT_DISABLED")) {
		t.Fatalf("wrapped error text does not include NTSTATUS: %s", wrapped.Error())
	}
}

func accountDisabledKRBError(t *testing.T) KRBError {
	t.Helper()
	var k KRBError
	k.ErrorCode = errorcode.KDC_ERR_CLIENT_REVOKED
	k.EData = mustDecodeHex(t, testdata.MSKILEKerbErrorDataAccountDisabled)
	return k
}

func mustDecodeHex(t *testing.T, value string) []byte {
	t.Helper()
	b, err := hex.DecodeString(value)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestUnmarshalMarshalKRBError(t *testing.T) {
	t.Parallel()
	var a KRBError
	b, err := hex.DecodeString(testdata.MarshaledKRB5error)
	if err != nil {
		t.Fatalf("Test vector read error: %v", err)
	}
	err = a.Unmarshal(b)
	if err != nil {
		t.Fatalf("Unmarshal error: %v", err)
	}
	// Parse the test time value into a time.Time type
	tt, _ := time.Parse(testdata.TEST_TIME_FORMAT, testdata.TEST_TIME)

	assert.Equal(t, iana.PVNO, a.PVNO, "PVNO is not as expected")
	assert.Equal(t, msgtype.KRB_ERROR, a.MsgType, "Message type is not as expected")
	assert.Equal(t, tt, a.CTime, "CTime not as expected")
	assert.Equal(t, 123456, a.Cusec, "Client microseconds not as expected")
	assert.Equal(t, tt, a.STime, "STime not as expected")
	assert.Equal(t, 123456, a.Susec, "Service microseconds not as expected")
	assert.Equal(t, errorcode.KRB_ERR_GENERIC, a.ErrorCode, "Error code not as expected")
	assert.Equal(t, testdata.TEST_REALM, a.CRealm, "CRealm not as expected")
	assert.Equal(t, nametype.KRB_NT_PRINCIPAL, a.CName.NameType, "CName NameType not as expected")
	assert.Equal(t, len(testdata.TEST_PRINCIPALNAME_NAMESTRING), len(a.CName.NameString),
		"CName does not have the expected number of NameStrings")
	assert.Equal(t, testdata.TEST_PRINCIPALNAME_NAMESTRING, a.CName.NameString, "CName entries not as expected")
	assert.Equal(t, testdata.TEST_REALM, a.Realm, "Realm not as expected")
	assert.Equal(t, nametype.KRB_NT_PRINCIPAL, a.SName.NameType, "Ticket SName NameType not as expected")
	assert.Equal(t, len(testdata.TEST_PRINCIPALNAME_NAMESTRING), len(a.SName.NameString),
		"Ticket SName does not have the expected number of NameStrings")
	assert.Equal(t, testdata.TEST_PRINCIPALNAME_NAMESTRING, a.SName.NameString,
		"Ticket SName name string entries not as expected")
	assert.Equal(t, "krb5data", a.EText, "EText not as expected")
	assert.Equal(t, []byte("krb5data"), a.EData, "EData not as expected")

	b2, err := a.Marshal()
	if err != nil {
		t.Errorf("error marshalling KRBError: %v", err)
	}
	assert.Equal(t, b, b2, "marshalled bytes not as expected")
}

func TestUnmarshalMarshalKRBError_optionalsNULL(t *testing.T) {
	t.Parallel()
	var a KRBError
	b, err := hex.DecodeString(testdata.MarshaledKRB5errorOptionalsNULL)
	if err != nil {
		t.Fatalf("Test vector read error: %v", err)
	}
	err = a.Unmarshal(b)
	if err != nil {
		t.Fatalf("Unmarshal error: %v", err)
	}
	// Parse the test time value into a time.Time type
	tt, _ := time.Parse(testdata.TEST_TIME_FORMAT, testdata.TEST_TIME)

	assert.Equal(t, iana.PVNO, a.PVNO, "PVNO is not as expected")
	assert.Equal(t, msgtype.KRB_ERROR, a.MsgType, "Message type is not as expected")
	assert.Equal(t, 123456, a.Cusec, "Client microseconds not as expected")
	assert.Equal(t, tt, a.STime, "STime not as expected")
	assert.Equal(t, 123456, a.Susec, "Service microseconds not as expected")
	assert.Equal(t, errorcode.KRB_ERR_GENERIC, a.ErrorCode, "Error code not as expected")
	assert.Equal(t, testdata.TEST_REALM, a.Realm, "Realm not as expected")
	assert.Equal(t, nametype.KRB_NT_PRINCIPAL, a.SName.NameType, "Ticket SName NameType not as expected")
	assert.Equal(t, len(testdata.TEST_PRINCIPALNAME_NAMESTRING), len(a.SName.NameString),
		"Ticket SName does not have the expected number of NameStrings")
	assert.Equal(t, testdata.TEST_PRINCIPALNAME_NAMESTRING, a.SName.NameString,
		"Ticket SName name string entries not as expected")

	b2, err := a.Marshal()
	if err != nil {
		t.Errorf("error marshalling KRBError: %v", err)
	}
	assert.Equal(t, b, b2, "marshalled bytes not as expected")
}
