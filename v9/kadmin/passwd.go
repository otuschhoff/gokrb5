// Package kadmin provides Kerberos administration capabilities.
package kadmin

import (
	"errors"
	"fmt"

	"github.com/otuschhoff/gokrb5/v9/crypto"
	"github.com/otuschhoff/gokrb5/v9/krberror"
	"github.com/otuschhoff/gokrb5/v9/messages"
	"github.com/otuschhoff/gokrb5/v9/types"
)

// ChangePasswdMsg builds a password-change request and returns its reply decryption key.
func ChangePasswdMsg(
	cname types.PrincipalName,
	realm string,
	password []byte,
	tkt messages.Ticket,
	sessionKey types.EncryptionKey,
) (Request, types.EncryptionKey, error) {
	var (
		r Request
		k types.EncryptionKey
	)

	chgpasswd := ChangePasswdData{
		NewPasswd: append([]byte(nil), password...),
		TargName:  cname,
		TargRealm: realm,
	}
	defer clear(chgpasswd.NewPasswd)
	chpwdb, err := chgpasswd.Marshal()
	if err != nil {
		err = krberror.Wrap(krberror.ErrKRBMsg, err, "error marshaling change passwd data")
		return r, k, err
	}
	defer clear(chpwdb)

	// Generate authenticator
	auth, err := types.NewAuthenticator(realm, cname)
	if err != nil {
		err = krberror.Wrap(krberror.ErrKRBMsg, err, "error generating new authenticator")
		return r, k, err
	}
	etype, err := crypto.GetEtype(sessionKey.KeyType)
	if err != nil {
		err = krberror.Wrap(krberror.ErrKRBMsg, err, "error generating subkey etype")
		return r, k, err
	}
	err = auth.GenerateSeqNumberAndSubKey(etype.GetETypeID(), etype.GetKeyByteSize())
	if err != nil {
		err = krberror.Wrap(krberror.ErrKRBMsg, err, "error generating subkey")
		return r, k, err
	}
	k = auth.SubKey

	if len(tkt.SName.NameString) == 0 {
		return r, k, errors.New("build kpasswd AP-REQ: ticket service principal is missing")
	}
	APreq, err := messages.NewAPReq(tkt, sessionKey, auth)
	if err != nil {
		return r, k, fmt.Errorf("build kpasswd AP-REQ: %w", err)
	}

	kpriv := newChangePasswdKRBPriv(chpwdb, auth)
	err = kpriv.EncryptEncPart(k)
	if err != nil {
		err = krberror.Wrap(krberror.ErrEncrypting, err, "error encrypting change passwd data")
		return r, k, err
	}

	r = Request{
		APREQ:   APreq,
		KRBPriv: kpriv,
	}
	return r, k, err
}

func newChangePasswdKRBPriv(data []byte, auth types.Authenticator) messages.KRBPriv {
	var part messages.EncKrbPrivPart
	part.UserData = data
	part.Timestamp = auth.CTime
	part.Usec = auth.Cusec
	part.SequenceNumber = auth.SeqNumber
	return messages.NewKRBPriv(part)
}
