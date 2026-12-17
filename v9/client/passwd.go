package client

import (
	"context"
	"fmt"

	"github.com/otuschhoff/gokrb5/v9/kadmin"
	"github.com/otuschhoff/gokrb5/v9/krberror"
	"github.com/otuschhoff/gokrb5/v9/messages"
)

// Kpasswd server response codes.
//
//nolint:revive // Preserve the published Kpasswd constant names.
const (
	KRB5_KPASSWD_SUCCESS             = 0
	KRB5_KPASSWD_MALFORMED           = 1
	KRB5_KPASSWD_HARDERROR           = 2
	KRB5_KPASSWD_AUTHERROR           = 3
	KRB5_KPASSWD_SOFTERROR           = 4
	KRB5_KPASSWD_ACCESSDENIED        = 5
	KRB5_KPASSWD_BAD_VERSION         = 6
	KRB5_KPASSWD_INITIAL_FLAG_NEEDED = 7
)

// ChangePasswd changes the password of the client to the value provided.
// The stored password is updated only after the server confirms the change.
func (cl *Client) ChangePasswd(newPasswd []byte) (bool, error) {
	return cl.ChangePasswdContext(context.Background(), newPasswd)
}

// ChangePasswdContext changes the client's password using ctx for cancellation
// and deadline propagation.
func (cl *Client) ChangePasswdContext(ctx context.Context, newPasswd []byte) (bool, error) {
	ASReq, err := messages.NewASReqForChgPasswd(cl.credentials.Domain(), cl.config, cl.credentials.CName())
	if err != nil {
		return false, fmt.Errorf("build AS-REQ for password change: %w", err)
	}
	ASRep, err := cl.ASExchangeContext(ctx, cl.credentials.Domain(), ASReq, 0)
	if err != nil {
		return false, err
	}
	defer ASRep.DecryptedEncPart.Key.Clear()

	msg, key, err := kadmin.ChangePasswdMsg(
		cl.credentials.CName(),
		cl.credentials.Domain(),
		newPasswd,
		ASRep.Ticket,
		ASRep.DecryptedEncPart.Key,
	)
	if err != nil {
		return false, krberror.Wrap(krberror.ErrKRBMsg, err, "build kpasswd request")
	}
	defer key.Clear()
	r, err := cl.sendToKPasswdContext(ctx, msg)
	if err != nil {
		return false, err
	}
	if r.IsKRBError {
		return false, r.KRBError
	}
	if err := r.Decrypt(key); err != nil {
		return false, fmt.Errorf("process protected kpasswd reply: %w", err)
	}
	if r.ResultCode != KRB5_KPASSWD_SUCCESS {
		return false, fmt.Errorf("error response from kadmin: code: %d; result: %s", r.ResultCode, r.Result)
	}
	cl.credentials.WithPassword(newPasswd)
	return true, nil
}

func (cl *Client) sendToKPasswd(msg kadmin.Request) (kadmin.Reply, error) {
	return cl.sendToKPasswdContext(context.Background(), msg)
}

func (cl *Client) sendToKPasswdContext(ctx context.Context, msg kadmin.Request) (kadmin.Reply, error) {
	var r kadmin.Reply
	realm := cl.credentials.Domain()
	b, err := msg.Marshal()
	if err != nil {
		return r, fmt.Errorf("marshal kpasswd request: %w", err)
	}
	tcp := len(b) > cl.config.LibDefaults.UDPPreferenceLimit
	kps, err := cl.config.GetKpasswdServersContext(ctx, realm, tcp)
	if err != nil {
		return r, fmt.Errorf("discover kpasswd servers: %w", err)
	}
	rb, err := cl.sendToServersContext(ctx, kps, realm, b, tcp)
	if err != nil {
		return r, err
	}
	if err := r.Unmarshal(rb); err != nil {
		return r, fmt.Errorf("decode kpasswd reply: %w", err)
	}
	return r, nil
}
