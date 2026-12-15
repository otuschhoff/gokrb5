package spnego

import (
	"context"
	"encoding/asn1"
	"errors"
	"fmt"

	"github.com/otuschhoff/gokrb5/v9/client"
	"github.com/otuschhoff/gokrb5/v9/gssapi"
)

var _ gssapi.ContextMechanism = (*KerberosMechanism)(nil)

// KerberosMechanism implements [gssapi.ContextMechanism] for client-side raw
// GSS-API Kerberos 5 (RFC 4121) context establishment backed by a
// [*client.Client].
type KerberosMechanism struct {
	ctx       context.Context
	client    *client.Client
	options   KRB5TokenAPREQOptions
	initiator *SPNEGO
}

// NewKerberosMechanism creates a new client-side Kerberos 5
// [gssapi.ContextMechanism] using [context.Background].
func NewKerberosMechanism(cl *client.Client, options KRB5TokenAPREQOptions) *KerberosMechanism {
	return NewKerberosMechanismWithContext(context.Background(), cl, options)
}

// NewKerberosMechanismWithContext creates a new client-side Kerberos 5
// [gssapi.ContextMechanism] using ctx for KDC and credential operations.
func NewKerberosMechanismWithContext(
	ctx context.Context,
	cl *client.Client,
	options KRB5TokenAPREQOptions,
) *KerberosMechanism {
	if ctx == nil {
		ctx = context.Background()
	}
	return &KerberosMechanism{
		ctx:     ctx,
		client:  cl,
		options: options,
	}
}

// OID returns the configured Kerberos 5 GSS-API mechanism OID.
func (m *KerberosMechanism) OID() asn1.ObjectIdentifier {
	if len(m.options.MechTypes) > 0 {
		return append(asn1.ObjectIdentifier(nil), m.options.MechTypes[0]...)
	}
	return gssapi.OIDKRB5.OID()
}

// InitSecContext advances the client-side Kerberos 5 context exchange.
// On the first call (empty input), it returns the raw GSS-API KRB5 AP-REQ
// token. When mutual authentication is requested, the peer's raw GSS-API KRB5
// AP-REP token is passed on the second call, returning the established
// [gssapi.Context] and done=true.
//
//nolint:ireturn // Implements gssapi.ContextMechanism.
func (m *KerberosMechanism) InitSecContext(
	target string,
	input []byte,
	_ ...gssapi.MechanismOption,
) ([]byte, gssapi.Context, bool, error) {
	if m == nil || m.client == nil {
		return nil, nil, false, errors.New("kerberos context mechanism client is nil")
	}
	if len(input) == 0 {
		m.initiator = NewInitiatorWithOptions(m.client, target, m.options)
		if err := m.initiator.AcquireCredContext(m.ctx); err != nil {
			return nil, nil, false, err
		}
		ct, err := m.initiator.InitSecContextContext(m.ctx)
		if err != nil {
			return nil, nil, false, err
		}
		spnegoTok, ok := ct.(*SPNEGOToken)
		if !ok || spnegoTok == nil {
			return nil, nil, false, errors.New("unexpected non-SPNEGO Kerberos initial token")
		}
		mechBytes := spnegoTok.NegTokenInit.MechTokenBytes
		secCtx := m.initiator.SecurityContext()
		return mechBytes, secCtx, secCtx != nil, nil
	}
	if m.initiator == nil {
		return nil, nil, false, errors.New("kerberos context mechanism not initialized")
	}
	var respTok SPNEGOToken
	respTok.Resp = true
	respTok.NegTokenResp = mechanismResponse(NegStateAcceptCompleted, m.OID(), input)
	ok, _, status := m.initiator.ContinueSecContext(&respTok)
	if !ok || status.Code != gssapi.StatusComplete {
		return nil, nil, false, fmt.Errorf("verify Kerberos AP-REP: %w", status)
	}
	return nil, m.initiator.SecurityContext(), true, nil
}

// AcceptSecContext is not supported by the client-side KerberosMechanism.
//
//nolint:ireturn // Implements gssapi.ContextMechanism.
func (m *KerberosMechanism) AcceptSecContext(
	_ []byte,
	_ ...gssapi.MechanismOption,
) ([]byte, gssapi.Context, bool, error) {
	return nil, nil, false, errors.New("kerberos mechanism does not implement acceptor")
}
