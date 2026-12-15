//go:build windows

package sspi

import (
	"encoding/asn1"
	"errors"
	"fmt"
	"io"
	"math"
	"sync"
	"time"

	winsspi "github.com/alexbrainman/sspi"
	"github.com/alexbrainman/sspi/kerberos"
	"github.com/alexbrainman/sspi/negotiate"

	"github.com/otuschhoff/gokrb5/v9/gssapi"
	"github.com/otuschhoff/gokrb5/v9/types"
)

var (
	_ gssapi.ContextMechanism      = (*KerberosMechanism)(nil)
	_ gssapi.ContextMechanism      = (*NegotiateMechanism)(nil)
	_ gssapi.Context               = (*SecurityContext)(nil)
	_ gssapi.SplitMessageProtector = (*SecurityContext)(nil)
	_ io.Closer                    = (*SecurityContext)(nil)
)

type sspiClientContext interface {
	Update(token []byte) (bool, []byte, error)
	VerifyFlags() error
	Sizes() (uint32, uint32, uint32, uint32, error)
	Expiry() time.Time
	Release() error
	EncryptMessage(msg []byte, qop, seqno uint32) ([]byte, error)
	DecryptMessage(msg []byte, seqno uint32) (uint32, []byte, error)
	MakeSignature(msg []byte, qop, seqno uint32) ([]byte, error)
	VerifySignature(msg, token []byte, seqno uint32) (uint32, error)
}

// KerberosMechanism implements [gssapi.ContextMechanism] using Windows SSPI
// Kerberos credentials.
type KerberosMechanism struct {
	mu        sync.Mutex
	cfg       config
	useSPNEGO bool
	cred      *winsspi.Credentials
	ctx       sspiClientContext
	done      bool
}

// NewKerberosMechanism creates a new Windows SSPI Kerberos mechanism for a
// single context establishment exchange.
func NewKerberosMechanism(opts ...Option) (*KerberosMechanism, error) {
	return &KerberosMechanism{cfg: resolveConfig(opts)}, nil
}

// NegotiateMechanism implements [gssapi.ContextMechanism] using the Windows
// SSPI Negotiate (SPNEGO) security package.
type NegotiateMechanism struct {
	KerberosMechanism
}

// NewNegotiateMechanism creates a new Windows SSPI Negotiate mechanism for a
// single context establishment exchange.
func NewNegotiateMechanism(opts ...Option) (*NegotiateMechanism, error) {
	return &NegotiateMechanism{
		KerberosMechanism: KerberosMechanism{
			cfg:       resolveConfig(opts),
			useSPNEGO: true,
		},
	}, nil
}

// OID returns the Kerberos 5 or SPNEGO GSS-API mechanism OID.
func (m *KerberosMechanism) OID() asn1.ObjectIdentifier {
	if m.useSPNEGO {
		return gssapi.OIDSPNEGO.OID()
	}
	return gssapi.OIDKRB5.OID()
}

// InitSecContext advances the Windows SSPI client context exchange.
//
//nolint:ireturn // Implements gssapi.ContextMechanism.
func (m *KerberosMechanism) InitSecContext(
	target string,
	input []byte,
	_ ...gssapi.MechanismOption,
) ([]byte, gssapi.Context, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.done {
		return nil, nil, true, errors.New("sspi context is already established")
	}

	completed, outToken, err := m.advanceLocked(target, input)
	if err != nil {
		_ = m.releaseLocked()
		return nil, nil, false, err
	}
	if !completed {
		return outToken, nil, false, nil
	}
	secCtx, err := m.finalizeLocked()
	if err != nil {
		_ = m.releaseLocked()
		return nil, nil, false, err
	}
	return outToken, secCtx, true, nil
}

func (m *KerberosMechanism) acquireCredentialsLocked() (*winsspi.Credentials, error) {
	defer clear(m.cfg.password)

	switch {
	case m.useSPNEGO && m.cfg.useExplicitCreds:
		cred, err := negotiate.AcquireUserCredentials(m.cfg.domain, m.cfg.username, string(m.cfg.password))
		if err != nil {
			return nil, fmt.Errorf("acquire windows SSPI Negotiate user credentials: %w", err)
		}
		return cred, nil
	case m.useSPNEGO:
		cred, err := negotiate.AcquireCurrentUserCredentials()
		if err != nil {
			return nil, fmt.Errorf("acquire windows SSPI current-user Negotiate credentials: %w", err)
		}
		return cred, nil
	case m.cfg.useExplicitCreds:
		cred, err := kerberos.AcquireUserCredentials(m.cfg.domain, m.cfg.username, string(m.cfg.password))
		if err != nil {
			return nil, fmt.Errorf("acquire windows SSPI Kerberos user credentials: %w", err)
		}
		return cred, nil
	default:
		cred, err := kerberos.AcquireCurrentUserCredentials()
		if err != nil {
			return nil, fmt.Errorf("acquire windows SSPI current-user Kerberos credentials: %w", err)
		}
		return cred, nil
	}
}

func (m *KerberosMechanism) advanceLocked(target string, input []byte) (bool, []byte, error) {
	if m.ctx != nil {
		completed, outToken, err := m.ctx.Update(input)
		if err != nil {
			return false, nil, fmt.Errorf("update windows SSPI context: %w", err)
		}
		return completed, outToken, nil
	}

	cred, err := m.acquireCredentialsLocked()
	if err != nil {
		return false, nil, err
	}

	if m.useSPNEGO {
		clientCtx, tok, ctxErr := negotiate.NewClientContextWithFlags(cred, target, m.cfg.flags)
		if ctxErr != nil {
			_ = cred.Release()
			return false, nil, fmt.Errorf("initialize windows SSPI Negotiate context for %q: %w", target, ctxErr)
		}
		m.cred = cred
		m.ctx = clientCtx
		return false, tok, nil
	}

	clientCtx, done, tok, err := kerberos.NewClientContextWithFlags(cred, target, m.cfg.flags)
	if err != nil {
		_ = cred.Release()
		return false, nil, fmt.Errorf("initialize windows SSPI Kerberos context for %q: %w", target, err)
	}
	m.cred = cred
	m.ctx = clientCtx
	return done, tok, nil
}

func (m *KerberosMechanism) finalizeLocked() (*SecurityContext, error) {
	if m.cfg.verifyFlags {
		if err := m.ctx.VerifyFlags(); err != nil {
			return nil, fmt.Errorf("verify windows SSPI context flags: %w", err)
		}
	}
	_, _, _, securityTrailer, err := m.ctx.Sizes()
	if err != nil {
		return nil, fmt.Errorf("query windows SSPI context sizes: %w", err)
	}
	if securityTrailer == 0 || uint64(securityTrailer) > math.MaxInt {
		return nil, fmt.Errorf("invalid windows SSPI security trailer size %d", securityTrailer)
	}
	secCtx := &SecurityContext{
		cred:            m.cred,
		ctx:             m.ctx,
		securityTrailer: int(securityTrailer),
	}
	// Transfer ownership of SSPI handles to SecurityContext.
	m.cred = nil
	m.ctx = nil
	m.done = true
	return secCtx, nil
}

// AcceptSecContext is not supported by the client SSPI mechanism.
//
//nolint:ireturn // Implements gssapi.ContextMechanism.
func (m *KerberosMechanism) AcceptSecContext(
	_ []byte,
	_ ...gssapi.MechanismOption,
) ([]byte, gssapi.Context, bool, error) {
	return nil, nil, false, errors.New("windows SSPI client mechanism does not support AcceptSecContext")
}

// Close releases any SSPI handles still owned by m if context establishment
// was abandoned before completion.
func (m *KerberosMechanism) Close() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.releaseLocked()
}

func (m *KerberosMechanism) releaseLocked() error {
	clear(m.cfg.password)

	var errs []error
	if m.ctx != nil {
		if err := m.ctx.Release(); err != nil {
			errs = append(errs, fmt.Errorf("release SSPI context: %w", err))
		}
		m.ctx = nil
	}
	if m.cred != nil {
		if err := m.cred.Release(); err != nil {
			errs = append(errs, fmt.Errorf("release SSPI credentials: %w", err))
		}
		m.cred = nil
	}
	return errors.Join(errs...)
}

// SecurityContext wraps an established Windows SSPI context and
// implements [gssapi.Context], [gssapi.SplitMessageProtector], and [io.Closer].
type SecurityContext struct {
	mu              sync.Mutex
	cred            *winsspi.Credentials
	ctx             sspiClientContext
	securityTrailer int
	sendSeq         uint32
	recvSeq         uint32
	closed          bool
}

// Expiry returns the expiration time of the established SSPI context, or the
// zero time if c is nil or closed.
func (c *SecurityContext) Expiry() time.Time {
	if c == nil {
		return time.Time{}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed || c.ctx == nil {
		return time.Time{}
	}
	return c.ctx.Expiry()
}

// WrapOverhead returns the SSPI security trailer length in bytes, or 0 if c is nil.
func (c *SecurityContext) WrapOverhead() int {
	if c == nil {
		return 0
	}
	return c.securityTrailer
}

// WrapSplit encrypts message via Windows SSPI EncryptMessage and splits the
// resulting buffer into a security header and encrypted payload of equal length
// to message.
func (c *SecurityContext) WrapSplit(message []byte, confidential bool) ([]byte, []byte, error) {
	if c == nil {
		return nil, nil, errors.New("windows SSPI security context is nil")
	}
	if !confidential {
		return nil, nil, errors.New("windows SSPI WrapSplit requires confidential=true")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed || c.ctx == nil {
		return nil, nil, errors.New("windows SSPI security context is closed")
	}

	msgCopy := make([]byte, len(message))
	copy(msgCopy, message)
	defer clear(msgCopy)

	wrapped, err := c.ctx.EncryptMessage(msgCopy, 0, c.sendSeq)
	if err != nil {
		return nil, nil, fmt.Errorf("sspi EncryptMessage: %w", err)
	}
	hdrLen := len(wrapped) - len(message)
	if hdrLen <= 0 || hdrLen > c.securityTrailer {
		return nil, nil, fmt.Errorf(
			"sspi EncryptMessage produced header length %d (max security trailer %d)",
			hdrLen, c.securityTrailer,
		)
	}
	header := make([]byte, hdrLen)
	copy(header, wrapped[:hdrLen])
	payload := make([]byte, len(message))
	copy(payload, wrapped[hdrLen:])

	c.sendSeq++
	return header, payload, nil
}

// UnwrapSplit validates header length, decrypts header || payload via Windows
// SSPI DecryptMessage, rejects non-zero QOP, and returns the plaintext.
func (c *SecurityContext) UnwrapSplit(header, payload []byte) ([]byte, bool, error) {
	if c == nil {
		return nil, false, errors.New("windows SSPI security context is nil")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed || c.ctx == nil {
		return nil, false, errors.New("windows SSPI security context is closed")
	}
	if len(header) == 0 || len(header) > c.securityTrailer {
		return nil, false, fmt.Errorf(
			"invalid SSPI wrap header length %d (max %d)", len(header), c.securityTrailer,
		)
	}

	stream := make([]byte, len(header)+len(payload))
	copy(stream, header)
	copy(stream[len(header):], payload)
	defer clear(stream)

	qop, plaintext, err := c.ctx.DecryptMessage(stream, c.recvSeq)
	if err != nil {
		return nil, false, fmt.Errorf("sspi DecryptMessage: %w", err)
	}
	if qop != 0 {
		return nil, false, fmt.Errorf("unexpected SSPI DecryptMessage QOP %d, want 0", qop)
	}

	out := make([]byte, len(plaintext))
	copy(out, plaintext)
	c.recvSeq++
	return out, true, nil
}

// Wrap protects message and returns the concatenated header || payload token.
func (c *SecurityContext) Wrap(message []byte, confidential bool) ([]byte, error) {
	header, payload, err := c.WrapSplit(message, confidential)
	if err != nil {
		return nil, err
	}
	out := make([]byte, len(header)+len(payload))
	copy(out, header)
	copy(out[len(header):], payload)
	return out, nil
}

// Unwrap verifies and decrypts a concatenated header || payload token directly
// via Windows SSPI DecryptMessage without assuming a fixed header split offset.
func (c *SecurityContext) Unwrap(token []byte) ([]byte, bool, error) {
	if c == nil {
		return nil, false, errors.New("windows SSPI security context is nil")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed || c.ctx == nil {
		return nil, false, errors.New("windows SSPI security context is closed")
	}
	if len(token) == 0 {
		return nil, false, errors.New("sspi wrap token is empty")
	}

	stream := make([]byte, len(token))
	copy(stream, token)
	defer clear(stream)

	qop, plaintext, err := c.ctx.DecryptMessage(stream, c.recvSeq)
	if err != nil {
		return nil, false, fmt.Errorf("sspi DecryptMessage: %w", err)
	}
	if qop != 0 {
		return nil, false, fmt.Errorf("unexpected SSPI DecryptMessage QOP %d, want 0", qop)
	}

	out := make([]byte, len(plaintext))
	copy(out, plaintext)
	c.recvSeq++
	return out, true, nil
}

// GetMIC computes a Kerberos MIC signature via Windows SSPI MakeSignature.
func (c *SecurityContext) GetMIC(message []byte) ([]byte, error) {
	if c == nil {
		return nil, errors.New("windows SSPI security context is nil")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed || c.ctx == nil {
		return nil, errors.New("windows SSPI security context is closed")
	}
	sig, err := c.ctx.MakeSignature(message, 0, c.sendSeq)
	if err != nil {
		return nil, fmt.Errorf("sspi MakeSignature: %w", err)
	}
	c.sendSeq++
	return sig, nil
}

// VerifyMIC verifies a Kerberos MIC signature via Windows SSPI VerifySignature.
func (c *SecurityContext) VerifyMIC(message, token []byte) error {
	if c == nil {
		return errors.New("windows SSPI security context is nil")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed || c.ctx == nil {
		return errors.New("windows SSPI security context is closed")
	}
	qop, err := c.ctx.VerifySignature(message, token, c.recvSeq)
	if err != nil {
		return fmt.Errorf("sspi VerifySignature: %w", err)
	}
	if qop != 0 {
		return fmt.Errorf("unexpected SSPI VerifySignature QOP %d, want 0", qop)
	}
	c.recvSeq++
	return nil
}

// NegoExKey returns false because Windows SSPI does not export raw NEGOEX keys.
func (c *SecurityContext) NegoExKey() (types.EncryptionKey, bool) {
	return types.EncryptionKey{}, false
}

// NegoExVerifyKey returns false because Windows SSPI does not export raw NEGOEX keys.
func (c *SecurityContext) NegoExVerifyKey() (types.EncryptionKey, bool) {
	return types.EncryptionKey{}, false
}

// Close deterministically releases both the SSPI security context and
// credentials handles.
func (c *SecurityContext) Close() error {
	if c == nil {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return nil
	}
	c.closed = true
	var errs []error
	if c.ctx != nil {
		if err := c.ctx.Release(); err != nil {
			errs = append(errs, fmt.Errorf("release SSPI security context: %w", err))
		}
		c.ctx = nil
	}
	if c.cred != nil {
		if err := c.cred.Release(); err != nil {
			errs = append(errs, fmt.Errorf("release SSPI credentials: %w", err))
		}
		c.cred = nil
	}
	return errors.Join(errs...)
}
