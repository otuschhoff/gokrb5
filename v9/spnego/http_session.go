package spnego

import (
	"context"
	"encoding/asn1"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"sync"

	"github.com/otuschhoff/gokrb5/v9/client"
	"github.com/otuschhoff/gokrb5/v9/gssapi"
)

const (
	defaultMaxBootstrapExchanges = 5
	defaultMaxBootstrapBodyBytes = 4096
)

var (
	// ErrConnectionChanged reports that the underlying TCP connection changed
	// after a connection-bound HTTP SPNEGO session was established.
	ErrConnectionChanged = errors.New("HTTP SPNEGO session underlying connection changed")
	// ErrMutualAuthRequired reports that the server completed an HTTP SPNEGO
	// bootstrap response without completing mutual authentication.
	ErrMutualAuthRequired = errors.New("HTTP SPNEGO server did not complete mutual authentication")
	// ErrBootstrapResponseTooLarge reports that a 401 bootstrap response body
	// exceeded the configured maximum size.
	ErrBootstrapResponseTooLarge = errors.New("HTTP SPNEGO bootstrap response body exceeded maximum size")
)

type httpSessionConfig struct {
	maxExchanges      int
	maxBodyBytes      int64
	requireMutualAuth bool
	krb5Options       KRB5TokenAPREQOptions
	hasKRB5Options    bool
}

// HTTPSessionOption configures [BootstrapHTTPSession] and [BootstrapKerberosHTTPSession].
type HTTPSessionOption func(*httpSessionConfig)

// WithMaxBootstrapExchanges sets the maximum number of HTTP round trips
// permitted while bootstrapping a connection-bound SPNEGO session (default: 5).
func WithMaxBootstrapExchanges(n int) HTTPSessionOption {
	return func(c *httpSessionConfig) {
		if n > 0 {
			c.maxExchanges = n
		}
	}
}

// WithMaxBootstrapBodyBytes sets the maximum number of bytes drained from a
// 401 bootstrap response body (default: 4096).
func WithMaxBootstrapBodyBytes(n int64) HTTPSessionOption {
	return func(c *httpSessionConfig) {
		if n > 0 {
			c.maxBodyBytes = n
		}
	}
}

// WithRequireMutualAuth controls whether HTTP bootstrap completion fails if
// the server did not complete mutual authentication (default: true).
func WithRequireMutualAuth(required bool) HTTPSessionOption {
	return func(c *httpSessionConfig) {
		c.requireMutualAuth = required
	}
}

// WithKerberosOptions sets explicit Kerberos GSS-API options for
// [BootstrapKerberosHTTPSession].
func WithKerberosOptions(options KRB5TokenAPREQOptions) HTTPSessionOption {
	return func(c *httpSessionConfig) {
		c.krb5Options = options
		c.hasKRB5Options = true
	}
}

func defaultHTTPSessionConfig() httpSessionConfig {
	return httpSessionConfig{
		maxExchanges:      defaultMaxBootstrapExchanges,
		maxBodyBytes:      defaultMaxBootstrapBodyBytes,
		requireMutualAuth: true,
	}
}

// HTTPSession represents a connection-bound HTTP SPNEGO session whose GSS
// security context is tied to a specific underlying [net.Conn].
type HTTPSession struct {
	httpClient *http.Client
	conn       net.Conn
	context    gssapi.Context
	mu         sync.Mutex
	closed     bool
}

// Context returns the established GSS security context.
//
//nolint:ireturn // Returns the mechanism-supplied gssapi.Context.
func (s *HTTPSession) Context() gssapi.Context {
	if s == nil {
		return nil
	}
	return s.context
}

// Conn returns the underlying [net.Conn] bound to this session.
func (s *HTTPSession) Conn() net.Conn {
	if s == nil {
		return nil
	}
	return s.conn
}

// Do executes req on the connection bound to s. If the HTTP transport uses a
// different underlying [net.Conn], Do closes the response body and fails closed
// with [ErrConnectionChanged] without replaying the request.
func (s *HTTPSession) Do(req *http.Request) (*http.Response, error) {
	if s == nil {
		return nil, errors.New("HTTP SPNEGO session is nil")
	}
	if req == nil {
		return nil, errors.New("HTTP request is nil")
	}
	s.mu.Lock()
	closed := s.closed
	s.mu.Unlock()
	if closed {
		return nil, errors.New("HTTP SPNEGO session is closed")
	}

	resp, usedConn, err := doTracedRequest(s.httpClient, req)
	if err != nil {
		return nil, fmt.Errorf("send connection-bound SPNEGO HTTP request: %w", err)
	}
	if s.conn != nil && usedConn != s.conn {
		return nil, errors.Join(ErrConnectionChanged, resp.Body.Close())
	}
	return resp, nil
}

// Close releases resources associated with the session's security context if
// the context implements [io.Closer].
func (s *HTTPSession) Close() error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	secCtx := s.context
	s.mu.Unlock()

	if closer, ok := secCtx.(io.Closer); ok {
		if err := closer.Close(); err != nil {
			return fmt.Errorf("close HTTP SPNEGO security context: %w", err)
		}
	}
	return nil
}

type sessionBootstrapState struct {
	mechanism     gssapi.ContextMechanism
	negotiator    *Negotiator
	context       gssapi.Context
	done          bool
	boundConn     net.Conn
	authorization string
	sentToken     bool
}

func (st *sessionBootstrapState) closeHandles() {
	closeIfCloser(st.context)
	closeIfCloser(st.mechanism)
	st.context = nil
	st.mechanism = nil
}

func (st *sessionBootstrapState) reset(factory ContextMechanismFactory) error {
	st.closeHandles()
	mech := factory()
	if mech == nil {
		return errors.New("SPNEGO mechanism factory returned nil")
	}
	st.mechanism = mech
	st.negotiator = NewNegotiator(mech)
	st.done = false
	st.boundConn = nil
	st.authorization = ""
	st.sentToken = false
	return nil
}

// BootstrapHTTPSession establishes a connection-bound HTTP SPNEGO session using
// a generic [ContextMechanismFactory] (such as Kerberos, SSPI, PKU2U, or NEGOEX).
//
// reqFactory is called once per HTTP exchange to construct a fresh request.
// The caller's *http.Client is shallow-copied and never mutated.
func BootstrapHTTPSession(
	ctx context.Context,
	httpClient *http.Client,
	reqFactory func(context.Context) (*http.Request, error),
	target string,
	factory ContextMechanismFactory,
	opts ...HTTPSessionOption,
) (*HTTPSession, *http.Response, error) {
	cfg := defaultHTTPSessionConfig()
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	return bootstrapHTTPSessionWithConfig(ctx, httpClient, reqFactory, target, factory, cfg)
}

func bootstrapHTTPSessionWithConfig(
	ctx context.Context,
	httpClient *http.Client,
	reqFactory func(context.Context) (*http.Request, error),
	target string,
	factory ContextMechanismFactory,
	cfg httpSessionConfig,
) (*HTTPSession, *http.Response, error) {
	if reqFactory == nil {
		return nil, nil, errors.New("HTTP request factory is nil")
	}
	if factory == nil {
		return nil, nil, errors.New("SPNEGO mechanism factory is required")
	}

	clonedClient := cloneBootstrapHTTPClient(httpClient)
	var state sessionBootstrapState
	if err := state.reset(factory); err != nil {
		return nil, nil, err
	}

	for range cfg.maxExchanges {
		session, resp, done, stepErr := runBootstrapIteration(
			ctx, clonedClient, reqFactory, target, factory, &state, cfg,
		)
		if stepErr != nil {
			state.closeHandles()
			return nil, nil, stepErr
		}
		if done {
			closeIfCloser(state.mechanism)
			return session, resp, nil
		}
	}

	state.closeHandles()
	return nil, nil, fmt.Errorf("HTTP SPNEGO bootstrap exceeded %d exchanges", cfg.maxExchanges)
}

func runBootstrapIteration(
	ctx context.Context,
	clonedClient *http.Client,
	reqFactory func(context.Context) (*http.Request, error),
	target string,
	factory ContextMechanismFactory,
	state *sessionBootstrapState,
	cfg httpSessionConfig,
) (*HTTPSession, *http.Response, bool, error) {
	resp, roundConn, err := doTracedBootstrapRequest(ctx, clonedClient, reqFactory, state.authorization)
	if err != nil {
		return nil, nil, false, err
	}
	if state.boundConn != nil && roundConn != state.boundConn {
		if drainErr := drainBoundedBody(resp.Body, cfg.maxBodyBytes); drainErr != nil {
			return nil, nil, false, drainErr
		}
		if resetErr := state.reset(factory); resetErr != nil {
			return nil, nil, false, resetErr
		}
		return nil, nil, false, nil
	}
	if state.boundConn == nil {
		state.boundConn = roundConn
	}
	session, done, stepErr := advanceBootstrapRound(clonedClient, resp, target, state, cfg)
	if stepErr != nil {
		return nil, nil, false, stepErr
	}
	if !done {
		return nil, nil, false, nil
	}
	return session, resp, true, nil
}

func cloneBootstrapHTTPClient(httpClient *http.Client) *http.Client {
	var cloned http.Client
	if httpClient != nil {
		cloned = *httpClient
	}
	cloned.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	return &cloned
}

func doTracedRequest(httpClient *http.Client, req *http.Request) (*http.Response, net.Conn, error) {
	var roundConn net.Conn
	var mu sync.Mutex
	trace := &httptrace.ClientTrace{
		GotConn: func(info httptrace.GotConnInfo) {
			mu.Lock()
			roundConn = info.Conn
			mu.Unlock()
		},
	}
	tracedReq := req.WithContext(httptrace.WithClientTrace(req.Context(), trace))
	// #nosec G704 -- Caller supplies the destination and transport.
	resp, err := httpClient.Do(tracedReq)
	if err != nil {
		return nil, nil, fmt.Errorf("execute traced HTTP request: %w", err)
	}
	mu.Lock()
	conn := roundConn
	mu.Unlock()
	return resp, conn, nil
}

func doTracedBootstrapRequest(
	ctx context.Context,
	httpClient *http.Client,
	reqFactory func(context.Context) (*http.Request, error),
	authorization string,
) (*http.Response, net.Conn, error) {
	req, err := reqFactory(ctx)
	if err != nil {
		return nil, nil, fmt.Errorf("build HTTP SPNEGO bootstrap request: %w", err)
	}
	if req == nil {
		return nil, nil, errors.New("HTTP SPNEGO bootstrap request factory returned nil")
	}
	if authorization != "" {
		req.Header.Set(HTTPHeaderAuthRequest, authorization)
	}
	resp, conn, err := doTracedRequest(httpClient, req)
	if err != nil {
		return nil, nil, fmt.Errorf("send HTTP SPNEGO bootstrap request: %w", err)
	}
	return resp, conn, nil
}

func advanceBootstrapRound(
	httpClient *http.Client,
	resp *http.Response,
	target string,
	state *sessionBootstrapState,
	cfg httpSessionConfig,
) (*HTTPSession, bool, error) {
	challenge, challengePresent, err := decodeNegotiateHeader(resp.Header.Get(HTTPHeaderAuthResponse))
	if err != nil {
		return nil, false, errors.Join(err, resp.Body.Close())
	}

	if resp.StatusCode != http.StatusUnauthorized {
		return finishBootstrapSession(httpClient, resp, target, state, challenge, challengePresent, cfg)
	}

	if drainErr := drainBoundedBody(resp.Body, cfg.maxBodyBytes); drainErr != nil {
		return nil, false, drainErr
	}
	if !challengePresent {
		return nil, false, errors.New("HTTP 401 response did not include a Negotiate challenge")
	}
	if state.sentToken && len(challenge) == 0 {
		return nil, false, errors.New("HTTP SPNEGO authentication rejected by server")
	}

	input := challenge
	if !state.sentToken {
		input = nil
	}
	output, secCtx, done, stepErr := state.negotiator.InitSecContext(target, input)
	if stepErr != nil {
		return nil, false, fmt.Errorf("advance HTTP SPNEGO bootstrap: %w", stepErr)
	}
	state.context = secCtx
	state.done = done
	if len(output) == 0 {
		return nil, false, errors.New("HTTP SPNEGO mechanism produced no token for 401 challenge")
	}
	state.authorization = HTTPHeaderAuthResponseValueKey + " " + base64.StdEncoding.EncodeToString(output)
	state.sentToken = true
	return nil, false, nil
}

func finishBootstrapSession(
	httpClient *http.Client,
	resp *http.Response,
	target string,
	state *sessionBootstrapState,
	challenge []byte,
	challengePresent bool,
	cfg httpSessionConfig,
) (*HTTPSession, bool, error) {
	if !state.sentToken {
		if cfg.requireMutualAuth {
			return nil, false, errors.Join(ErrMutualAuthRequired, resp.Body.Close())
		}
		return &HTTPSession{httpClient: httpClient, conn: state.boundConn, context: state.context}, true, nil
	}

	if challengePresent && len(challenge) > 0 {
		output, secCtx, done, err := state.negotiator.InitSecContext(target, challenge)
		if err != nil {
			return nil, false, errors.Join(fmt.Errorf("verify HTTP SPNEGO mutual response: %w", err), resp.Body.Close())
		}
		if len(output) > 0 {
			return nil, false, errors.Join(
				errors.New("HTTP SPNEGO mechanism requested another round after non-401 response"),
				resp.Body.Close(),
			)
		}
		state.context = secCtx
		state.done = done
	}

	if cfg.requireMutualAuth && (!state.done || state.context == nil) {
		return nil, false, errors.Join(ErrMutualAuthRequired, resp.Body.Close())
	}
	return &HTTPSession{httpClient: httpClient, conn: state.boundConn, context: state.context}, true, nil
}

func drainBoundedBody(body io.ReadCloser, maxBytes int64) error {
	n, readErr := io.Copy(io.Discard, io.LimitReader(body, maxBytes+1))
	closeErr := body.Close()
	if readErr != nil {
		return errors.Join(fmt.Errorf("read bootstrap response body: %w", readErr), closeErr)
	}
	if n > maxBytes {
		return errors.Join(ErrBootstrapResponseTooLarge, closeErr)
	}
	if closeErr != nil {
		return fmt.Errorf("close bootstrap response body: %w", closeErr)
	}
	return nil
}

func closeIfCloser(v any) {
	if closer, ok := v.(io.Closer); ok {
		_ = closer.Close()
	}
}

// BootstrapKerberosHTTPSession establishes a connection-bound HTTP SPNEGO
// session backed by a Kerberos [*client.Client].
func BootstrapKerberosHTTPSession(
	ctx context.Context,
	httpClient *http.Client,
	reqFactory func(context.Context) (*http.Request, error),
	krb5Cl *client.Client,
	spn string,
	opts ...HTTPSessionOption,
) (*HTTPSession, *http.Response, error) {
	if krb5Cl == nil {
		return nil, nil, errors.New("kerberos client is nil")
	}
	cfg := defaultHTTPSessionConfig()
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	krbOpts := cfg.krb5Options
	if !cfg.hasKRB5Options {
		krbOpts = KRB5TokenAPREQOptions{
			GSSAPIFlags: []int{
				gssapi.ContextFlagMutual,
				gssapi.ContextFlagInteg,
				gssapi.ContextFlagConf,
			},
		}
	}
	if cfg.requireMutualAuth && !contextFlagSet(krbOpts.GSSAPIFlags, gssapi.ContextFlagMutual) {
		krbOpts.GSSAPIFlags = append(append([]int(nil), krbOpts.GSSAPIFlags...), gssapi.ContextFlagMutual)
	}
	factory := func() gssapi.ContextMechanism {
		return &kerberosContextMechanism{
			ctx:     ctx,
			client:  krb5Cl,
			options: krbOpts,
		}
	}
	return bootstrapHTTPSessionWithConfig(ctx, httpClient, reqFactory, spn, factory, cfg)
}

type kerberosContextMechanism struct {
	ctx       context.Context
	client    *client.Client
	options   KRB5TokenAPREQOptions
	initiator *SPNEGO
}

func (m *kerberosContextMechanism) OID() asn1.ObjectIdentifier {
	if len(m.options.MechTypes) > 0 {
		return append(asn1.ObjectIdentifier(nil), m.options.MechTypes[0]...)
	}
	return gssapi.OIDKRB5.OID()
}

//nolint:ireturn // Implements gssapi.ContextMechanism.
func (m *kerberosContextMechanism) InitSecContext(
	target string,
	input []byte,
	_ ...gssapi.MechanismOption,
) ([]byte, gssapi.Context, bool, error) {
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

//nolint:ireturn // Implements gssapi.ContextMechanism.
func (m *kerberosContextMechanism) AcceptSecContext(
	_ []byte,
	_ ...gssapi.MechanismOption,
) ([]byte, gssapi.Context, bool, error) {
	return nil, nil, false, errors.New("kerberosContextMechanism does not implement acceptor")
}
