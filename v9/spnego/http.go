package spnego

import (
	"container/list"
	"crypto/rand"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/otuschhoff/gokrb5/v9/client"
	"github.com/otuschhoff/gokrb5/v9/config"
	"github.com/otuschhoff/gokrb5/v9/credentials"
	"github.com/otuschhoff/gokrb5/v9/gssapi"
	"github.com/otuschhoff/gokrb5/v9/iana/nametype"
	"github.com/otuschhoff/gokrb5/v9/keytab"
	"github.com/otuschhoff/gokrb5/v9/krberror"
	"github.com/otuschhoff/gokrb5/v9/service"
	"github.com/otuschhoff/gokrb5/v9/types"
)

// Client side functionality //

// Client will negotiate authentication with a server using SPNEGO.
type Client struct {
	*http.Client
	krb5Client *client.Client
	spn        string
	options    KRB5TokenAPREQOptions
	contexts   sync.Map
	contextMu  sync.RWMutex
	context    gssapi.Context
}

type redirectErr struct {
	reqTarget *http.Request
}

func (e redirectErr) Error() string {
	return fmt.Sprintf("redirect to %v", e.reqTarget.URL)
}

// ContextMechanismFactory creates a fresh mechanism for one HTTP
// authentication exchange.
type ContextMechanismFactory func() gssapi.ContextMechanism

// NegotiatingClient performs multi-round SPNEGO authentication using generic
// context mechanisms such as NEGOEX/PKU2U.
type NegotiatingClient struct {
	*http.Client
	target  string
	factory ContextMechanismFactory
	mu      sync.RWMutex
	context gssapi.Context
}

// NewNegotiatingClient creates an HTTP client for a generic SPNEGO mechanism.
func NewNegotiatingClient(httpClient *http.Client, target string, factory ContextMechanismFactory) *NegotiatingClient {
	if httpClient == nil {
		httpClient = new(http.Client)
	}
	var client NegotiatingClient
	client.Client = httpClient
	client.target = target
	client.factory = factory
	return &client
}

// Context returns the most recently established security context.
//
//nolint:ireturn // The context belongs to the configured mechanism.
func (client *NegotiatingClient) Context() gssapi.Context {
	client.mu.RLock()
	defer client.mu.RUnlock()
	return client.context
}

const (
	maxHTTPNegotiateRounds = 10
	maxHTTPRedirects       = 10
	responseDrainLimit     = 4096
	negotiateHeaderParts   = 2
)

type httpNegotiation struct {
	negotiator    *Negotiator
	context       gssapi.Context
	done          bool
	authorization string
	cookie        *http.Cookie
}

// Do performs an HTTP request and follows the Negotiate challenge exchange.
func (client *NegotiatingClient) Do(request *http.Request) (*http.Response, error) {
	if request == nil {
		return nil, errors.New("HTTP request is nil")
	}
	if client.factory == nil {
		return nil, errors.New("SPNEGO mechanism factory is required")
	}
	mechanism := client.factory()
	if mechanism == nil {
		return nil, errors.New("SPNEGO mechanism factory returned nil")
	}
	var exchange httpNegotiation
	exchange.negotiator = NewNegotiator(mechanism)
	for attempt := range maxHTTPNegotiateRounds {
		current, err := exchange.requestForRound(request, attempt)
		if err != nil {
			return nil, err
		}
		// #nosec G704 -- The caller supplies the destination and transport.
		response, err := client.Client.Do(current)
		if err != nil {
			return response, fmt.Errorf("send Negotiate HTTP request: %w", err)
		}
		exchange.rememberCookie(response)
		challenge, challengePresent, err := decodeNegotiateHeader(response.Header.Get(HTTPHeaderAuthResponse))
		if err != nil {
			return nil, errors.Join(err, response.Body.Close())
		}
		if response.StatusCode != http.StatusUnauthorized {
			return client.finishNegotiation(response, &exchange, challenge)
		}
		stepErr := exchange.continueNegotiation(client.target, response.Body, challenge, challengePresent)
		if stepErr != nil {
			return nil, stepErr
		}
	}
	return nil, errors.New("HTTP SPNEGO authentication exceeded 10 round trips")
}

func (exchange *httpNegotiation) requestForRound(request *http.Request, attempt int) (*http.Request, error) {
	current, err := cloneNegotiationRequest(request, attempt)
	if err != nil {
		return nil, err
	}
	if exchange.authorization != "" {
		current.Header.Set(HTTPHeaderAuthRequest, exchange.authorization)
	}
	if exchange.cookie != nil {
		current.AddCookie(exchange.cookie)
	}
	return current, nil
}

func (client *NegotiatingClient) finishNegotiation(
	response *http.Response,
	exchange *httpNegotiation,
	challenge []byte,
) (*http.Response, error) {
	if err := exchange.verifyFinalChallenge(client.target, challenge); err != nil {
		return nil, errors.Join(err, response.Body.Close())
	}
	if exchange.done {
		client.mu.Lock()
		client.context = exchange.context
		client.mu.Unlock()
	}
	return response, nil
}

func (exchange *httpNegotiation) verifyFinalChallenge(target string, challenge []byte) error {
	if len(challenge) > 0 {
		output, ctx, complete, err := exchange.negotiator.InitSecContext(target, challenge)
		if err != nil {
			return err
		}
		if len(output) != 0 || !complete {
			return errors.New("HTTP server sent an incomplete final SPNEGO token")
		}
		exchange.context, exchange.done = ctx, complete
	}
	if exchange.authorization != "" && !exchange.done {
		return errors.New("HTTP server completed without mutual SPNEGO authentication")
	}
	return nil
}

func (exchange *httpNegotiation) continueNegotiation(
	target string,
	body io.ReadCloser,
	challenge []byte,
	challengePresent bool,
) error {
	if !challengePresent {
		return errors.Join(errors.New("HTTP 401 response does not advertise Negotiate"), body.Close())
	}
	output, ctx, complete, err := exchange.negotiator.InitSecContext(target, challenge)
	if err != nil {
		return errors.Join(err, body.Close())
	}
	if ctx != nil {
		exchange.context = ctx
	}
	exchange.done = complete
	if len(output) == 0 {
		return errors.Join(errors.New("SPNEGO mechanism produced no HTTP continuation token"), body.Close())
	}
	if discardErr := discardAndClose(body); discardErr != nil {
		return fmt.Errorf("discard HTTP 401 response: %w", discardErr)
	}
	exchange.authorization = HTTPHeaderAuthResponseValueKey + " " + base64.StdEncoding.EncodeToString(output)
	return nil
}

func (exchange *httpNegotiation) rememberCookie(response *http.Response) {
	for _, cookie := range response.Cookies() {
		if cookie.Name == contextHTTPExchangeCookie && cookie.MaxAge >= 0 {
			exchange.cookie = cookie
			return
		}
	}
}

func cloneNegotiationRequest(request *http.Request, attempt int) (*http.Request, error) {
	if request == nil {
		return nil, errors.New("HTTP request is nil")
	}
	clone := request.Clone(request.Context())
	clone.Header = request.Header.Clone()
	if clone.Header == nil {
		clone.Header = make(http.Header)
	}
	if attempt == 0 {
		return clone, nil
	}
	if err := replayRequestBody(request, clone); err != nil {
		return nil, err
	}
	return clone, nil
}

func decodeNegotiateHeader(value string) ([]byte, bool, error) {
	fields := strings.Fields(value)
	if len(fields) == 0 || !strings.EqualFold(fields[0], HTTPHeaderAuthResponseValueKey) {
		return nil, false, nil
	}
	if len(fields) == 1 {
		return nil, true, nil
	}
	if len(fields) != negotiateHeaderParts {
		return nil, true, errors.New("invalid HTTP Negotiate challenge")
	}
	decoded, err := base64.StdEncoding.DecodeString(fields[1])
	if err != nil {
		return nil, true, fmt.Errorf("decode HTTP Negotiate challenge: %w", err)
	}
	return decoded, true, nil
}

// NewClient returns a SPNEGO enabled HTTP client.
// Be careful when passing in the *http.Client if it is beginning reused in multiple calls to this function.
// Ensure reuse of the provided *http.Client is for the same user as a session cookie may have been added to
// http.Client's cookie jar.
// Incorrect reuse of the provided *http.Client could lead to access to the wrong user's session.
func NewClient(krb5Cl *client.Client, httpCl *http.Client, spn string) *Client {
	return NewClientWithOptions(krb5Cl, httpCl, spn, defaultKerberosTokenOptions())
}

// NewClientWithOptions returns an SPNEGO HTTP client with explicit GSS options.
// The caller's *http.Client is shallow-copied so its Jar and CheckRedirect are
// not mutated in place.
func NewClientWithOptions(
	krb5Cl *client.Client,
	httpCl *http.Client,
	spn string,
	options KRB5TokenAPREQOptions,
) *Client {
	var cloned http.Client
	if httpCl != nil {
		cloned = *httpCl
	}
	// Add a cookie jar if there isn't one
	if cloned.Jar == nil {
		cloned.Jar, _ = cookiejar.New(nil)
	}
	// Add a CheckRedirect function that will execute any function already defined and then error with a redirectErr
	f := cloned.CheckRedirect
	cloned.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if f != nil {
			err := f(req, via)
			if err != nil {
				return err
			}
		}
		return redirectErr{reqTarget: req}
	}
	var result Client
	result.Client = &cloned
	result.krb5Client = krb5Cl
	result.spn = spn
	result.options = options
	return &result
}

// Context returns the most recently established mutual Kerberos security context.
//
//nolint:ireturn // Preserve the published return type.
func (c *Client) Context() gssapi.Context {
	c.contextMu.RLock()
	defer c.contextMu.RUnlock()
	return c.context
}

// Do is the SPNEGO enabled HTTP client's equivalent of the http.Client's Do method.
func (c *Client) Do(req *http.Request) (*http.Response, error) {
	if req == nil {
		return nil, errors.New("HTTP request is nil")
	}
	return c.do(req, 0, 0)
}

// Get is the SPNEGO enabled HTTP client's equivalent of the http.Client's Get method.
func (c *Client) Get(url string) (*http.Response, error) {
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		return nil, fmt.Errorf("create HTTP GET request: %w", err)
	}
	return c.Do(req)
}

// Post is the SPNEGO enabled HTTP client's equivalent of the http.Client's Post method.
func (c *Client) Post(url, contentType string, body io.Reader) (*http.Response, error) {
	req, err := http.NewRequest(http.MethodPost, url, body)
	if err != nil {
		return nil, fmt.Errorf("create HTTP POST request: %w", err)
	}
	req.Header.Set("Content-Type", contentType)
	return c.Do(req)
}

// PostForm is the SPNEGO enabled HTTP client's equivalent of the http.Client's PostForm method.
func (c *Client) PostForm(url string, data url.Values) (*http.Response, error) {
	return c.Post(url, "application/x-www-form-urlencoded", strings.NewReader(data.Encode()))
}

// Head is the SPNEGO enabled HTTP client's equivalent of the http.Client's Head method.
func (c *Client) Head(url string) (*http.Response, error) {
	req, err := http.NewRequest(http.MethodHead, url, nil)
	if err != nil {
		return nil, fmt.Errorf("create HTTP HEAD request: %w", err)
	}
	return c.Do(req)
}

func (c *Client) setContext(context gssapi.Context) {
	c.contextMu.Lock()
	c.context = context
	c.contextMu.Unlock()
}

func (c *Client) do(req *http.Request, redirects, challenges int) (*http.Response, error) {
	// #nosec G704 -- This client intentionally sends caller-selected requests.
	resp, err := c.Client.Do(req)
	if err != nil {
		if redirect, ok := errors.AsType[redirectErr](err); ok {
			return c.followRedirect(req, resp, redirect.reqTarget, redirects)
		}
		return resp, fmt.Errorf("send SPNEGO HTTP request: %w", err)
	}
	if respUnauthorizedNegotiate(resp) {
		return c.retryUnauthorized(req, resp, redirects, challenges)
	}
	if ierr := c.verifyMutualResponse(req, resp); ierr != nil {
		return resp, ierr
	}
	return resp, nil
}

func (c *Client) followRedirect(
	req *http.Request,
	resp *http.Response,
	target *http.Request,
	redirects int,
) (*http.Response, error) {
	if err := c.verifyMutualResponse(req, resp); err != nil {
		return resp, err
	}
	target.Header.Del(HTTPHeaderAuthRequest)
	if redirects >= maxHTTPRedirects-1 {
		return resp, errors.New("stopped after 10 redirects")
	}
	if target.Body != nil {
		if err := replayRequestBody(req, target); err != nil {
			return resp, err
		}
	}
	return c.do(target, redirects+1, 0)
}

func (c *Client) retryUnauthorized(
	req *http.Request,
	resp *http.Response,
	redirects, challenges int,
) (*http.Response, error) {
	if challenges >= maxHTTPNegotiateRounds-1 {
		return resp, errors.New("HTTP SPNEGO authentication exceeded 10 round trips")
	}
	c.setContext(nil)
	spnegoContext, err := setSPNEGOHeaderWithOptions(c.krb5Client, req, c.spn, c.options)
	if err != nil {
		return resp, err
	}
	c.contexts.Store(req, spnegoContext)
	defer c.contexts.Delete(req)
	if err := discardAndClose(resp.Body); err != nil {
		return nil, fmt.Errorf("discard HTTP 401 response: %w", err)
	}
	if err := replayRequestBody(req, req); err != nil {
		return nil, err
	}
	return c.do(req, redirects, challenges+1)
}

func replayRequestBody(source, target *http.Request) error {
	if source.Body == nil || source.Body == http.NoBody {
		return nil
	}
	if source.GetBody == nil {
		return errors.New("HTTP request body cannot be replayed during SPNEGO authentication")
	}
	body, err := source.GetBody()
	if err != nil {
		return fmt.Errorf("replay HTTP request body: %w", err)
	}
	target.Body = body
	return nil
}

func discardAndClose(body io.ReadCloser) error {
	_, readErr := io.Copy(io.Discard, io.LimitReader(body, responseDrainLimit))
	closeErr := body.Close()
	if readErr != nil {
		if closeErr != nil {
			return fmt.Errorf("read response body: %w (close also failed: %w)", readErr, closeErr)
		}
		return fmt.Errorf("read response body: %w", readErr)
	}
	if closeErr != nil {
		return fmt.Errorf("close response body: %w", closeErr)
	}
	return nil
}

func (c *Client) verifyMutualResponse(req *http.Request, resp *http.Response) error {
	pending, ok := c.contexts.LoadAndDelete(req)
	if !ok || !contextFlagSet(c.options.GSSAPIFlags, gssapi.ContextFlagMutual) {
		return nil
	}
	responseToken, present, err := responseSPNEGOToken(resp)
	if err != nil {
		return err
	}
	if !present {
		return errors.New("server did not return a mutual-authentication token")
	}
	spnegoContext, ok := pending.(*SPNEGO)
	if !ok {
		return errors.New("pending mutual-authentication context has invalid type")
	}
	authenticated, _, status := spnegoContext.ContinueSecContext(&responseToken)
	if !authenticated || status.Code != gssapi.StatusComplete {
		return fmt.Errorf("server mutual authentication failed: %w", status)
	}
	securityContext := spnegoContext.SecurityContext()
	if securityContext == nil {
		return errors.New("server mutual authentication completed without a security context")
	}
	c.setContext(securityContext)
	return nil
}

func respUnauthorizedNegotiate(resp *http.Response) bool {
	if resp.StatusCode == http.StatusUnauthorized {
		if resp.Header.Get(HTTPHeaderAuthResponse) == HTTPHeaderAuthResponseValueKey {
			return true
		}
	}
	return false
}

func setRequestSPN(r *http.Request) (types.PrincipalName, error) {
	return setRequestSPNWithCanonicalize(r, true)
}

func setRequestSPNWithCanonicalize(r *http.Request, canonicalize bool) (types.PrincipalName, error) {
	if r == nil || r.URL == nil {
		return types.PrincipalName{}, errors.New("HTTP request or URL is nil")
	}
	host := strings.TrimSuffix(r.URL.Host, ".")
	port := ""
	if strings.LastIndex(r.URL.Host, ":") > strings.LastIndex(r.URL.Host, "]") {
		var err error
		host, port, err = net.SplitHostPort(host)
		if err != nil {
			return types.PrincipalName{}, fmt.Errorf("split HTTP host and port: %w", err)
		}
	}
	if canonicalize && net.ParseIP(host) == nil {
		if name, err := net.DefaultResolver.LookupCNAME(r.Context(), host); err == nil {
			if candidate := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(name)), "."); candidate != "" &&
				net.ParseIP(candidate) == nil {
				// Underlying canonical name should be used for SPN
				host = candidate
			}
		}
	}
	host = strings.TrimSuffix(host, ".")
	if port != "" {
		r.Host = fmt.Sprintf("%s:%s", host, port)
	} else {
		r.Host = host
	}
	return types.NewPrincipalName(nametype.KRB_NT_PRINCIPAL, "HTTP/"+host), nil
}

// SetSPNEGOHeader gets the service ticket and sets it as the SPNEGO authorization header on HTTP request object.
// To auto generate the SPN from the request object pass a null string "".
func SetSPNEGOHeader(cl *client.Client, r *http.Request, spn string) error {
	_, err := setSPNEGOHeaderWithOptions(cl, r, spn, defaultKerberosTokenOptions())
	return err
}

// SetSPNEGOHeaderWithOptions sets a SPNEGO Authorization header and returns
// the initiating context so callers can verify a mutual-authentication reply.
func SetSPNEGOHeaderWithOptions(
	cl *client.Client,
	r *http.Request,
	spn string,
	options KRB5TokenAPREQOptions,
) (*SPNEGO, error) {
	return setSPNEGOHeaderWithOptions(cl, r, spn, options)
}

func setSPNEGOHeaderWithOptions(
	cl *client.Client,
	r *http.Request,
	spn string,
	options KRB5TokenAPREQOptions,
) (*SPNEGO, error) {
	if r == nil {
		return nil, errors.New("HTTP request is nil")
	}
	if cl == nil {
		return nil, errors.New("kerberos client is nil")
	}
	if contextFlagSet(options.GSSAPIFlags, gssapi.ContextFlagDCEStyle) {
		return nil, errors.New("DCE-style context exchange is not supported over HTTP")
	}
	if spn == "" {
		eagerCanonicalize := cl.Config() != nil &&
			cl.Config().LibDefaults.DNSCanonicalizeHostnameMode() == config.DNSCanonicalizeTrue
		pn, err := setRequestSPNWithCanonicalize(r, eagerCanonicalize)
		if err != nil {
			return nil, err
		}
		spn = pn.PrincipalNameString()
	}
	cl.Log("using SPN %s", spn)
	s := NewInitiatorWithOptions(cl, spn, options)
	err := s.AcquireCredContext(r.Context())
	if err != nil {
		return nil, fmt.Errorf("could not acquire client credential: %w", err)
	}
	st, err := s.InitSecContextContext(r.Context())
	if err != nil {
		return nil, fmt.Errorf("could not initialize context: %w", err)
	}
	nb, err := st.Marshal()
	if err != nil {
		return nil, krberror.Errorf(err, krberror.EncodingError, "could not marshal SPNEGO")
	}
	hs := "Negotiate " + base64.StdEncoding.EncodeToString(nb)
	if r.Header == nil {
		r.Header = make(http.Header)
	}
	r.Header.Set(HTTPHeaderAuthRequest, hs)
	return s, nil
}

func responseSPNEGOToken(resp *http.Response) (SPNEGOToken, bool, error) {
	var token SPNEGOToken
	if resp == nil {
		return token, false, errors.New("HTTP response is nil")
	}
	scheme, payload, present := strings.Cut(resp.Header.Get(HTTPHeaderAuthResponse), " ")
	if !present || scheme != HTTPHeaderAuthResponseValueKey {
		return token, false, nil
	}
	b, err := base64.StdEncoding.DecodeString(payload)
	if err != nil {
		return SPNEGOToken{}, false, fmt.Errorf("invalid SPNEGO response encoding: %w", err)
	}
	if err := token.Unmarshal(b); err != nil {
		return SPNEGOToken{}, false, fmt.Errorf("invalid SPNEGO response token: %w", err)
	}
	return token, true, nil
}

// Service side functionality //

// contextKey is the type of SPNEGO context keys, avoiding built-in type collisions.
type contextKey string

const (
	// spnegoNegTokenRespKRBAcceptCompleted avoids encoding the fixed success response.
	spnegoNegTokenRespKRBAcceptCompleted = "Negotiate oRQwEqADCgEAoQsGCSqGSIb3EgECAg=="
	// spnegoNegTokenRespReject is the fixed rejection header for failed authentication.
	// #nosec G101 -- the encoded response contains only the public SPNEGO reject state.
	spnegoNegTokenRespReject = "Negotiate oQcwBaADCgEC"
	// spnegoNegTokenRespIncompleteKRB5 - Response token specifying incomplete context and KRB5 as the supported mechtype.
	spnegoNegTokenRespIncompleteKRB5 = "Negotiate oRQwEqADCgEBoQsGCSqGSIb3EgECAg=="
	// sessionCredentials is the session value key holding the credentials.Identity object.
	// #nosec G101 -- this names the session entry; the credentials are stored separately.
	sessionCredentials = "github.com/otuschhoff/gokrb5/v9/sessionCredentials"
	// ctxCredentials is the SPNEGO context key holding the credentials.Identity object.
	// #nosec G101 -- this is a context lookup key, not the associated value.
	ctxCredentials contextKey = "github.com/otuschhoff/gokrb5/v9/ctxCredentials"
	// HTTPHeaderAuthRequest is the header that will hold authn/z information.
	HTTPHeaderAuthRequest = "Authorization"
	// HTTPHeaderAuthResponse is the header that will hold SPNEGO data from the server.
	HTTPHeaderAuthResponse = "WWW-Authenticate"
	// HTTPHeaderAuthResponseValueKey is the key in the auth header for SPNEGO.
	HTTPHeaderAuthResponseValueKey = "Negotiate"
	// UnauthorizedMsg is the message returned in the body when authentication fails.
	UnauthorizedMsg = "Unauthorised.\n"
	// defaultReplayCacheMaxEntries bounds the default middleware replay cache
	// to prevent unbounded memory growth under authenticator floods.
	defaultReplayCacheMaxEntries = 65536
)

// SPNEGOKRB5Authenticate is a Kerberos SPNEGO authentication HTTP handler wrapper.
//
//nolint:revive // Preserve the published middleware name.
func SPNEGOKRB5Authenticate(inner http.Handler, kt *keytab.Keytab, settings ...service.Option) http.Handler {
	handlerSettings := make([]service.Option, 0, len(settings)+1)
	handlerSettings = append(handlerSettings, service.ReplayCache(service.NewReplayCacheWithLimit(0, defaultReplayCacheMaxEntries)))
	handlerSettings = append(handlerSettings, settings...)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		spnego := kerberosServiceForRequest(r.RemoteAddr, kt, handlerSettings)
		id, err := getSessionCredentials(spnego, r)
		if err == nil && id.Authenticated() {
			// There is an established session so bypass auth and serve
			spnego.Log("%s - SPNEGO request served under session %s", r.RemoteAddr, id.SessionID())
			inner.ServeHTTP(w, credentials.AddToHTTPRequestContext(&id, r))
			return
		}

		st, err := getAuthorizationNegotiationHeaderAsSPNEGOToken(spnego, r, w)
		if st == nil || err != nil {
			// response to client and logging handled in function above so just return
			return
		}

		if id := acceptKerberosRequest(spnego, st, r, w); id != nil {
			inner.ServeHTTP(w, credentials.AddToHTTPRequestContext(id, r))
		}
	})
}

func kerberosServiceForRequest(addr string, kt *keytab.Keytab, settings []service.Option) *SPNEGO {
	h, err := types.GetHostAddress(addr)
	if err != nil {
		spnego := NewAcceptor(kt, settings...)
		spnego.Log("%s - SPNEGO could not parse client address: %v", addr, err)
		return spnego
	}
	// Explicit settings can override the address derived from the request.
	return NewAcceptor(kt, append([]service.Option{service.ClientAddress(h)}, settings...)...)
}

func acceptKerberosRequest(
	spnego *SPNEGO,
	token *SPNEGOToken,
	r *http.Request,
	w http.ResponseWriter,
) *credentials.Credentials {
	res := spnego.Accept(token)
	switch res.Status.Code {
	case gssapi.StatusContinueNeeded:
		spnegoNegotiateKRB5MechType(spnego, w, "%s - SPNEGO GSS-API continue needed", r.RemoteAddr)
		return nil
	case gssapi.StatusComplete:
	default:
		spnegoResponseReject(spnego, w, "%s - SPNEGO validation error: %v", r.RemoteAddr, res.Status)
		return nil
	}
	if !res.Accepted {
		spnegoResponseReject(spnego, w, "%s - SPNEGO Kerberos authentication failed", r.RemoteAddr)
		return nil
	}
	id := res.Identity
	if id == nil {
		spnegoResponseReject(spnego, w, "%s - SPNEGO authenticated context is missing credentials", r.RemoteAddr)
		return nil
	}
	if err := newSession(spnego, r, w, id); err != nil {
		return nil
	}
	spnegoResponseAcceptCompleted(
		spnego, w, "%s %s@%s - SPNEGO authentication succeeded", r.RemoteAddr, id.UserName(), id.Domain(),
	)
	return id
}

type contextHTTPExchange struct {
	mu         sync.Mutex
	id         string
	negotiator *Negotiator
	expires    time.Time
	elem       *list.Element
}

const (
	contextHTTPExchangeCookie = "gokrb5_spnego_exchange"
	contextHTTPExchangeTTL    = 2 * time.Minute
	contextHTTPExchangeIDSize = 16
	maxContextHTTPExchanges   = 4096
)

type contextHTTPExchanges struct {
	mu      sync.Mutex
	active  map[string]*contextHTTPExchange
	order   *list.List
	factory ContextMechanismFactory
}

func (exchanges *contextHTTPExchanges) deleteExchange(id string) {
	exchanges.mu.Lock()
	defer exchanges.mu.Unlock()
	if ex, ok := exchanges.active[id]; ok {
		if ex.elem != nil && exchanges.order != nil {
			exchanges.order.Remove(ex.elem)
			ex.elem = nil
		}
		delete(exchanges.active, id)
	}
}

func (exchanges *contextHTTPExchanges) evictExpiredLocked(now time.Time) {
	if exchanges.order == nil {
		return
	}
	for front := exchanges.order.Front(); front != nil; {
		next := front.Next()
		ex, ok := front.Value.(*contextHTTPExchange)
		if !ok || now.After(ex.expires) {
			exchanges.order.Remove(front)
			if ok {
				ex.elem = nil
				delete(exchanges.active, ex.id)
			}
			front = next
			continue
		}
		break
	}
}

// SPNEGOContextAuthenticate authenticates HTTP requests with a generic,
// multi-round SPNEGO mechanism. The factory must return a fresh mechanism.
//
//nolint:revive // Preserve the published middleware name.
func SPNEGOContextAuthenticate(inner http.Handler, factory ContextMechanismFactory) http.Handler {
	exchanges := contextHTTPExchanges{
		active:  make(map[string]*contextHTTPExchange),
		order:   list.New(),
		factory: factory,
	}
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		input, present, err := decodeNegotiateHeader(request.Header.Get(HTTPHeaderAuthRequest))
		if err != nil || !present || len(input) == 0 {
			writer.Header().Set(HTTPHeaderAuthResponse, HTTPHeaderAuthResponseValueKey)
			http.Error(writer, UnauthorizedMsg, http.StatusUnauthorized)
			return
		}
		if exchanges.factory == nil {
			http.Error(writer, UnauthorizedMsg, http.StatusUnauthorized)
			return
		}
		exchangeID, exchange := exchanges.loadOrStart(writer, request, time.Now())
		if exchange == nil {
			http.Error(writer, UnauthorizedMsg, http.StatusUnauthorized)
			return
		}
		if creds, authenticated := exchanges.advance(writer, request, exchangeID, exchange, input); authenticated {
			inner.ServeHTTP(writer, credentials.AddToHTTPRequestContext(creds, request))
		}
	})
}

func (exchanges *contextHTTPExchanges) loadOrStart(
	writer http.ResponseWriter,
	request *http.Request,
	now time.Time,
) (string, *contextHTTPExchange) {
	var cookieID string
	if cookie, err := request.Cookie(contextHTTPExchangeCookie); err == nil {
		cookieID = cookie.Value
	}

	exchanges.mu.Lock()
	exchanges.evictExpiredLocked(now)
	if cookieID != "" {
		if ex, ok := exchanges.active[cookieID]; ok {
			exchanges.mu.Unlock()
			return cookieID, ex
		}
	}
	exchanges.mu.Unlock()

	mechanism := exchanges.factory()
	if mechanism == nil {
		return "", nil
	}
	var idBytes [contextHTTPExchangeIDSize]byte
	if _, err := rand.Read(idBytes[:]); err != nil {
		return "", nil
	}
	exchangeID := hex.EncodeToString(idBytes[:])
	exchange := &contextHTTPExchange{
		id:         exchangeID,
		negotiator: NewNegotiator(mechanism),
		expires:    now.Add(contextHTTPExchangeTTL),
	}

	exchanges.mu.Lock()
	if exchanges.active == nil {
		exchanges.active = make(map[string]*contextHTTPExchange)
	}
	if exchanges.order == nil {
		exchanges.order = list.New()
	}
	exchanges.evictExpiredLocked(now)
	for len(exchanges.active) >= maxContextHTTPExchanges {
		front := exchanges.order.Front()
		if front == nil {
			break
		}
		exchanges.order.Remove(front)
		if oldest, ok := front.Value.(*contextHTTPExchange); ok {
			oldest.elem = nil
			delete(exchanges.active, oldest.id)
		}
	}
	exchange.elem = exchanges.order.PushBack(exchange)
	exchanges.active[exchangeID] = exchange
	exchanges.mu.Unlock()

	http.SetCookie(writer, contextHTTPExchangeCookieForRequest(request, exchangeID, int(contextHTTPExchangeTTL.Seconds())))
	return exchangeID, exchange
}

func (exchanges *contextHTTPExchanges) advance(
	writer http.ResponseWriter,
	request *http.Request,
	exchangeID string,
	exchange *contextHTTPExchange,
	input []byte,
) (*credentials.Credentials, bool) {
	exchange.mu.Lock()
	output, ctx, done, stepErr := exchange.negotiator.AcceptSecContext(input)
	exchange.mu.Unlock()
	if stepErr != nil {
		exchanges.deleteExchange(exchangeID)
		expireContextHTTPExchangeCookie(writer, request)
		writer.Header().Set(HTTPHeaderAuthResponse, HTTPHeaderAuthResponseValueKey)
		http.Error(writer, UnauthorizedMsg, http.StatusUnauthorized)
		return nil, false
	}
	responseHeader := HTTPHeaderAuthResponseValueKey
	if len(output) > 0 {
		responseHeader += " " + base64.StdEncoding.EncodeToString(output)
	}
	writer.Header().Set(HTTPHeaderAuthResponse, responseHeader)
	if !done {
		http.Error(writer, UnauthorizedMsg, http.StatusUnauthorized)
		return nil, false
	}
	exchanges.deleteExchange(exchangeID)
	expireContextHTTPExchangeCookie(writer, request)
	credentialContext, ok := ctx.(interface {
		Credentials() *credentials.Credentials
	})
	if !ok || credentialContext.Credentials() == nil {
		http.Error(writer, UnauthorizedMsg, http.StatusUnauthorized)
		return nil, false
	}
	return credentialContext.Credentials(), true
}

func contextHTTPExchangeCookieForRequest(request *http.Request, value string, maxAge int) *http.Cookie {
	// #nosec G124 -- Secure is set for TLS requests; plaintext HTTP remains supported.
	var cookie http.Cookie
	cookie.Name = contextHTTPExchangeCookie
	cookie.Value = value
	cookie.Path = "/"
	cookie.MaxAge = maxAge
	cookie.HttpOnly = true
	cookie.SameSite = http.SameSiteStrictMode
	cookie.Secure = request.TLS != nil
	return &cookie
}

func expireContextHTTPExchangeCookie(writer http.ResponseWriter, request *http.Request) {
	http.SetCookie(writer, contextHTTPExchangeCookieForRequest(request, "", -1))
}

func getAuthorizationNegotiationHeaderAsSPNEGOToken(
	spnego *SPNEGO,
	r *http.Request,
	w http.ResponseWriter,
) (*SPNEGOToken, error) {
	scheme, payload, present := strings.Cut(r.Header.Get(HTTPHeaderAuthRequest), " ")
	if !present || scheme != HTTPHeaderAuthResponseValueKey {
		// No Authorization header set so return 401 with WWW-Authenticate Negotiate header
		w.Header().Set(HTTPHeaderAuthResponse, HTTPHeaderAuthResponseValueKey)
		http.Error(w, UnauthorizedMsg, http.StatusUnauthorized)
		return nil, errors.New("client did not provide a negotiation authorization header")
	}

	// Decode the header into an SPNEGO context token
	b, err := base64.StdEncoding.DecodeString(payload)
	if err != nil {
		err = fmt.Errorf("error in base64 decoding negotiation header: %w", err)
		spnegoNegotiateKRB5MechType(spnego, w, "%s - SPNEGO %v", r.RemoteAddr, err)
		return nil, err
	}
	var st SPNEGOToken
	err = st.Unmarshal(b)
	if err != nil {
		// Check if this is a raw KRB5 context token - issue #347.
		var k5t KRB5Token
		if k5t.Unmarshal(b) != nil {
			err = fmt.Errorf("error in unmarshaling SPNEGO token: %w", err)
			spnegoNegotiateKRB5MechType(spnego, w, "%s - SPNEGO %v", r.RemoteAddr, err)
			return nil, err
		}
		// Wrap it into an SPNEGO context token
		st.Init = true
		var init NegTokenInit
		init.MechTypes = []asn1.ObjectIdentifier{gssapi.OIDKRB5.OID()}
		init.MechTokenBytes = b
		st.NegTokenInit = init
	}
	return &st, nil
}

func getSessionCredentials(spnego *SPNEGO, r *http.Request) (credentials.Credentials, error) {
	var creds credentials.Credentials
	// Check if there is a session manager and if there is an already established session for this client
	if sm := spnego.serviceSettings.SessionManager(); sm != nil {
		cb, err := sm.Get(r, sessionCredentials)
		if err != nil {
			return creds, fmt.Errorf("%s - SPNEGO error getting session and credentials for request: %w", r.RemoteAddr, err)
		}
		if len(cb) == 0 {
			return creds, errors.New("no credentials in HTTP session")
		}
		err = creds.Unmarshal(cb)
		if err != nil {
			return creds, fmt.Errorf("%s - SPNEGO credentials malformed in session: %w", r.RemoteAddr, err)
		}
		return creds, nil
	}
	return creds, errors.New("no session manager configured")
}

func newSession(spnego *SPNEGO, r *http.Request, w http.ResponseWriter, id *credentials.Credentials) error {
	if sm := spnego.serviceSettings.SessionManager(); sm != nil {
		// create new session
		idb, err := id.Marshal()
		if err != nil {
			spnegoInternalServerError(spnego, w, "SPNEGO could not marshal credentials to add to the session: %v", err)
			return fmt.Errorf("encode HTTP session credentials: %w", err)
		}
		err = sm.New(w, r, sessionCredentials, idb)
		if err != nil {
			spnegoInternalServerError(spnego, w, "SPNEGO could not create new session: %v", err)
			return fmt.Errorf("create HTTP session: %w", err)
		}
		spnego.Log("%s %s@%s - SPNEGO new session (%s) created", r.RemoteAddr, id.UserName(), id.Domain(), id.SessionID())
	}
	return nil
}

// Log and respond to client for error conditions

func spnegoNegotiateKRB5MechType(s *SPNEGO, w http.ResponseWriter, format string, v ...any) {
	s.Log(format, v...)
	w.Header().Set(HTTPHeaderAuthResponse, spnegoNegTokenRespIncompleteKRB5)
	http.Error(w, UnauthorizedMsg, http.StatusUnauthorized)
}

func spnegoResponseReject(s *SPNEGO, w http.ResponseWriter, format string, v ...any) {
	s.Log(format, v...)
	w.Header().Set(HTTPHeaderAuthResponse, spnegoNegTokenRespReject)
	http.Error(w, UnauthorizedMsg, http.StatusUnauthorized)
}

func spnegoResponseAcceptCompleted(s *SPNEGO, w http.ResponseWriter, format string, v ...any) {
	s.Log(format, v...)
	if token := s.ResponseToken(); token != nil {
		b, err := token.Marshal()
		if err != nil {
			spnegoInternalServerError(s, w, "SPNEGO could not marshal response token: %v", err)
			return
		}
		w.Header().Set(HTTPHeaderAuthResponse, "Negotiate "+base64.StdEncoding.EncodeToString(b))
		return
	}
	w.Header().Set(HTTPHeaderAuthResponse, spnegoNegTokenRespKRBAcceptCompleted)
}

func spnegoInternalServerError(s *SPNEGO, w http.ResponseWriter, format string, v ...any) {
	s.Log(format, v...)
	http.Error(w, "Internal Server Error", http.StatusInternalServerError)
}
