package spnego

import (
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"
	"sync"

	"github.com/otuschhoff/gokrb5/v9/client"
	"github.com/otuschhoff/gokrb5/v9/config"
	"github.com/otuschhoff/gokrb5/v9/gssapi"
	"github.com/otuschhoff/gokrb5/v9/iana/nametype"
	"github.com/otuschhoff/gokrb5/v9/krberror"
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
