package spnego

import (
	"errors"
	"fmt"
	"net/http"
	"sync"

	"github.com/otuschhoff/gokrb5/v9/client"
	"github.com/otuschhoff/gokrb5/v9/gssapi"
)

// Transport is an [http.RoundTripper] that performs HTTP Negotiate (SPNEGO)
// authentication so callers can compose it with any standard [*http.Client].
type Transport struct {
	// Base is the underlying transport. If nil, [http.DefaultTransport] is used.
	Base http.RoundTripper
	// Client is the Kerberos client used when MechanismFactory is nil.
	Client *client.Client
	// SPN is the target service principal name. If empty, it is derived from
	// the request host for Kerberos exchanges.
	SPN string
	// Options controls Kerberos GSS-API flags, channel bindings, and delegation.
	Options KRB5TokenAPREQOptions
	// MechanismFactory, when non-nil, drives a generic multi-round SPNEGO
	// Negotiator exchange (such as PKU2U or NEGOEX) instead of single-leg KRB5.
	MechanismFactory ContextMechanismFactory

	contextMu sync.RWMutex
	context   gssapi.Context
}

// Context returns the most recently established GSS security context.
//
//nolint:ireturn // Matches Client.Context and NegotiatingClient.Context.
func (t *Transport) Context() gssapi.Context {
	if t == nil {
		return nil
	}
	t.contextMu.RLock()
	defer t.contextMu.RUnlock()
	return t.context
}

func (t *Transport) setContext(ctx gssapi.Context) {
	t.contextMu.Lock()
	t.context = ctx
	t.contextMu.Unlock()
}

// NewTransport returns a Kerberos SPNEGO [http.RoundTripper] wrapping base.
func NewTransport(base http.RoundTripper, cl *client.Client, spn string) *Transport {
	return &Transport{
		Base:    base,
		Client:  cl,
		SPN:     spn,
		Options: defaultKerberosTokenOptions(),
	}
}

// NewNegotiatingTransport returns a multi-round SPNEGO [http.RoundTripper]
// wrapping base and using factory for each authentication exchange.
func NewNegotiatingTransport(
	base http.RoundTripper,
	target string,
	factory ContextMechanismFactory,
) *Transport {
	return &Transport{
		Base:             base,
		SPN:              target,
		MechanismFactory: factory,
	}
}

func (t *Transport) base() http.RoundTripper {
	if t.Base != nil {
		return t.Base
	}
	return http.DefaultTransport
}

// RoundTrip implements [http.RoundTripper] without mutating req.
func (t *Transport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req == nil {
		return nil, errors.New("HTTP request is nil")
	}
	if t.MechanismFactory != nil {
		return t.roundTripNegotiating(req)
	}
	return t.roundTripKerberos(req)
}

func (t *Transport) roundTripKerberos(req *http.Request) (*http.Response, error) {
	if t.Client == nil {
		return nil, errors.New("kerberos client is nil")
	}
	base := t.base()
	first := req.Clone(req.Context())
	resp, err := base.RoundTrip(first)
	if err != nil {
		return nil, fmt.Errorf("send HTTP request: %w", err)
	}
	if !respUnauthorizedNegotiate(resp) {
		return resp, nil
	}
	if drainErr := discardAndClose(resp.Body); drainErr != nil {
		return nil, fmt.Errorf("discard HTTP 401 response: %w", drainErr)
	}

	retry := req.Clone(req.Context())
	if replayErr := replayRequestBody(req, retry); replayErr != nil {
		return nil, replayErr
	}
	spnegoCtx, err := setSPNEGOHeaderWithOptions(t.Client, retry, t.SPN, t.Options)
	if err != nil {
		return nil, err
	}
	authResp, err := base.RoundTrip(retry)
	if err != nil {
		return nil, fmt.Errorf("send authenticated SPNEGO HTTP request: %w", err)
	}
	if contextFlagSet(t.Options.GSSAPIFlags, gssapi.ContextFlagMutual) {
		if err := verifyMutualHTTPResponse(spnegoCtx, authResp); err != nil {
			return nil, errors.Join(err, authResp.Body.Close())
		}
	}
	if secCtx := spnegoCtx.SecurityContext(); secCtx != nil {
		t.setContext(secCtx)
	}
	return authResp, nil
}

func verifyMutualHTTPResponse(spnegoCtx *SPNEGO, resp *http.Response) error {
	responseToken, present, err := responseSPNEGOToken(resp)
	if err != nil {
		return err
	}
	if !present {
		return errors.New("server did not return a mutual-authentication token")
	}
	res := spnegoCtx.Continue(&responseToken)
	if !res.Accepted || res.Status.Code != gssapi.StatusComplete {
		return fmt.Errorf("server mutual authentication failed: %w", res.Status)
	}
	return nil
}

func (t *Transport) roundTripNegotiating(req *http.Request) (*http.Response, error) {
	mechanism := t.MechanismFactory()
	if mechanism == nil {
		return nil, errors.New("SPNEGO mechanism factory returned nil")
	}
	base := t.base()
	var exchange httpNegotiation
	exchange.negotiator = NewNegotiator(mechanism)
	for attempt := range maxHTTPNegotiateRounds {
		current, err := exchange.requestForRound(req, attempt)
		if err != nil {
			return nil, err
		}
		resp, err := base.RoundTrip(current)
		if err != nil {
			return nil, fmt.Errorf("send Negotiate HTTP request: %w", err)
		}
		exchange.rememberCookie(resp)
		challenge, challengePresent, err := decodeNegotiateHeader(resp.Header.Get(HTTPHeaderAuthResponse))
		if err != nil {
			return nil, errors.Join(err, resp.Body.Close())
		}
		if resp.StatusCode != http.StatusUnauthorized {
			return t.completeNegotiatingResponse(resp, &exchange, challenge)
		}
		if stepErr := exchange.continueNegotiation(t.SPN, resp.Body, challenge, challengePresent); stepErr != nil {
			return nil, stepErr
		}
	}
	return nil, errors.New("HTTP SPNEGO authentication exceeded 10 round trips")
}

func (t *Transport) completeNegotiatingResponse(
	resp *http.Response,
	exchange *httpNegotiation,
	challenge []byte,
) (*http.Response, error) {
	if verifyErr := exchange.verifyFinalChallenge(t.SPN, challenge); verifyErr != nil {
		return nil, errors.Join(verifyErr, resp.Body.Close())
	}
	if exchange.context != nil {
		t.setContext(exchange.context)
	}
	return resp, nil
}
