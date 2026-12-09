package spnego

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/otuschhoff/gokrb5/v9/config"
	"github.com/otuschhoff/gokrb5/v9/gssapi"
)

func TestTransportValidation(t *testing.T) {
	t.Parallel()

	tr := &Transport{}
	resp, err := tr.RoundTrip(nil)
	if resp != nil {
		_ = resp.Body.Close()
	}
	require.ErrorContains(t, err, "nil")

	req := httptest.NewRequest(http.MethodGet, "http://example.test/resource", nil)
	resp, err = tr.RoundTrip(req)
	if resp != nil {
		_ = resp.Body.Close()
	}
	require.ErrorContains(t, err, "kerberos client is nil")

	nilMechTr := NewNegotiatingTransport(nil, "HTTP/example.test", func() gssapi.ContextMechanism { return nil })
	resp, err = nilMechTr.RoundTrip(req)
	if resp != nil {
		_ = resp.Body.Close()
	}
	require.ErrorContains(t, err, "returned nil")
}

func TestTransportKerberosPassthroughDoesNotMutateRequest(t *testing.T) {
	t.Parallel()

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "ok")
	}))
	defer server.Close()

	cl := mustSPNEGOClientWithPassword(t, "alice", "EXAMPLE.ORG", "password", config.New())
	tr := NewTransport(server.Client().Transport, cl, "HTTP/example.test")
	httpCl := &http.Client{Transport: tr}

	req, err := http.NewRequest(http.MethodGet, server.URL, nil)
	require.NoError(t, err)
	resp, err := httpCl.Do(req)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()

	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Empty(t, req.Header.Get(HTTPHeaderAuthRequest))
}

func TestTransportNegotiatingRoundTrip(t *testing.T) {
	t.Parallel()

	server := httptest.NewTLSServer(SPNEGOContextAuthenticate(
		http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, "negotiated")
		}),
		func() gssapi.ContextMechanism {
			return newTestContextMechanism(1, "transport-http")
		},
	))
	defer server.Close()

	tr := NewNegotiatingTransport(server.Client().Transport, "HTTP/example.test", func() gssapi.ContextMechanism {
		return newTestContextMechanism(1, "transport-http")
	})
	httpCl := &http.Client{Transport: tr}

	req, err := http.NewRequest(http.MethodGet, server.URL, nil)
	require.NoError(t, err)
	resp, err := httpCl.Do(req)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()

	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, "negotiated", string(body))
	assert.Empty(t, req.Header.Get(HTTPHeaderAuthRequest))
}

func TestTransportKerberosUnauthorizedChallengeAndErrors(t *testing.T) {
	t.Parallel()

	// Verify 401 Negotiate challenge path triggers SPNEGO header creation and body replay.
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set(HTTPHeaderAuthResponse, HTTPHeaderAuthResponseValueKey)
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer server.Close()

	cl := mustSPNEGOClientWithPassword(t, "alice", "EXAMPLE.ORG", "password", config.New())
	tr := NewTransport(server.Client().Transport, cl, "HTTP/example.test")
	httpCl := &http.Client{Transport: tr}
	req, err := http.NewRequest(http.MethodGet, server.URL, nil)
	require.NoError(t, err)
	resp, err := httpCl.Do(req)
	if resp != nil {
		_ = resp.Body.Close()
	}
	require.Error(t, err)

	// Verify default base transport fallback is non-nil.
	defaultTr := &Transport{Client: cl}
	assert.Equal(t, http.DefaultTransport, defaultTr.base())

	// Verify mutual-auth response validation fails closed when header is absent.
	spnegoCtx := NewInitiator(cl, "HTTP/example.test")
	rec := httptest.NewRecorder()
	rec.WriteHeader(http.StatusOK)
	require.ErrorContains(t, verifyMutualHTTPResponse(spnegoCtx, rec.Result()), "mutual-authentication token")

	// Verify Credentials() accessors and Accept/Continue typed result on zero tokens.
	var emptyKRB KRB5Token
	assert.Nil(t, emptyKRB.Credentials())
	var emptySPNEGO SPNEGOToken
	assert.Nil(t, emptySPNEGO.Credentials())
	assert.Nil(t, credentialsFromContext(context.Background()))
	contRes := spnegoCtx.Continue(&emptySPNEGO)
	assert.False(t, contRes.Accepted)
}
