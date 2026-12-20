package spnego

import (
	"context"
	"encoding/asn1"
	"encoding/base64"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/otuschhoff/gokrb5/v9/gssapi"
	"github.com/otuschhoff/gokrb5/v9/iana/etypeid"
	"github.com/otuschhoff/gokrb5/v9/types"
)

type stubSessionMechanism struct {
	oid      asn1.ObjectIdentifier
	step     int
	maxSteps int
	key      types.EncryptionKey
	ctx      *gssapi.SecurityContext
}

func (m *stubSessionMechanism) OID() asn1.ObjectIdentifier { return m.oid }

//nolint:ireturn // Implements gssapi.ContextMechanism.
func (m *stubSessionMechanism) InitSecContext(
	_ string,
	_ []byte,
	_ ...gssapi.MechanismOption,
) ([]byte, gssapi.Context, bool, error) {
	m.step++
	if m.step == 1 {
		return []byte("client-leg-1"), nil, false, nil
	}
	if m.step < m.maxSteps {
		return []byte("client-leg-next"), nil, false, nil
	}
	secCtx, err := gssapi.NewSecurityContext(m.key, true, 0, 0, true)
	if err != nil {
		return nil, nil, false, err
	}
	m.ctx = secCtx
	return nil, secCtx, true, nil
}

//nolint:ireturn // Implements gssapi.ContextMechanism.
func (m *stubSessionMechanism) AcceptSecContext(
	_ []byte,
	_ ...gssapi.MechanismOption,
) ([]byte, gssapi.Context, bool, error) {
	return nil, nil, false, nil
}

func newStubSPNEGOResponse(t *testing.T, state NegState, oid asn1.ObjectIdentifier, tok []byte) string {
	t.Helper()
	resp := SPNEGOToken{
		Resp: true,
		NegTokenResp: NegTokenResp{
			NegState:      asn1.Enumerated(state),
			SupportedMech: oid,
			ResponseToken: tok,
		},
	}
	raw, err := resp.Marshal()
	require.NoError(t, err)
	return "Negotiate " + base64.StdEncoding.EncodeToString(raw)
}

func TestNewClientWithOptionsDoesNotMutateCallerHTTPClient(t *testing.T) {
	t.Parallel()

	callerHTTP := &http.Client{}
	spnegoCl := NewClient(nil, callerHTTP, "HTTP/server.example.org")
	assert.NotNil(t, spnegoCl.Jar)
	assert.NotNil(t, spnegoCl.CheckRedirect)
	assert.Nil(t, callerHTTP.Jar, "caller http.Client.Jar must not be mutated")
	assert.Nil(t, callerHTTP.CheckRedirect, "caller http.Client.CheckRedirect must not be mutated")
}

func TestTransportExposesContext(t *testing.T) {
	t.Parallel()

	mechOID := asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 2, 99}
	key := types.EncryptionKey{KeyType: etypeid.AES128_CTS_HMAC_SHA1_96, KeyValue: []byte("0123456789abcdef")}

	var round atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		n := round.Add(1)
		if n == 1 {
			w.Header().Set(HTTPHeaderAuthResponse, "Negotiate")
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set(HTTPHeaderAuthResponse, newStubSPNEGOResponse(t, NegStateAcceptCompleted, mechOID, []byte("ok")))
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	tr := NewNegotiatingTransport(srv.Client().Transport, "HTTP/example.test", func() gssapi.ContextMechanism {
		return &stubSessionMechanism{oid: mechOID, maxSteps: 2, key: key}
	})
	assert.Nil(t, tr.Context())

	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, srv.URL, nil)
	require.NoError(t, err)
	resp, err := tr.RoundTrip(req)
	require.NoError(t, err)
	require.NoError(t, resp.Body.Close())
	require.NotNil(t, tr.Context())
}

func TestBootstrapHTTPSessionMultiRoundAndPostBootstrapConnCheck(t *testing.T) {
	t.Parallel()

	mechOID := asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 2, 99}
	key := types.EncryptionKey{KeyType: etypeid.AES128_CTS_HMAC_SHA1_96, KeyValue: []byte("0123456789abcdef")}

	var round atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		n := round.Add(1)
		switch n {
		case 1:
			w.Header().Set(HTTPHeaderAuthResponse, "Negotiate")
			w.WriteHeader(http.StatusUnauthorized)
		case 2:
			w.Header().Set(HTTPHeaderAuthResponse, newStubSPNEGOResponse(t, NegStateAcceptIncomplete, mechOID, []byte("s1")))
			w.WriteHeader(http.StatusUnauthorized)
		case 3:
			w.Header().Set(HTTPHeaderAuthResponse, newStubSPNEGOResponse(t, NegStateAcceptCompleted, mechOID, []byte("s2")))
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer srv.Close()

	reqFactory := func(ctx context.Context) (*http.Request, error) {
		return http.NewRequestWithContext(ctx, http.MethodPost, srv.URL, strings.NewReader(""))
	}
	factory := func() gssapi.ContextMechanism {
		return &stubSessionMechanism{oid: mechOID, maxSteps: 3, key: key}
	}

	httpCl := srv.Client()
	session, resp, err := BootstrapHTTPSession(
		context.Background(), httpCl, reqFactory, "HTTP/example.test", factory,
		WithMaxBootstrapExchanges(5),
	)
	require.NoError(t, err)
	require.NotNil(t, resp)
	require.NoError(t, resp.Body.Close())
	require.NotNil(t, session.Context())
	require.NotNil(t, session.Conn())
	assert.Nil(t, httpCl.CheckRedirect, "caller http.Client must not be mutated")

	// Subsequent request on the same keep-alive connection succeeds.
	req, err := reqFactory(context.Background())
	require.NoError(t, err)
	resp2, err := session.Do(req)
	require.NoError(t, err)
	require.NoError(t, resp2.Body.Close())

	// Force a new underlying connection by closing idle connections on the transport.
	srv.Client().CloseIdleConnections()
	req3, err := reqFactory(context.Background())
	require.NoError(t, err)
	resp3, err := session.Do(req3)
	if resp3 != nil {
		_ = resp3.Body.Close()
	}
	require.ErrorIs(t, err, ErrConnectionChanged)
	require.NoError(t, session.Close())
}

func TestBootstrapHTTPSessionUnauthenticated401ConnectionCloseSucceeds(t *testing.T) {
	t.Parallel()

	mechOID := asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 2, 99}
	key := types.EncryptionKey{KeyType: etypeid.AES128_CTS_HMAC_SHA1_96, KeyValue: []byte("0123456789abcdef")}

	var round atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := round.Add(1)
		switch n {
		case 1:
			// Simulate Microsoft-HTTPAPI/2.0 closing the TCP connection on the
			// initial unauthenticated 401 challenge.
			assert.Empty(t, r.Header.Get(HTTPHeaderAuthRequest))
			w.Header().Set("Connection", "close")
			w.Header().Set(HTTPHeaderAuthResponse, "Negotiate")
			w.WriteHeader(http.StatusUnauthorized)
		case 2:
			assert.NotEmpty(t, r.Header.Get(HTTPHeaderAuthRequest))
			w.Header().Set(HTTPHeaderAuthResponse, newStubSPNEGOResponse(t, NegStateAcceptCompleted, mechOID, []byte("ok")))
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer srv.Close()

	reqFactory := func(ctx context.Context) (*http.Request, error) {
		return http.NewRequestWithContext(ctx, http.MethodPost, srv.URL, nil)
	}
	var factoryCalls atomic.Int32
	factory := func() gssapi.ContextMechanism {
		factoryCalls.Add(1)
		return &stubSessionMechanism{oid: mechOID, maxSteps: 2, key: key}
	}

	session, resp, err := BootstrapHTTPSession(
		context.Background(), srv.Client(), reqFactory, "HTTP/example.test", factory,
		WithMaxBootstrapExchanges(5),
	)
	require.NoError(t, err)
	require.NotNil(t, resp)
	require.NoError(t, resp.Body.Close())
	require.NotNil(t, session.Context())
	require.NotNil(t, session.Conn())
	assert.Equal(t, int32(2), round.Load(), "unauthenticated 401 Connection: close must not reset bootstrap")
	assert.Equal(t, int32(1), factoryCalls.Load())

	// Follow-up request on the authenticated keep-alive connection succeeds.
	req, err := reqFactory(context.Background())
	require.NoError(t, err)
	resp2, err := session.Do(req)
	require.NoError(t, err)
	require.NoError(t, resp2.Body.Close())
	require.NoError(t, session.Close())
}

func TestBootstrapHTTPSessionConnectionChangeMidHandshakeRetriesCleanly(t *testing.T) {
	t.Parallel()

	mechOID := asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 2, 99}
	key := types.EncryptionKey{KeyType: etypeid.AES128_CTS_HMAC_SHA1_96, KeyValue: []byte("0123456789abcdef")}

	var round atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		n := round.Add(1)
		switch n {
		case 1:
			w.Header().Set(HTTPHeaderAuthResponse, "Negotiate")
			w.WriteHeader(http.StatusUnauthorized)
		case 2:
			// Close connection after first authenticated leg so round 3 opens a new TCP conn.
			w.Header().Set("Connection", "close")
			w.Header().Set(HTTPHeaderAuthResponse, newStubSPNEGOResponse(t, NegStateAcceptIncomplete, mechOID, []byte("s1")))
			w.WriteHeader(http.StatusUnauthorized)
		case 3:
			// Round 3 arrives on a new conn; BootstrapHTTPSession resets and retries.
			w.Header().Set(HTTPHeaderAuthResponse, "Negotiate")
			w.WriteHeader(http.StatusUnauthorized)
		case 4:
			w.Header().Set(HTTPHeaderAuthResponse, "Negotiate")
			w.WriteHeader(http.StatusUnauthorized)
		case 5:
			w.Header().Set(HTTPHeaderAuthResponse, newStubSPNEGOResponse(t, NegStateAcceptIncomplete, mechOID, []byte("s1")))
			w.WriteHeader(http.StatusUnauthorized)
		default:
			w.Header().Set(HTTPHeaderAuthResponse, newStubSPNEGOResponse(t, NegStateAcceptCompleted, mechOID, []byte("ok")))
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer srv.Close()

	reqFactory := func(ctx context.Context) (*http.Request, error) {
		return http.NewRequestWithContext(ctx, http.MethodPost, srv.URL, nil)
	}
	var factoryCalls atomic.Int32
	factory := func() gssapi.ContextMechanism {
		factoryCalls.Add(1)
		return &stubSessionMechanism{oid: mechOID, maxSteps: 3, key: key}
	}

	session, resp, err := BootstrapHTTPSession(
		context.Background(), srv.Client(), reqFactory, "HTTP/example.test", factory,
		WithMaxBootstrapExchanges(6),
	)
	require.NoError(t, err)
	require.NotNil(t, resp)
	require.NoError(t, resp.Body.Close())
	require.NotNil(t, session.Context())
	assert.GreaterOrEqual(t, factoryCalls.Load(), int32(2), "mid-handshake conn change must reset mechanism")
}

func TestBootstrapHTTPSessionGuards(t *testing.T) {
	t.Parallel()

	mechOID := asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 2, 99}
	key := types.EncryptionKey{KeyType: etypeid.AES128_CTS_HMAC_SHA1_96, KeyValue: []byte("0123456789abcdef")}
	factory := func() gssapi.ContextMechanism {
		return &stubSessionMechanism{oid: mechOID, maxSteps: 2, key: key}
	}

	t.Run("mutual auth missing on 200", func(t *testing.T) {
		t.Parallel()
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))
		defer srv.Close()

		reqFactory := func(ctx context.Context) (*http.Request, error) {
			return http.NewRequestWithContext(ctx, http.MethodGet, srv.URL, nil)
		}
		_, resp, err := BootstrapHTTPSession(context.Background(), srv.Client(), reqFactory, "HTTP/example.test", factory)
		if resp != nil {
			_ = resp.Body.Close()
		}
		require.ErrorIs(t, err, ErrMutualAuthRequired)
	})

	t.Run("oversized 401 bootstrap body", func(t *testing.T) {
		t.Parallel()
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set(HTTPHeaderAuthResponse, "Negotiate")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(strings.Repeat("x", 128)))
		}))
		defer srv.Close()

		reqFactory := func(ctx context.Context) (*http.Request, error) {
			return http.NewRequestWithContext(ctx, http.MethodGet, srv.URL, nil)
		}
		_, resp, err := BootstrapHTTPSession(
			context.Background(), srv.Client(), reqFactory, "HTTP/example.test", factory,
			WithMaxBootstrapBodyBytes(64),
		)
		if resp != nil {
			_ = resp.Body.Close()
		}
		require.ErrorIs(t, err, ErrBootstrapResponseTooLarge)
	})

	t.Run("max bootstrap exchanges exceeded", func(t *testing.T) {
		t.Parallel()
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set(HTTPHeaderAuthResponse, newStubSPNEGOResponse(t, NegStateAcceptIncomplete, mechOID, []byte("more")))
			w.WriteHeader(http.StatusUnauthorized)
		}))
		defer srv.Close()

		reqFactory := func(ctx context.Context) (*http.Request, error) {
			return http.NewRequestWithContext(ctx, http.MethodGet, srv.URL, nil)
		}
		multiFactory := func() gssapi.ContextMechanism {
			return &stubSessionMechanism{oid: mechOID, maxSteps: 10, key: key}
		}
		_, resp, err := BootstrapHTTPSession(
			context.Background(), srv.Client(), reqFactory, "HTTP/example.test", multiFactory,
			WithMaxBootstrapExchanges(3),
		)
		if resp != nil {
			_ = resp.Body.Close()
		}
		require.Error(t, err)
		assert.ErrorContains(t, err, "exceeded 3 exchanges")
	})

	// Ensure net.Conn interface import is used cleanly.
	var _ net.Conn
}
