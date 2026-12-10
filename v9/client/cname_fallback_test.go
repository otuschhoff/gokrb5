package client

import (
	"context"
	"errors"
	"maps"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/otuschhoff/gokrb5/v9/config"
	"github.com/otuschhoff/gokrb5/v9/iana/errorcode"
	"github.com/otuschhoff/gokrb5/v9/iana/etypeid"
	"github.com/otuschhoff/gokrb5/v9/messages"
	"github.com/otuschhoff/gokrb5/v9/types"
)

type stubCNAMEResolver struct {
	mu      sync.Mutex
	records map[string]string
	err     error
	fn      func(ctx context.Context, host string) (string, error)
	calls   []string
}

func (r *stubCNAMEResolver) LookupCNAME(ctx context.Context, host string) (string, error) {
	r.mu.Lock()
	r.calls = append(r.calls, host)
	fn := r.fn
	err := r.err
	records := maps.Clone(r.records)
	r.mu.Unlock()

	if fn != nil {
		return fn(ctx, host)
	}
	if err != nil {
		return "", err
	}
	if target, ok := records[host]; ok {
		return target, nil
	}
	return host + ".", nil
}

func (r *stubCNAMEResolver) callHistory() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.calls...)
}

func newCNAMEFallbackTestClient(
	t *testing.T,
	cfg *config.Config,
	resolver CNAMEResolver,
	knownSPNs map[string]types.EncryptionKey,
	errCode int32,
) (*Client, *[]string) {
	t.Helper()
	if cfg == nil {
		cfg = config.New()
	}
	cfg.LibDefaults.DNSLookupKDC = true
	cfg.LibDefaults.DefaultTGSEnctypeIDs = []int32{etypeid.AES128_CTS_HMAC_SHA1_96}

	var opts []Option
	if resolver != nil {
		opts = append(opts, WithCNAMEResolver(resolver))
	}
	cl := mustNewWithPassword(t, "alice", exchangeFixtureRealm, "password", cfg, opts...)
	tgt := s4uTestTicket(exchangeFixtureRealm, "krbtgt/"+exchangeFixtureRealm)
	tgtKey := types.EncryptionKey{KeyType: etypeid.AES128_CTS_HMAC_SHA1_96, KeyValue: []byte("0123456789abcdef")}
	now := time.Now().UTC()
	cl.addSession(tgt, messages.EncKDCRepPart{
		Key:       tgtKey,
		AuthTime:  now.Add(-time.Minute),
		StartTime: now.Add(-time.Minute),
		EndTime:   now.Add(time.Hour),
		RenewTill: now.Add(2 * time.Hour),
	})

	var requested []string
	var mu sync.Mutex
	if errCode == 0 {
		errCode = errorcode.KDC_ERR_S_PRINCIPAL_UNKNOWN
	}
	cl.sendToKDCFunc = func(requestBytes []byte, _ string) ([]byte, error) {
		var req messages.TGSReq
		require.NoError(t, req.Unmarshal(requestBytes))
		spn := req.ReqBody.SName.PrincipalNameString()
		mu.Lock()
		requested = append(requested, spn)
		mu.Unlock()
		if replyKey, ok := knownSPNs[spn]; ok {
			return marshalS4UTGSReply(
				t,
				req,
				tgtKey,
				replyKey,
				cl.Credentials().CName(),
				cl.Credentials().Realm(),
				req.ReqBody.SName,
			), nil
		}
		return nil, messages.NewKRBError(
			req.ReqBody.CName,
			req.ReqBody.Realm,
			errCode,
			"unknown server principal "+spn,
		)
	}
	return cl, &requested
}

func TestGetServiceTicketDirectSuccessSkipsDNSLookup(t *testing.T) {
	t.Parallel()

	resolver := &stubCNAMEResolver{
		records: map[string]string{"alias.example.org": "canonical.example.org."},
	}
	wantKey := s4uTestKey(11)
	cl, requested := newCNAMEFallbackTestClient(t, nil, resolver, map[string]types.EncryptionKey{
		"HTTP/alias.example.org": wantKey,
	}, 0)

	tkt, key, err := cl.GetServiceTicket("HTTP/alias.example.org")
	require.NoError(t, err)
	assert.Equal(t, "HTTP/alias.example.org", tkt.SName.PrincipalNameString())
	assert.Equal(t, wantKey.KeyValue, key.KeyValue)
	assert.Empty(t, resolver.callHistory(), "DNS CNAME lookup must not run when direct SPN succeeds")
	assert.Equal(t, []string{"HTTP/alias.example.org"}, *requested)
}

func TestGetServiceTicketCNAMEFallbackSingleHopAndCache(t *testing.T) {
	t.Parallel()

	resolver := &stubCNAMEResolver{
		records: map[string]string{"pki.eu.socionext.com": "SNEU1-PKI-VS.EU.SOCIONEXT.COM."},
	}
	wantKey := s4uTestKey(12)
	cl, requested := newCNAMEFallbackTestClient(t, nil, resolver, map[string]types.EncryptionKey{
		"HTTP/sneu1-pki-vs.eu.socionext.com": wantKey,
	}, 0)

	tkt, key, err := cl.GetServiceTicket("HTTP/pki.eu.socionext.com")
	require.NoError(t, err)
	assert.Equal(t, "HTTP/sneu1-pki-vs.eu.socionext.com", tkt.SName.PrincipalNameString())
	assert.Equal(t, wantKey.KeyValue, key.KeyValue)
	assert.Equal(t, []string{"pki.eu.socionext.com"}, resolver.callHistory())
	assert.Equal(t, []string{
		"HTTP/pki.eu.socionext.com",
		"HTTP/sneu1-pki-vs.eu.socionext.com",
	}, *requested)

	// Cache must contain only the canonical SPN without duplicating the alias.
	cl.cache.mux.RLock()
	cacheLen := len(cl.cache.Entries)
	_, hasCanonical := cl.cache.Entries["HTTP/sneu1-pki-vs.eu.socionext.com"]
	_, hasAlias := cl.cache.Entries["HTTP/pki.eu.socionext.com"]
	cl.cache.mux.RUnlock()
	assert.Equal(t, 1, cacheLen)
	assert.True(t, hasCanonical)
	assert.False(t, hasAlias)

	// A second request for the alias falls back to the cached canonical ticket without
	// issuing a second TGS-REQ for the canonical SPN.
	tkt2, key2, err := cl.GetServiceTicket("HTTP/pki.eu.socionext.com")
	require.NoError(t, err)
	assert.Equal(t, "HTTP/sneu1-pki-vs.eu.socionext.com", tkt2.SName.PrincipalNameString())
	assert.Equal(t, wantKey.KeyValue, key2.KeyValue)
	assert.Equal(t, []string{
		"HTTP/pki.eu.socionext.com",
		"HTTP/sneu1-pki-vs.eu.socionext.com",
		"HTTP/pki.eu.socionext.com",
	}, *requested)
}

func TestGetServiceTicketCNAMEFallbackWithExplicitRealm(t *testing.T) {
	t.Parallel()

	resolver := &stubCNAMEResolver{
		records: map[string]string{"alias.example.org": "target.example.org."},
	}
	wantKey := s4uTestKey(13)
	cl, _ := newCNAMEFallbackTestClient(t, nil, resolver, map[string]types.EncryptionKey{
		"HTTP/target.example.org": wantKey,
	}, 0)

	tkt, key, err := cl.GetServiceTicket("HTTP/alias.example.org@" + exchangeFixtureRealm)
	require.NoError(t, err)
	assert.Equal(t, "HTTP/target.example.org", tkt.SName.PrincipalNameString())
	assert.Equal(t, wantKey.KeyValue, key.KeyValue)
}

func TestGetServiceTicketCNAMEFallbackMultiHopWithinBound(t *testing.T) {
	t.Parallel()

	resolver := &stubCNAMEResolver{
		records: map[string]string{
			"a.example.org": "b.example.org.",
			"b.example.org": "c.example.org.",
		},
	}
	wantKey := s4uTestKey(14)
	cl, requested := newCNAMEFallbackTestClient(t, nil, resolver, map[string]types.EncryptionKey{
		"HTTP/c.example.org": wantKey,
	}, 0)

	tkt, key, err := cl.GetServiceTicket("HTTP/a.example.org")
	require.NoError(t, err)
	assert.Equal(t, "HTTP/c.example.org", tkt.SName.PrincipalNameString())
	assert.Equal(t, wantKey.KeyValue, key.KeyValue)
	assert.Equal(t, []string{"a.example.org", "b.example.org"}, resolver.callHistory())
	assert.Equal(t, []string{
		"HTTP/a.example.org",
		"HTTP/b.example.org",
		"HTTP/c.example.org",
	}, *requested)
}

func TestGetServiceTicketCNAMEFallbackExceedingMaxHops(t *testing.T) {
	t.Parallel()

	resolver := &stubCNAMEResolver{
		records: map[string]string{
			"h0.example.org": "h1.example.org.",
			"h1.example.org": "h2.example.org.",
			"h2.example.org": "h3.example.org.",
			"h3.example.org": "h4.example.org.",
			"h4.example.org": "h5.example.org.",
			"h5.example.org": "h6.example.org.",
		},
	}
	cl, requested := newCNAMEFallbackTestClient(t, nil, resolver, map[string]types.EncryptionKey{
		"HTTP/h6.example.org": s4uTestKey(15),
	}, 0)

	_, _, err := cl.GetServiceTicket("HTTP/h0.example.org")
	require.Error(t, err)
	assert.ErrorContains(t, err, "exhausted 5 hops")
	kdcErr, ok := errors.AsType[messages.KRBError](err)
	require.True(t, ok)
	assert.Equal(t, errorcode.KDC_ERR_S_PRINCIPAL_UNKNOWN, kdcErr.ErrorCode)
	assert.Len(t, resolver.callHistory(), maxCNAMEHops)
	assert.NotContains(t, *requested, "HTTP/h6.example.org")
}

func TestGetServiceTicketCNAMEFallbackLoopDetected(t *testing.T) {
	t.Parallel()

	resolver := &stubCNAMEResolver{
		records: map[string]string{
			"a.example.org": "b.example.org.",
			"b.example.org": "A.EXAMPLE.ORG.",
		},
	}
	cl, _ := newCNAMEFallbackTestClient(t, nil, resolver, nil, 0)

	_, _, err := cl.GetServiceTicket("HTTP/a.example.org")
	require.Error(t, err)
	assert.ErrorContains(t, err, "detected loop")
	kdcErr, ok := errors.AsType[messages.KRBError](err)
	require.True(t, ok)
	assert.Equal(t, errorcode.KDC_ERR_S_PRINCIPAL_UNKNOWN, kdcErr.ErrorCode)
	assert.Equal(t, []string{"a.example.org", "b.example.org"}, resolver.callHistory())
}

func TestGetServiceTicketCNAMEFallbackFailuresReturnOriginalError(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		resolver *stubCNAMEResolver
		wantMsg  string
	}{
		{
			name:     "no CNAME record",
			resolver: &stubCNAMEResolver{records: map[string]string{}},
			wantMsg:  "unknown server principal HTTP/alias.example.org",
		},
		{
			name:     "DNS lookup error",
			resolver: &stubCNAMEResolver{err: errors.New("dns server unreachable")},
			wantMsg:  "unknown server principal HTTP/alias.example.org",
		},
		{
			name:     "invalid IP CNAME target",
			resolver: &stubCNAMEResolver{records: map[string]string{"alias.example.org": "192.0.2.10"}},
			wantMsg:  "unknown server principal HTTP/alias.example.org",
		},
		{
			name:     "canonical also unknown",
			resolver: &stubCNAMEResolver{records: map[string]string{"alias.example.org": "canonical.example.org."}},
			wantMsg:  "CNAME fallback for HTTP/alias.example.org (tried HTTP/canonical.example.org) failed",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			cl, _ := newCNAMEFallbackTestClient(t, nil, tc.resolver, nil, 0)
			_, _, err := cl.GetServiceTicket("HTTP/alias.example.org")
			require.Error(t, err)
			assert.ErrorContains(t, err, tc.wantMsg)
			kdcErr, ok := errors.AsType[messages.KRBError](err)
			require.True(t, ok)
			assert.Equal(t, errorcode.KDC_ERR_S_PRINCIPAL_UNKNOWN, kdcErr.ErrorCode)
		})
	}
}

func TestGetServiceTicketNonPrincipalUnknownSkipsDNSFallback(t *testing.T) {
	t.Parallel()

	for _, code := range []int32{errorcode.KDC_ERR_PREAUTH_FAILED, errorcode.KRB_AP_ERR_TKT_EXPIRED} {
		t.Run(errorcode.Lookup(code), func(t *testing.T) {
			t.Parallel()
			resolver := &stubCNAMEResolver{
				records: map[string]string{"alias.example.org": "canonical.example.org."},
			}
			cl, _ := newCNAMEFallbackTestClient(t, nil, resolver, nil, code)
			_, _, err := cl.GetServiceTicket("HTTP/alias.example.org")
			require.Error(t, err)
			assert.Empty(t, resolver.callHistory(), "non-S_PRINCIPAL_UNKNOWN errors must not trigger DNS fallback")
		})
	}
}

func TestGetServiceTicketNonHostBasedSPNsSkipDNSFallback(t *testing.T) {
	t.Parallel()

	for _, spn := range []string{"alice", "krbtgt/EXAMPLE.ORG", "HTTP/a/b", "HTTP/192.0.2.1", "HTTP/bad host"} {
		t.Run(spn, func(t *testing.T) {
			t.Parallel()
			resolver := &stubCNAMEResolver{
				records: map[string]string{"alice": "other.example.org."},
			}
			cl, _ := newCNAMEFallbackTestClient(t, nil, resolver, nil, 0)
			_, _, err := cl.GetServiceTicket(spn)
			require.Error(t, err)
			assert.Empty(t, resolver.callHistory())
		})
	}
}

func TestGetServiceTicketDNSCanonicalizeFalseDisablesFallback(t *testing.T) {
	t.Parallel()

	cfg, err := config.NewFromString("[libdefaults]\ndns_canonicalize_hostname = false\n")
	require.NoError(t, err)
	resolver := &stubCNAMEResolver{
		records: map[string]string{"alias.example.org": "canonical.example.org."},
	}
	cl, requested := newCNAMEFallbackTestClient(t, cfg, resolver, map[string]types.EncryptionKey{
		"HTTP/canonical.example.org": s4uTestKey(16),
	}, 0)

	_, _, err = cl.GetServiceTicket("HTTP/alias.example.org")
	require.Error(t, err)
	assert.Empty(t, resolver.callHistory())
	assert.Equal(t, []string{"HTTP/alias.example.org"}, *requested)
}

func TestGetServiceTicketCNAMEFallbackRespectsContextCancellation(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(context.Background())
	resolver := &stubCNAMEResolver{
		fn: func(lookupCtx context.Context, _ string) (string, error) {
			cancel()
			return "", lookupCtx.Err()
		},
	}
	cl, _ := newCNAMEFallbackTestClient(t, nil, resolver, nil, 0)

	_, _, err := cl.GetServiceTicketContext(ctx, "HTTP/alias.example.org")
	require.Error(t, err)
	assert.ErrorIs(t, err, context.Canceled)
}

func TestGetServiceTicketCNAMEFallbackStopsOnNonPrincipalUnknownCandidateError(t *testing.T) {
	t.Parallel()

	resolver := &stubCNAMEResolver{
		records: map[string]string{
			"a.example.org": "b.example.org.",
			"b.example.org": "c.example.org.",
		},
	}
	cl, _ := newCNAMEFallbackTestClient(t, nil, resolver, nil, 0)
	baseSend := cl.sendToKDCFunc
	cl.sendToKDCFunc = func(requestBytes []byte, realm string) ([]byte, error) {
		var req messages.TGSReq
		require.NoError(t, req.Unmarshal(requestBytes))
		if req.ReqBody.SName.PrincipalNameString() == "HTTP/b.example.org" {
			return nil, messages.NewKRBError(
				req.ReqBody.CName,
				req.ReqBody.Realm,
				errorcode.KRB_AP_ERR_TKT_EXPIRED,
				"ticket expired",
			)
		}
		return baseSend(requestBytes, realm)
	}

	_, _, err := cl.GetServiceTicket("HTTP/a.example.org")
	require.Error(t, err)
	assert.ErrorContains(t, err, "CNAME fallback for HTTP/a.example.org via HTTP/b.example.org failed")
	kdcErr, ok := errors.AsType[messages.KRBError](err)
	require.True(t, ok)
	assert.Equal(t, errorcode.KRB_AP_ERR_TKT_EXPIRED, kdcErr.ErrorCode)
	assert.Equal(t, []string{"a.example.org"}, resolver.callHistory())
}

func TestGetServiceTicketCNAMEFallbackBoundsLookupTimeoutWhenNoDeadline(t *testing.T) {
	t.Parallel()

	var sawDeadline bool
	resolver := &stubCNAMEResolver{
		fn: func(lookupCtx context.Context, _ string) (string, error) {
			_, sawDeadline = lookupCtx.Deadline()
			return "", errors.New("no cname")
		},
	}
	cl, _ := newCNAMEFallbackTestClient(t, nil, resolver, nil, 0)

	_, _, err := cl.GetServiceTicket("HTTP/alias.example.org")
	require.Error(t, err)
	assert.True(t, sawDeadline, "LookupCNAME must receive a bounded timeout when ctx has no deadline")
}
