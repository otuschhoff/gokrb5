package spnego

import (
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"math"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otuschhoff/gokrb5/v9/client"
	"github.com/otuschhoff/gokrb5/v9/config"
	"github.com/otuschhoff/gokrb5/v9/credentials"
	"github.com/otuschhoff/gokrb5/v9/gssapi"
	"github.com/otuschhoff/gokrb5/v9/iana/etypeid"
	"github.com/otuschhoff/gokrb5/v9/internal/test/testdata"
	"github.com/otuschhoff/gokrb5/v9/keytab"
	"github.com/otuschhoff/gokrb5/v9/krberror"
	"github.com/otuschhoff/gokrb5/v9/messages"
	"github.com/otuschhoff/gokrb5/v9/service"
	"github.com/otuschhoff/gokrb5/v9/types"
)

var contextExchangeID atomic.Uint64

//nolint:ireturn // The return type is selected by the caller's concrete type argument.
func mustSPNEGOTestType[T any](t *testing.T, value any) T {
	t.Helper()
	result, ok := value.(T)
	if !ok {
		t.Fatalf("unexpected type %T", value)
	}
	return result
}

func TestSPNEGOInitiatorSetupRetainsCredentialErrors(t *testing.T) {
	t.Parallel()

	cl := mustSPNEGOClientWithPassword(t, "", "EXAMPLE.COM", "", config.New())
	s := NewInitiator(cl, "HTTP/server.example.com")
	err := s.AcquireCred()
	require.ErrorContains(t, err, "acquire SPNEGO initiator credentials:")
	require.ErrorContains(t, err, "client does not have a username")

	token, err := s.InitSecContext()
	require.ErrorContains(t, err, "obtain SPNEGO service ticket:")
	require.ErrorContains(t, err, "client does not have a username")
	require.Equal(t, new(SPNEGOToken), token)
	require.Nil(t, s.SecurityContext())
}

func TestSPNEGOSecurityContextRetainsKeyError(t *testing.T) {
	t.Parallel()

	s := new(SPNEGO)
	s.contextKey.KeyType = etypeid.AES128_CTS_HMAC_SHA1_96
	err := s.completeSecurityContext(true)
	require.ErrorContains(t, err, "create SPNEGO security context:")
	require.ErrorContains(t, err, "invalid key length")
	require.Nil(t, s.SecurityContext())
}

func TestInitiatorAPRepRetainsSubkeyFailureWithoutTicketKey(t *testing.T) {
	t.Parallel()

	s := new(SPNEGO)
	key, err := s.verifyInitiatorAPRep(new(messages.APRep))
	require.Empty(t, key.KeyValue)
	require.ErrorContains(t, err, "verify AP_REP with authenticator subkey:")
	require.ErrorAs(t, err, new(*krberror.Error))
}

func TestMutualContextExchange(t *testing.T) {
	initiator, acceptor, initial := newContextExchange(t, []int{gssapi.ContextFlagMutual, gssapi.ContextFlagInteg})
	authenticated, _, status := acceptor.AcceptSecContext(initial)
	require.True(t, authenticated, status.Error())
	require.Equal(t, gssapi.StatusComplete, status.Code)
	require.NotNil(t, acceptor.ResponseToken())

	authenticated, _, status = initiator.ContinueSecContext(acceptor.ResponseToken())
	require.True(t, authenticated, status.Error())
	require.Equal(t, gssapi.StatusComplete, status.Code)
	require.NotEmpty(t, initiator.contextKey.KeyValue)
	require.Equal(t, acceptor.contextKey, initiator.contextKey)
	require.Equal(t, acceptor.sequenceNumber, initiator.sequenceNumber)
	require.NotNil(t, initiator.SecurityContext())
	require.NotNil(t, acceptor.SecurityContext())

	request, err := initiator.SecurityContext().Wrap([]byte("request"), true)
	require.NoError(t, err)
	message, confidential, err := acceptor.SecurityContext().Unwrap(request)
	require.NoError(t, err)
	require.True(t, confidential)
	require.Equal(t, []byte("request"), message)

	response, err := acceptor.SecurityContext().Wrap([]byte("response"), true)
	require.NoError(t, err)
	message, confidential, err = initiator.SecurityContext().Unwrap(response)
	require.NoError(t, err)
	require.True(t, confidential)
	require.Equal(t, []byte("response"), message)
}

func TestMutualContextExchangeAcceptsTicketKeyAPRep(t *testing.T) {
	initiator, _, _ := newContextExchange(
		t,
		[]int{gssapi.ContextFlagMutual, gssapi.ContextFlagInteg, gssapi.ContextFlagConf},
	)
	acceptorSubkey := types.EncryptionKey{
		KeyType: 18, KeyValue: []byte("0123456789abcdef0123456789abcdef"),
	}
	const acceptorSequence = 42
	reply, err := messages.NewAPRep(messages.EncAPRepPart{
		CTime: initiator.authenticator.CTime, Cusec: initiator.authenticator.Cusec,
		Subkey: acceptorSubkey, SequenceNumber: acceptorSequence,
	}, initiator.ticketKey)
	require.NoError(t, err)
	replyToken := NewKRB5TokenAPREP(reply, false)
	replyBytes, err := replyToken.Marshal()
	require.NoError(t, err)
	response := responseNegotiationToken(mechanismResponse(
		NegStateAcceptCompleted, initiator.offeredMechTypes[0], replyBytes,
	))
	authenticated, _, status := initiator.ContinueSecContext(response)
	require.True(t, authenticated, status.Error())
	require.Equal(t, gssapi.StatusComplete, status.Code)
	require.Equal(t, acceptorSubkey, initiator.contextKey)

	initiatorSequence, err := sequenceNumberUint64(initiator.authenticator.SeqNumber)
	require.NoError(t, err)
	acceptorContext, err := gssapi.NewSecurityContext(
		acceptorSubkey, false, acceptorSequence, initiatorSequence, true,
	)
	require.NoError(t, err)
	request, err := initiator.SecurityContext().Wrap([]byte("request"), true)
	require.NoError(t, err)
	message, confidential, err := acceptorContext.Unwrap(request)
	require.NoError(t, err)
	require.True(t, confidential)
	require.Equal(t, []byte("request"), message)
	responseToken, err := acceptorContext.Wrap([]byte("response"), true)
	require.NoError(t, err)
	message, confidential, err = initiator.SecurityContext().Unwrap(responseToken)
	require.NoError(t, err)
	require.True(t, confidential)
	require.Equal(t, []byte("response"), message)
}

func TestSecurityContextUnavailableBeforeCompletion(t *testing.T) {
	initiator, acceptor, initial := newContextExchange(t, []int{gssapi.ContextFlagMutual, gssapi.ContextFlagInteg})
	require.Nil(t, initiator.SecurityContext())
	require.Nil(t, acceptor.SecurityContext())

	authenticated, _, status := acceptor.AcceptSecContext(initial)
	require.True(t, authenticated, status.Error())
	require.Equal(t, gssapi.StatusComplete, status.Code)
	require.NotNil(t, acceptor.SecurityContext())
	require.Nil(t, initiator.SecurityContext())
}

func TestNonMutualInitiatorContextAvailableAfterInitialToken(t *testing.T) {
	initiator, acceptor, initial := newContextExchange(t, []int{gssapi.ContextFlagInteg})
	require.NotNil(t, initiator.SecurityContext())
	require.Nil(t, acceptor.SecurityContext())

	authenticated, _, status := acceptor.AcceptSecContext(initial)
	require.True(t, authenticated, status.Error())
	require.Equal(t, gssapi.StatusComplete, status.Code)
	requireSecurityContextsExchange(t, initiator, acceptor)
}

func TestHTTPClientRejectsInvalidMutualContextType(t *testing.T) {
	request, err := http.NewRequest(http.MethodGet, "http://host.test.gokrb5", nil)
	require.NoError(t, err)
	_, acceptor, initial := newContextExchange(t, []int{gssapi.ContextFlagMutual})
	_, _, status := acceptor.AcceptSecContext(initial)
	require.Equal(t, gssapi.StatusComplete, status.Code)
	responseBytes, err := acceptor.ResponseToken().Marshal()
	require.NoError(t, err)
	var response http.Response
	response.Header = make(http.Header)
	response.Header.Set(HTTPHeaderAuthResponse, "Negotiate "+base64.StdEncoding.EncodeToString(responseBytes))

	httpClient := NewClientWithOptions(nil, nil, "HTTP/host.test.gokrb5", KRB5TokenAPREQOptions{
		APOptions:           nil,
		MechTypes:           nil,
		ChannelBindings:     nil,
		DelegatedCredential: nil,
		Delegate:            false,
		ForceDelegation:     false,
		DelegationAddresses: nil,

		GSSAPIFlags: []int{gssapi.ContextFlagMutual},
	})
	httpClient.contexts.Store(request, "not a SPNEGO context")
	err = httpClient.verifyMutualResponse(request, &response)
	require.Error(t, err)
	require.Contains(t, err.Error(), "invalid type")
}

func TestHTTPClientPublishesMutualSecurityContext(t *testing.T) {
	initiator, acceptor, initial := newContextExchange(t, []int{gssapi.ContextFlagMutual, gssapi.ContextFlagInteg})
	authenticated, _, status := acceptor.AcceptSecContext(initial)
	require.True(t, authenticated, status.Error())

	responseBytes, err := acceptor.ResponseToken().Marshal()
	require.NoError(t, err)
	request, err := http.NewRequest(http.MethodPost, "http://host.test.gokrb5/wsman", nil)
	require.NoError(t, err)
	var response http.Response
	response.Header = make(http.Header)
	response.Header.Set(HTTPHeaderAuthResponse, "Negotiate "+base64.StdEncoding.EncodeToString(responseBytes))

	httpClient := NewClientWithOptions(nil, nil, "HTTP/host.test.gokrb5", KRB5TokenAPREQOptions{
		APOptions:           nil,
		MechTypes:           nil,
		ChannelBindings:     nil,
		DelegatedCredential: nil,
		Delegate:            false,
		ForceDelegation:     false,
		DelegationAddresses: nil,

		GSSAPIFlags: []int{gssapi.ContextFlagMutual, gssapi.ContextFlagInteg},
	})
	httpClient.contexts.Store(request, initiator)
	require.NoError(t, httpClient.verifyMutualResponse(request, &response))
	require.Same(t, initiator.SecurityContext(), httpClient.Context())

	wrapped, err := httpClient.Context().Wrap([]byte("request"), true)
	require.NoError(t, err)
	message, confidential, err := acceptor.SecurityContext().Unwrap(wrapped)
	require.NoError(t, err)
	require.True(t, confidential)
	require.Equal(t, []byte("request"), message)
}

func TestMutualContextExchangeWithMechListMIC(t *testing.T) {
	initiator, acceptor, initial := newContextExchange(t, []int{gssapi.ContextFlagMutual, gssapi.ContextFlagInteg})
	initialToken := mustSPNEGOTestType[*SPNEGOToken](t, initial)
	initialToken.NegTokenInit.MechTypes = []asn1.ObjectIdentifier{
		gssapi.OIDMSLegacyKRB5.OID(),
		gssapi.OIDKRB5.OID(),
	}
	sequenceNumber, err := sequenceNumberUint64(initiator.authenticator.SeqNumber)
	require.NoError(t, err)
	require.NoError(t, initialToken.NegTokenInit.SetMechListMIC(initiator.replyKey, sequenceNumber))
	initiator.offeredMechTypes = append([]asn1.ObjectIdentifier(nil), initialToken.NegTokenInit.MechTypes...)
	initiator.requireMechMIC = true

	authenticated, _, status := acceptor.AcceptSecContext(initial)
	require.True(t, authenticated, status.Error())
	require.Equal(t, gssapi.StatusComplete, status.Code)
	response := mustSPNEGOTestType[*SPNEGOToken](t, acceptor.ResponseToken())
	require.NotEmpty(t, response.NegTokenResp.MechListMIC)
	require.Equal(t, gssapi.OIDMSLegacyKRB5.OID(), response.NegTokenResp.SupportedMech)

	authenticated, _, status = initiator.ContinueSecContext(response)
	require.True(t, authenticated, status.Error())
	require.Equal(t, gssapi.StatusComplete, status.Code)
}

func TestSequenceNumberRange(t *testing.T) {
	for _, value := range []int64{-1, math.MaxUint32 + 1} {
		if _, err := sequenceNumberUint64(value); err == nil {
			t.Fatalf("sequence number %d was accepted", value)
		}
	}
	for _, value := range []int64{0, 0x3fffffff, 0x47d200dc, 0x7fffffff, 0x80000000, math.MaxUint32} {
		got, err := sequenceNumberUint64(value)
		if err != nil {
			t.Fatalf("sequence number %d rejected: %v", value, err)
		}
		// #nosec G115 -- value is verified non-negative and <= math.MaxUint32 above.
		require.Equal(t, uint64(value), got)
	}
}

func TestContextExchangeRejectsTamperedMechList(t *testing.T) {
	initiator, acceptor, initial := newContextExchange(t, []int{gssapi.ContextFlagInteg})
	initialToken := mustSPNEGOTestType[*SPNEGOToken](t, initial)
	initialToken.NegTokenInit.MechTypes = []asn1.ObjectIdentifier{
		gssapi.OIDMSLegacyKRB5.OID(),
		gssapi.OIDKRB5.OID(),
	}
	sequenceNumber, err := sequenceNumberUint64(initiator.authenticator.SeqNumber)
	require.NoError(t, err)
	require.NoError(t, initialToken.NegTokenInit.SetMechListMIC(initiator.replyKey, sequenceNumber))
	initialToken.NegTokenInit.MechTypes[0] = asn1.ObjectIdentifier{1, 2, 3, 4}

	authenticated, _, status := acceptor.AcceptSecContext(initial)
	require.False(t, authenticated)
	require.Equal(t, gssapi.StatusBadMIC, status.Code)
}

func TestLegacyOIDFirstContextExchange(t *testing.T) {
	initiator, acceptor, initial := newContextExchangeWithOptions(t, KRB5TokenAPREQOptions{
		APOptions:           nil,
		ChannelBindings:     nil,
		DelegatedCredential: nil,
		Delegate:            false,
		ForceDelegation:     false,
		DelegationAddresses: nil,

		GSSAPIFlags: []int{gssapi.ContextFlagMutual, gssapi.ContextFlagInteg},
		MechTypes: []asn1.ObjectIdentifier{
			gssapi.OIDMSLegacyKRB5.OID(),
			gssapi.OIDKRB5.OID(),
		},
	})
	initialToken := mustSPNEGOTestType[*SPNEGOToken](t, initial)
	require.Equal(t, gssapi.OIDMSLegacyKRB5.OID(), initialToken.NegTokenInit.MechTypes[0])
	mechanismToken := mustSPNEGOTestType[*KRB5Token](t, initialToken.NegTokenInit.mechToken)
	require.Equal(t, gssapi.OIDMSLegacyKRB5.OID(), mechanismToken.OID)
	require.Empty(t, initialToken.NegTokenInit.MechListMIC)

	authenticated, _, status := acceptor.AcceptSecContext(initial)
	require.True(t, authenticated, status.Error())
	require.Equal(t, gssapi.StatusComplete, status.Code)
	authenticated, _, status = initiator.ContinueSecContext(acceptor.ResponseToken())
	require.True(t, authenticated, status.Error())
	require.Equal(t, gssapi.StatusComplete, status.Code)
}

func TestRequestMICContextExchange(t *testing.T) {
	initiator, acceptor, initial := newContextExchangeWithPreferences(t, KRB5TokenAPREQOptions{
		APOptions:           nil,
		ChannelBindings:     nil,
		DelegatedCredential: nil,
		Delegate:            false,
		ForceDelegation:     false,
		DelegationAddresses: nil,

		GSSAPIFlags: []int{gssapi.ContextFlagMutual, gssapi.ContextFlagInteg},
		MechTypes: []asn1.ObjectIdentifier{
			gssapi.OIDMSLegacyKRB5.OID(),
			gssapi.OIDKRB5.OID(),
		},
	}, []asn1.ObjectIdentifier{gssapi.OIDKRB5.OID(), gssapi.OIDMSLegacyKRB5.OID()})

	authenticated, _, status := acceptor.AcceptSecContext(initial)
	require.False(t, authenticated)
	require.Equal(t, gssapi.StatusContinueNeeded, status.Code)
	requestMIC := mustSPNEGOTestType[*SPNEGOToken](t, acceptor.ResponseToken())
	require.Equal(t, NegStateRequestMIC, requestMIC.NegTokenResp.State())
	require.Equal(t, gssapi.OIDKRB5.OID(), requestMIC.NegTokenResp.SupportedMech)
	require.NotEmpty(t, requestMIC.NegTokenResp.MechListMIC)

	authenticated, _, status = initiator.ContinueSecContext(requestMIC)
	require.False(t, authenticated)
	require.Equal(t, gssapi.StatusContinueNeeded, status.Code)
	initiatorMIC := initiator.ResponseToken()
	require.NotNil(t, initiatorMIC)
	require.NotNil(t, initiator.SecurityContext())
	require.Nil(t, acceptor.SecurityContext())

	authenticated, _, status = acceptor.AcceptSecContext(initiatorMIC)
	require.True(t, authenticated, status.Error())
	require.Equal(t, gssapi.StatusComplete, status.Code)
	requireSecurityContextsExchange(t, initiator, acceptor)
}

func TestRequestMICContextExchangeWithoutMutualAuth(t *testing.T) {
	initiator, acceptor, initial := newContextExchangeWithPreferences(t, KRB5TokenAPREQOptions{
		APOptions:           nil,
		ChannelBindings:     nil,
		DelegatedCredential: nil,
		Delegate:            false,
		ForceDelegation:     false,
		DelegationAddresses: nil,

		GSSAPIFlags: []int{gssapi.ContextFlagInteg},
		MechTypes: []asn1.ObjectIdentifier{
			gssapi.OIDMSLegacyKRB5.OID(),
			gssapi.OIDKRB5.OID(),
		},
	}, []asn1.ObjectIdentifier{gssapi.OIDKRB5.OID()})

	authenticated, _, status := acceptor.AcceptSecContext(initial)
	require.False(t, authenticated)
	require.Equal(t, gssapi.StatusContinueNeeded, status.Code)
	requestMIC := mustSPNEGOTestType[*SPNEGOToken](t, acceptor.ResponseToken())
	require.Empty(t, requestMIC.NegTokenResp.ResponseToken)

	authenticated, _, status = initiator.ContinueSecContext(requestMIC)
	require.False(t, authenticated)
	require.Equal(t, gssapi.StatusContinueNeeded, status.Code)
	authenticated, _, status = acceptor.AcceptSecContext(initiator.ResponseToken())
	require.True(t, authenticated, status.Error())
	require.Equal(t, gssapi.StatusComplete, status.Code)
	requireSecurityContextsExchange(t, initiator, acceptor)
}

func TestRequestMICContextExchangeRejectsTampering(t *testing.T) {
	tests := map[string]func(*SPNEGOToken){
		"acceptor MIC": func(token *SPNEGOToken) {
			token.NegTokenResp.MechListMIC[len(token.NegTokenResp.MechListMIC)-1] ^= 0xff
		},
		"initiator MIC": nil,
	}
	for name, tamperResponse := range tests {
		t.Run(name, func(t *testing.T) {
			initiator, acceptor, initial := newContextExchangeWithPreferences(t, KRB5TokenAPREQOptions{
				APOptions:           nil,
				ChannelBindings:     nil,
				DelegatedCredential: nil,
				Delegate:            false,
				ForceDelegation:     false,
				DelegationAddresses: nil,

				GSSAPIFlags: []int{gssapi.ContextFlagMutual, gssapi.ContextFlagInteg},
				MechTypes: []asn1.ObjectIdentifier{
					gssapi.OIDMSLegacyKRB5.OID(),
					gssapi.OIDKRB5.OID(),
				},
			}, []asn1.ObjectIdentifier{gssapi.OIDKRB5.OID()})
			authenticated, _, status := acceptor.AcceptSecContext(initial)
			require.False(t, authenticated)
			require.Equal(t, gssapi.StatusContinueNeeded, status.Code)
			requestMIC := mustSPNEGOTestType[*SPNEGOToken](t, acceptor.ResponseToken())

			if tamperResponse != nil {
				tamperResponse(requestMIC)
				authenticated, _, status = initiator.ContinueSecContext(requestMIC)
				require.False(t, authenticated)
				require.Equal(t, gssapi.StatusBadMIC, status.Code)
				return
			}

			authenticated, _, status = initiator.ContinueSecContext(requestMIC)
			require.False(t, authenticated)
			require.Equal(t, gssapi.StatusContinueNeeded, status.Code)
			initiatorMIC := mustSPNEGOTestType[*SPNEGOToken](t, initiator.ResponseToken())
			initiatorMIC.NegTokenResp.MechListMIC[len(initiatorMIC.NegTokenResp.MechListMIC)-1] ^= 0xff
			authenticated, _, status = acceptor.AcceptSecContext(initiatorMIC)
			require.False(t, authenticated)
			require.Equal(t, gssapi.StatusBadMIC, status.Code)
		})
	}
}

func TestDCEContextExchange(t *testing.T) {
	initiator, acceptor, initial := newContextExchange(t, []int{gssapi.ContextFlagDCEStyle, gssapi.ContextFlagInteg})
	initialKRB, ok := initial.(*KRB5Token)
	require.True(t, ok)
	require.True(t, initialKRB.raw)

	authenticated, _, status := acceptor.AcceptSecContext(initial)
	require.False(t, authenticated)
	require.Equal(t, gssapi.StatusContinueNeeded, status.Code)
	require.Nil(t, initiator.SecurityContext())
	require.Nil(t, acceptor.SecurityContext())
	require.NotNil(t, acceptor.ResponseToken())

	authenticated, _, status = initiator.ContinueSecContext(acceptor.ResponseToken())
	require.True(t, authenticated)
	require.Equal(t, gssapi.StatusComplete, status.Code)
	require.NotNil(t, initiator.SecurityContext())
	require.Nil(t, acceptor.SecurityContext())
	require.NotNil(t, initiator.ResponseToken())

	authenticated, _, status = acceptor.ContinueSecContext(initiator.ResponseToken())
	require.True(t, authenticated)
	require.Equal(t, gssapi.StatusComplete, status.Code)
	requireSecurityContextsExchange(t, initiator, acceptor)

	require.Error(t, acceptor.AcquireCred())
	_, initErr := acceptor.InitSecContext()
	require.Error(t, initErr)
}

func requireSecurityContextsExchange(t *testing.T, initiator, acceptor *SPNEGO) {
	t.Helper()
	require.NotNil(t, initiator.SecurityContext())
	require.NotNil(t, acceptor.SecurityContext())
	require.Equal(t, initiator.contextSend, acceptor.contextReceive)
	require.Equal(t, acceptor.contextSend, initiator.contextReceive)
	require.Equal(t, initiator.acceptorSubkey, acceptor.acceptorSubkey)
	request, err := initiator.SecurityContext().Wrap([]byte("request"), true)
	require.NoError(t, err)
	message, confidential, err := acceptor.SecurityContext().Unwrap(request)
	require.NoError(t, err)
	require.True(t, confidential)
	require.Equal(t, []byte("request"), message)
	response, err := acceptor.SecurityContext().Wrap([]byte("response"), true)
	require.NoError(t, err)
	message, confidential, err = initiator.SecurityContext().Unwrap(response)
	require.NoError(t, err)
	require.True(t, confidential)
	require.Equal(t, []byte("response"), message)
}

func TestDCEContextExchangeRejectsWrongFinalSequence(t *testing.T) {
	initiator, acceptor, initial := newContextExchange(t, []int{gssapi.ContextFlagDCEStyle, gssapi.ContextFlagInteg})
	authenticated, _, status := acceptor.AcceptSecContext(initial)
	require.False(t, authenticated)
	require.Equal(t, gssapi.StatusContinueNeeded, status.Code)

	authenticated, _, status = initiator.ContinueSecContext(acceptor.ResponseToken())
	require.True(t, authenticated)
	require.Equal(t, gssapi.StatusComplete, status.Code)

	wrongFinal, err := messages.NewAPRep(messages.EncAPRepPart{
		Subkey: types.EncryptionKey{KeyType: 0, KeyValue: nil},

		CTime:          time.Now().UTC(),
		Cusec:          microseconds(time.Now().UTC()),
		SequenceNumber: acceptor.sequenceNumber + 1,
	}, acceptor.replyKey)
	require.NoError(t, err)
	wrongToken := NewKRB5TokenAPREP(wrongFinal, true)
	authenticated, _, status = acceptor.ContinueSecContext(&wrongToken)
	require.False(t, authenticated)
	require.Equal(t, gssapi.StatusDefectiveToken, status.Code)
}

func TestDCEContextExchangeTicketKeyFallbackAndLeg3RoundTrip(t *testing.T) {
	initiator, _, _ := newContextExchange(
		t,
		[]int{gssapi.ContextFlagDCEStyle, gssapi.ContextFlagInteg, gssapi.ContextFlagConf},
	)
	_, hasKeyBefore := initiator.SessionKey()
	require.False(t, hasKeyBefore)

	acceptorSubkey := types.EncryptionKey{
		KeyType:  etypeid.AES256_CTS_HMAC_SHA1_96,
		KeyValue: []byte("0123456789abcdef0123456789abcdef"),
	}
	const acceptorSequence = 12345
	serverTime := time.Now().UTC().Truncate(time.Second)
	const serverUsec = 54321

	// Windows / MIT krb5 encrypts Leg-2 AP-REP with the ticket session key (not the initiator subkey).
	leg2Reply, err := messages.NewAPRep(messages.EncAPRepPart{
		CTime:          serverTime,
		Cusec:          serverUsec,
		Subkey:         acceptorSubkey,
		SequenceNumber: acceptorSequence,
	}, initiator.ticketKey)
	require.NoError(t, err)
	leg2Token := NewKRB5TokenAPREP(leg2Reply, true)

	authenticated, _, status := initiator.ContinueSecContext(&leg2Token)
	require.True(t, authenticated, status.Error())
	require.Equal(t, gssapi.StatusComplete, status.Code)
	require.Equal(t, acceptorSubkey, initiator.contextKey)

	gotKey, ok := initiator.SessionKey()
	require.True(t, ok)
	require.Equal(t, acceptorSubkey, gotKey)

	// Leg-3 AP-REP must be encrypted with the ticket session key and echo acceptorSequence & timestamp.
	leg3Token := mustSPNEGOTestType[*KRB5Token](t, initiator.ResponseToken())
	require.True(t, leg3Token.raw)
	require.True(t, leg3Token.IsAPRep())
	require.NoError(t, leg3Token.APRep.VerifyDCE(initiator.ticketKey, acceptorSequence, true, 5*time.Minute))
	require.True(t, leg3Token.APRep.DecryptedEncPart.CTime.Equal(serverTime))
	require.Equal(t, serverUsec, leg3Token.APRep.DecryptedEncPart.Cusec)

	// Verify per-message WrapEx / UnwrapEx interop using the negotiated acceptor subkey and sequence numbers.
	initiatorSeq, err := sequenceNumberUint64(initiator.authenticator.SeqNumber)
	require.NoError(t, err)
	acceptorCtx, err := gssapi.NewSecurityContext(acceptorSubkey, false, acceptorSequence, initiatorSeq, true)
	require.NoError(t, err)
	initiatorExt := mustSPNEGOTestType[gssapi.ExtendedMessageProtector](t, initiator.SecurityContext())

	aad := []byte("DCE-RPC-HDR")
	stubPlain := []byte("DCE-RPC-STUB-PAYLOAD")
	stub := append([]byte(nil), stubPlain...)
	wrapTrailer, err := initiatorExt.WrapEx([]gssapi.IOVBuffer{
		{Type: gssapi.IOVBufferSignOnly, Data: aad},
		{Type: gssapi.IOVBufferData, Data: stub},
	})
	require.NoError(t, err)
	require.NoError(t, acceptorCtx.UnwrapEx([]gssapi.IOVBuffer{
		{Type: gssapi.IOVBufferSignOnly, Data: aad},
		{Type: gssapi.IOVBufferData, Data: stub},
	}, wrapTrailer))
	require.Equal(t, stubPlain, stub)
}

func TestSPNEGOFramedDCEContextExchange(t *testing.T) {
	initiator, acceptor, initial := newContextExchangeWithOptions(t, KRB5TokenAPREQOptions{
		GSSAPIFlags:     []int{gssapi.ContextFlagDCEStyle, gssapi.ContextFlagInteg, gssapi.ContextFlagConf},
		SPNEGOFramedDCE: true,
	})
	initialSPNEGO := mustSPNEGOTestType[*SPNEGOToken](t, initial)
	require.True(t, initialSPNEGO.Init)

	authenticated, _, status := acceptor.AcceptSecContext(initialSPNEGO)
	require.False(t, authenticated)
	require.Equal(t, gssapi.StatusContinueNeeded, status.Code)
	leg2 := mustSPNEGOTestType[*SPNEGOToken](t, acceptor.ResponseToken())
	require.True(t, leg2.Resp)
	require.Equal(t, NegStateAcceptIncomplete, leg2.NegTokenResp.State())
	require.NotEmpty(t, leg2.NegTokenResp.ResponseToken)

	authenticated, _, status = initiator.ContinueSecContext(leg2)
	require.True(t, authenticated, status.Error())
	require.Equal(t, gssapi.StatusComplete, status.Code)
	leg3 := mustSPNEGOTestType[*SPNEGOToken](t, initiator.ResponseToken())
	require.True(t, leg3.Resp)
	require.Equal(t, NegStateAcceptIncomplete, leg3.NegTokenResp.State())
	require.NotEmpty(t, leg3.NegTokenResp.ResponseToken)

	authenticated, _, status = acceptor.ContinueSecContext(leg3)
	require.True(t, authenticated, status.Error())
	require.Equal(t, gssapi.StatusComplete, status.Code)

	initKey, ok := initiator.SessionKey()
	require.True(t, ok)
	accKey, ok := acceptor.SessionKey()
	require.True(t, ok)
	require.Equal(t, initKey, accKey)
	requireSecurityContextsExchange(t, initiator, acceptor)
}

func TestSPNEGOFramedDCERejectsNonResponseContinuation(t *testing.T) {
	initiator, _, initial := newContextExchangeWithOptions(t, KRB5TokenAPREQOptions{
		GSSAPIFlags:     []int{gssapi.ContextFlagDCEStyle, gssapi.ContextFlagInteg},
		SPNEGOFramedDCE: true,
	})
	initToken := mustSPNEGOTestType[*SPNEGOToken](t, initial)
	authenticated, _, status := initiator.ContinueSecContext(initToken)
	require.False(t, authenticated)
	require.Equal(t, gssapi.StatusDefectiveToken, status.Code)
}

func TestDCEContextExchangeHighUint32AcceptorSequence(t *testing.T) {
	initiator, _, _ := newContextExchange(
		t,
		[]int{gssapi.ContextFlagDCEStyle, gssapi.ContextFlagInteg, gssapi.ContextFlagConf},
	)

	acceptorSubkey := types.EncryptionKey{
		KeyType:  etypeid.AES256_CTS_HMAC_SHA1_96,
		KeyValue: []byte("0123456789abcdef0123456789abcdef"),
	}
	const acceptorSequence int64 = 0x87d200dc
	serverTime := time.Now().UTC().Truncate(time.Second)
	const serverUsec = 123456

	leg2Reply, err := messages.NewAPRep(messages.EncAPRepPart{
		CTime:          serverTime,
		Cusec:          serverUsec,
		Subkey:         acceptorSubkey,
		SequenceNumber: acceptorSequence,
	}, initiator.ticketKey)
	require.NoError(t, err)
	leg2Token := NewKRB5TokenAPREP(leg2Reply, true)

	authenticated, _, status := initiator.ContinueSecContext(&leg2Token)
	require.True(t, authenticated, status.Error())
	require.Equal(t, gssapi.StatusComplete, status.Code)
	require.Equal(t, acceptorSequence, initiator.sequenceNumber)

	initiatorSeq, err := sequenceNumberUint64(initiator.authenticator.SeqNumber)
	require.NoError(t, err)
	acceptorCtx, err := gssapi.NewSecurityContext(
		acceptorSubkey, false, uint64(acceptorSequence), initiatorSeq, true,
	)
	require.NoError(t, err)

	// Verify GetMIC / VerifyMIC in both directions.
	initMIC, err := initiator.SecurityContext().GetMIC([]byte("initiator-mic"))
	require.NoError(t, err)
	require.NoError(t, acceptorCtx.VerifyMIC([]byte("initiator-mic"), initMIC))

	accMIC, err := acceptorCtx.GetMIC([]byte("acceptor-mic"))
	require.NoError(t, err)
	require.NoError(t, initiator.SecurityContext().VerifyMIC([]byte("acceptor-mic"), accMIC))

	// Verify WrapEx / UnwrapEx in both directions.
	initiatorExt := mustSPNEGOTestType[gssapi.ExtendedMessageProtector](t, initiator.SecurityContext())
	aad := []byte("RPC-HDR")
	stubPlain := []byte("high-seq-payload")

	stub := append([]byte(nil), stubPlain...)
	initTrailer, err := initiatorExt.WrapEx([]gssapi.IOVBuffer{
		{Type: gssapi.IOVBufferSignOnly, Data: aad},
		{Type: gssapi.IOVBufferData, Data: stub},
	})
	require.NoError(t, err)
	require.NoError(t, acceptorCtx.UnwrapEx([]gssapi.IOVBuffer{
		{Type: gssapi.IOVBufferSignOnly, Data: aad},
		{Type: gssapi.IOVBufferData, Data: stub},
	}, initTrailer))
	require.Equal(t, stubPlain, stub)

	respStub := append([]byte(nil), stubPlain...)
	accTrailer, err := acceptorCtx.WrapEx([]gssapi.IOVBuffer{
		{Type: gssapi.IOVBufferSignOnly, Data: aad},
		{Type: gssapi.IOVBufferData, Data: respStub},
	})
	require.NoError(t, err)
	require.NoError(t, initiatorExt.UnwrapEx([]gssapi.IOVBuffer{
		{Type: gssapi.IOVBufferSignOnly, Data: aad},
		{Type: gssapi.IOVBufferData, Data: respStub},
	}, accTrailer))
	require.Equal(t, stubPlain, respStub)
}

func TestSPNEGOInvalidAcceptorTokens(t *testing.T) {
	acceptor := NewAcceptor(keytab.New())
	init := new(SPNEGOToken)
	init.Init = true
	authenticated, _, status := acceptor.AcceptSecContext(init)
	require.False(t, authenticated)
	require.Equal(t, gssapi.StatusDefectiveToken, status.Code)
	authenticated, _, status = acceptor.AcceptSecContext(new(KRB5Token))
	require.False(t, authenticated)
	require.Equal(t, gssapi.StatusDefectiveToken, status.Code)
}

func TestSPNEGORejectsTypedNilContinuationTokens(t *testing.T) {
	cl := mustSPNEGOClientWithPassword(t, "alice", "EXAMPLE.ORG", "password", config.New())
	initiator := NewInitiator(cl, "HTTP/server")
	var missingResponse *SPNEGOToken
	authenticated, ctx, status := initiator.ContinueSecContext(missingResponse)
	require.False(t, authenticated)
	require.Nil(t, ctx)
	require.Equal(t, gssapi.StatusDefectiveToken, status.Code)

	acceptor := NewAcceptor(keytab.New())
	var missingAPRep *KRB5Token
	authenticated, ctx, status = acceptor.ContinueSecContext(missingAPRep)
	require.False(t, authenticated)
	require.Nil(t, ctx)
	require.Equal(t, gssapi.StatusDefectiveToken, status.Code)

	acceptor.pendingMechMIC = true
	authenticated, ctx, status = acceptor.AcceptSecContext(missingResponse)
	require.False(t, authenticated)
	require.Nil(t, ctx)
	require.Equal(t, gssapi.StatusDefectiveToken, status.Code)
}

func TestSPNEGOInvalidInitiatorTransitions(t *testing.T) {
	cl := mustSPNEGOClientWithPassword(t, "alice", "EXAMPLE.ORG", "password", config.New())
	clientMechanism := NewInitiator(cl, "HTTP/server")
	require.True(t, clientMechanism.OID().Equal(gssapi.OIDSPNEGO.OID()))
	clientMechanism.offeredMechTypes = []asn1.ObjectIdentifier{gssapi.OIDKRB5.OID()}
	clientMechanism.initiatorOptions.GSSAPIFlags = []int{gssapi.ContextFlagMutual}
	init := new(SPNEGOToken)
	init.Init = true
	tests := []struct {
		name  string
		token gssapi.ContextToken
		code  int
	}{
		{name: "not response", token: init, code: gssapi.StatusDefectiveToken},
		{
			name:  "rejected",
			token: responseNegotiationToken(mechanismResponse(NegStateReject, nil, nil)),
			code:  gssapi.StatusBadMech,
		},
		{
			name:  "unoffered mechanism",
			token: responseNegotiationToken(mechanismResponse(NegStateAcceptCompleted, gssapi.OIDNegoEx.OID(), nil)),
			code:  gssapi.StatusBadMech,
		},
		{
			name:  "missing AP reply",
			token: responseNegotiationToken(mechanismResponse(NegStateAcceptCompleted, gssapi.OIDKRB5.OID(), nil)),
			code:  gssapi.StatusDefectiveToken,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			gotAuthenticated, _, gotStatus := clientMechanism.ContinueSecContext(test.token)
			require.False(t, gotAuthenticated)
			require.Equal(t, test.code, gotStatus.Code)
		})
	}
}

func TestSPNEGORejectsUnsolicitedDCEFinalReply(t *testing.T) {
	acceptor := NewAcceptor(keytab.New())
	key := types.EncryptionKey{KeyType: etypeid.AES128_CTS_HMAC_SHA1_96, KeyValue: []byte("0123456789abcdef")}
	reply, err := messages.NewAPRep(messages.EncAPRepPart{
		CTime:          time.Time{},
		Cusec:          0,
		Subkey:         types.EncryptionKey{KeyType: 0, KeyValue: nil},
		SequenceNumber: 1,
	}, key)
	require.NoError(t, err)
	rawReply := NewKRB5TokenAPREP(reply, true)
	authenticated, _, status := acceptor.ContinueSecContext(&rawReply)
	require.False(t, authenticated)
	require.Equal(t, gssapi.StatusNoContext, status.Code)
}

func TestSPNEGOContinuationRequiresMIC(t *testing.T) {
	var options KRB5TokenAPREQOptions
	cl := mustSPNEGOClientWithPassword(t, "alice", "EXAMPLE.ORG", "password", config.New())
	mechanism := NewInitiatorWithOptions(cl, "HTTP/server", options)
	mechanism.offeredMechTypes = []asn1.ObjectIdentifier{gssapi.OIDKRB5.OID()}
	mechanism.requireMechMIC = true
	mechanism.replyKey = types.EncryptionKey{
		KeyType:  etypeid.AES128_CTS_HMAC_SHA1_96,
		KeyValue: []byte("0123456789abcdef"),
	}
	token := responseNegotiationToken(mechanismResponse(NegStateAcceptCompleted, gssapi.OIDKRB5.OID(), nil))
	authenticated, _, status := mechanism.ContinueSecContext(token)
	require.False(t, authenticated)
	require.Equal(t, gssapi.StatusBadMIC, status.Code)
}

//nolint:ireturn // A fixture can start with either a SPNEGO token or a raw DCE Kerberos token.
func newContextExchange(t *testing.T, contextFlags []int) (*SPNEGO, *SPNEGO, gssapi.ContextToken) {
	return newContextExchangeWithOptions(t, KRB5TokenAPREQOptions{
		APOptions:           nil,
		MechTypes:           nil,
		ChannelBindings:     nil,
		DelegatedCredential: nil,
		Delegate:            false,
		ForceDelegation:     false,
		DelegationAddresses: nil,
		GSSAPIFlags:         contextFlags,
	})
}

//nolint:ireturn // A fixture can start with either a SPNEGO token or a raw DCE Kerberos token.
func newContextExchangeWithOptions(
	t *testing.T,
	options KRB5TokenAPREQOptions,
) (*SPNEGO, *SPNEGO, gssapi.ContextToken) {
	return newContextExchangeWithPreferences(t, options, nil)
}

//nolint:ireturn // A fixture can start with either a SPNEGO token or a raw DCE Kerberos token.
func newContextExchangeWithPreferences(
	t *testing.T,
	options KRB5TokenAPREQOptions,
	preferredMechs []asn1.ObjectIdentifier,
) (*SPNEGO, *SPNEGO, gssapi.ContextToken) {
	t.Helper()
	b, err := hex.DecodeString(testdata.HTTP_KEYTAB)
	require.NoError(t, err)
	kt := keytab.New()
	require.NoError(t, kt.Unmarshal(b))
	const realm = "TEST.GOKRB5"
	username := fmt.Sprintf("testuser%d", contextExchangeID.Add(1))
	cname := types.NewPrincipalName(1, username)
	sname := types.NewPrincipalName(1, "HTTP/host.test.gokrb5")
	now := time.Now().UTC()
	ticketFlags := types.NewKrbFlags()
	ticket, sessionKey, err := messages.NewTicket(
		cname, realm, sname, realm, ticketFlags, kt, 18, 1,
		now, now, now.Add(time.Hour), now.Add(2*time.Hour),
	)
	require.NoError(t, err)
	ticketBytes, err := ticket.Marshal()
	require.NoError(t, err)
	cache := credentials.NewCCache(cname, realm)
	cache.AddCredential(&credentials.Credential{
		IsSKey:       false,
		Addresses:    nil,
		AuthData:     nil,
		SecondTicket: nil,

		Client: credentials.Principal{Realm: realm, PrincipalName: cname},
		Server: credentials.Principal{Realm: realm, PrincipalName: sname},
		Key:    sessionKey, AuthTime: now, StartTime: now.Add(-time.Minute), EndTime: now.Add(time.Hour),
		RenewTill: now.Add(2 * time.Hour), TicketFlags: ticketFlags, Ticket: ticketBytes,
	})
	cl, err := client.NewFromCCache(cache, config.New())
	require.NoError(t, err)
	initiator := NewInitiatorWithOptions(cl, sname.PrincipalNameString(), options)
	initial, err := initiator.InitSecContext()
	require.NoError(t, err)
	acceptor := NewAcceptorWithMechTypes(kt, preferredMechs, service.DecodePAC(false))
	return initiator, acceptor, initial
}
