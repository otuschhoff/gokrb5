package spnego

import (
	"container/list"
	"crypto/rand"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/otuschhoff/gokrb5/v9/credentials"
	"github.com/otuschhoff/gokrb5/v9/gssapi"
	"github.com/otuschhoff/gokrb5/v9/keytab"
	"github.com/otuschhoff/gokrb5/v9/service"
	"github.com/otuschhoff/gokrb5/v9/types"
)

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
)

func encodeNegotiateHeader(token []byte) string {
	if len(token) == 0 {
		return HTTPHeaderAuthResponseValueKey
	}
	const prefix = HTTPHeaderAuthResponseValueKey + " "
	buf := make([]byte, len(prefix)+base64.StdEncoding.EncodedLen(len(token)))
	copy(buf, prefix)
	base64.StdEncoding.Encode(buf[len(prefix):], token)
	return string(buf)
}

// SPNEGOKRB5Authenticate is a Kerberos SPNEGO authentication HTTP handler wrapper.
//
//nolint:revive // Preserve the published middleware name.
func SPNEGOKRB5Authenticate(inner http.Handler, kt *keytab.Keytab, settings ...service.Option) http.Handler {
	handlerSettings := make([]service.Option, 0, len(settings)+1)
	handlerSettings = append(handlerSettings, service.ReplayCache(service.NewReplayCache(0)))
	handlerSettings = append(handlerSettings, settings...)
	baseSettings := service.NewSettings(kt, handlerSettings...)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		spnego := kerberosServiceForRequest(r.RemoteAddr, baseSettings)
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

func kerberosServiceForRequest(addr string, base *service.Settings) *SPNEGO {
	spnego := new(SPNEGO)
	h, err := types.GetHostAddress(addr)
	if err != nil {
		spnego.serviceSettings = base
		spnego.Log("%s - SPNEGO could not parse client address: %v", addr, err)
		return spnego
	}
	if len(base.ClientAddress().Address) > 0 {
		spnego.serviceSettings = base
		return spnego
	}
	spnego.serviceSettings = base.CloneWithClientAddress(h)
	return spnego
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
	// contextHTTPExchangeTTL bounds incomplete multi-round HTTP SPNEGO handshakes.
	contextHTTPExchangeTTL    = 2 * time.Minute
	contextHTTPExchangeIDSize = 16
	// maxContextHTTPExchanges caps concurrent in-flight HTTP SPNEGO handshakes.
	maxContextHTTPExchanges = 4096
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
	writer.Header().Set(HTTPHeaderAuthResponse, encodeNegotiateHeader(output))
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
