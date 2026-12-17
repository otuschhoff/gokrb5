package client

import (
	"bytes"
	"context"
	"encoding/asn1"
	"encoding/json"
	"fmt"
	"log/slog"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/otuschhoff/gokrb5/v9/iana/msflags"
	"github.com/otuschhoff/gokrb5/v9/iana/nametype"
	"github.com/otuschhoff/gokrb5/v9/iana/patype"
	"github.com/otuschhoff/gokrb5/v9/krberror"
	"github.com/otuschhoff/gokrb5/v9/messages"
	"github.com/otuschhoff/gokrb5/v9/types"
)

const (
	tgtServiceName      = "krbtgt"
	renewalWindowParts  = 6
	renewalElapsedParts = renewalWindowParts - 1
	minRenewalBackoff   = time.Second
	maxRenewalBackoff   = time.Minute
)

// sessions hold TGTs and are keyed on the realm name
type sessions struct {
	Entries map[string]*session
	mux     sync.RWMutex
}

// JSON return information about the held sessions in a JSON format.
func (s *sessions) JSON() (string, error) {
	s.mux.RLock()
	var js []jsonSession
	if len(s.Entries) > 0 {
		js = make([]jsonSession, 0, len(s.Entries))
	}
	keys := make([]string, 0, len(s.Entries))
	for k := range s.Entries {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		session := s.Entries[k]
		if session == nil {
			continue
		}
		r, at, et, rt, kt := session.timeDetails()
		j := jsonSession{
			Realm:                r,
			AuthTime:             at,
			EndTime:              et,
			RenewTill:            rt,
			SessionKeyExpiration: kt,
		}
		js = append(js, j)
	}
	s.mux.RUnlock()
	b, err := json.MarshalIndent(js, "", "  ")
	if err != nil {
		return "", fmt.Errorf("encode TGT sessions as JSON: %w", err)
	}
	return string(b), nil
}

// destroy erases all sessions
func (s *sessions) destroy() {
	if s == nil {
		return
	}
	s.mux.Lock()
	defer s.mux.Unlock()
	for k, e := range s.Entries {
		if e != nil {
			e.destroy()
		}
		delete(s.Entries, k)
	}
}

// update replaces a session with the one provided or adds it as a new one
func (s *sessions) update(sess *session) {
	if s == nil || sess == nil {
		return
	}
	s.mux.Lock()
	defer s.mux.Unlock()
	realmKey := strings.ToUpper(sess.realm)
	// if a session already exists for this, cancel its auto renew.
	if previous := s.Entries[realmKey]; previous != nil && previous != sess {
		previous.mux.Lock()
		cancel := previous.cancel
		previous.cancel = nil
		previous.mux.Unlock()
		if cancel != nil {
			cancel()
		}
	}
	s.Entries[realmKey] = sess
}

// get returns the session for the realm specified
func (s *sessions) get(realm string) (*session, bool) {
	if s == nil {
		return nil, false
	}
	s.mux.RLock()
	defer s.mux.RUnlock()
	sess := s.Entries[strings.ToUpper(realm)]
	return sess, sess != nil
}

// session holds the TGT details for a realm
type session struct {
	realm                string
	authTime             time.Time
	startTime            time.Time
	endTime              time.Time
	renewTill            time.Time
	tgt                  messages.Ticket
	sessionKey           types.EncryptionKey
	ticketFlags          asn1.BitString
	addresses            []types.HostAddress
	authData             []types.AuthorizationDataEntry
	isSKey               bool
	secondTicket         []byte
	sessionKeyExpiration time.Time
	supportedEncTypes    msflags.SupportedEncTypes
	cancel               context.CancelFunc
	mux                  sync.RWMutex
}

// jsonSession is used to enable marshaling some information of a session in a JSON format
type jsonSession struct {
	Realm                string
	AuthTime             time.Time
	EndTime              time.Time
	RenewTill            time.Time
	SessionKeyExpiration time.Time
}

// AddSession adds a session for a realm with a TGT to the client's session cache.
// A goroutine is started to automatically renew the TGT before expiry.
func (cl *Client) addSession(tgt messages.Ticket, dep messages.EncKDCRepPart) {
	if len(tgt.SName.NameString) == 0 || !strings.EqualFold(tgt.SName.NameString[0], tgtServiceName) {
		// Not a TGT
		return
	}
	realm := tgt.SName.NameString[len(tgt.SName.NameString)-1]
	supportedEncTypes, err := getSupportedEncTypes(dep.EncPAData)
	if err != nil {
		cl.LogAttrs(
			context.Background(),
			slog.LevelWarn,
			"could not parse PA-SUPPORTED-ENCTYPES",
			slog.String("realm", realm),
			slog.Any("err", err),
		)
	}
	s := &session{
		realm:                realm,
		authTime:             dep.AuthTime,
		startTime:            dep.StartTime,
		endTime:              dep.EndTime,
		renewTill:            dep.RenewTill,
		tgt:                  tgt,
		sessionKey:           dep.Key,
		ticketFlags:          dep.Flags,
		addresses:            append([]types.HostAddress(nil), dep.CAddr...),
		authData:             nil,
		isSKey:               false,
		secondTicket:         nil,
		sessionKeyExpiration: dep.KeyExpiration,
		supportedEncTypes:    supportedEncTypes,
		cancel:               nil,
		mux:                  sync.RWMutex{},
	}
	cl.sessions.update(s)
	cl.enableAutoSessionRenewal(s)
	cl.LogAttrs(
		context.Background(),
		slog.LevelInfo,
		"TGT session added",
		slog.String("realm", realm),
		slog.Time("end_time", dep.EndTime),
	)
}

// update overwrites the session details with those from the TGT and decrypted encPart
func (s *session) update(tgt messages.Ticket, dep messages.EncKDCRepPart) {
	if s == nil {
		return
	}
	s.mux.Lock()
	defer s.mux.Unlock()
	s.authTime = dep.AuthTime
	s.startTime = dep.StartTime
	s.endTime = dep.EndTime
	s.renewTill = dep.RenewTill
	s.tgt = tgt
	s.sessionKey = dep.Key
	s.ticketFlags = dep.Flags
	s.addresses = append([]types.HostAddress(nil), dep.CAddr...)
	s.sessionKeyExpiration = dep.KeyExpiration
	if supported, err := getSupportedEncTypes(dep.EncPAData); err == nil {
		s.supportedEncTypes = supported
	}
}

func getSupportedEncTypes(paData types.PADataSequence) (msflags.SupportedEncTypes, error) {
	for i := range paData {
		if paData[i].PADataType != patype.PA_SUPPORTED_ETYPES {
			continue
		}
		value, err := paData[i].GetPASupportedEncTypes()
		return msflags.SupportedEncTypes(value), err
	}
	return 0, nil
}

func (s *session) supportedEncryptionTypes() msflags.SupportedEncTypes {
	if s == nil {
		return 0
	}
	s.mux.RLock()
	defer s.mux.RUnlock()
	return s.supportedEncTypes
}

// destroy will cancel any auto renewal of the session and set the expiration times to the current time
func (s *session) destroy() {
	if s == nil {
		return
	}
	s.mux.Lock()
	cancel := s.cancel
	s.cancel = nil
	s.endTime = time.Now().UTC()
	s.renewTill = s.endTime
	s.sessionKeyExpiration = s.endTime
	s.sessionKey.Clear()
	s.tgt.DecryptedEncPart.Key.Clear()
	s.mux.Unlock()
	if cancel != nil {
		cancel()
	}
}

// valid informs if the TGT is still within the valid time window
func (s *session) valid() bool {
	if s == nil {
		return false
	}
	s.mux.RLock()
	defer s.mux.RUnlock()
	t := time.Now().UTC()
	if t.Before(s.endTime) && s.authTime.Before(t) {
		return true
	}
	return false
}

// tgtDetails is a thread safe way to get the session's realm, TGT and session key values
func (s *session) tgtDetails() (string, messages.Ticket, types.EncryptionKey) {
	if s == nil {
		var ticket messages.Ticket
		var key types.EncryptionKey
		return "", ticket, key
	}
	s.mux.RLock()
	defer s.mux.RUnlock()
	key := s.sessionKey
	key.KeyValue = bytes.Clone(s.sessionKey.KeyValue)
	return s.realm, s.tgt, key
}

// timeDetails is a thread safe way to get the session's validity time values
func (s *session) timeDetails() (string, time.Time, time.Time, time.Time, time.Time) {
	if s == nil {
		return "", time.Time{}, time.Time{}, time.Time{}, time.Time{}
	}
	s.mux.RLock()
	defer s.mux.RUnlock()
	return s.realm, s.authTime, s.endTime, s.renewTill, s.sessionKeyExpiration
}

// enableAutoSessionRenewal turns on the automatic renewal for the client's TGT session.
func (cl *Client) enableAutoSessionRenewal(s *session) {
	ctx, cancel := context.WithCancel(context.Background())
	s.mux.Lock()
	if s.cancel != nil {
		s.cancel()
	}
	s.cancel = cancel
	s.mux.Unlock()
	go cl.autoRenewSession(ctx, s)
}

func (cl *Client) autoRenewSession(ctx context.Context, s *session) {
	defer func() {
		if r := recover(); r != nil {
			cl.LogAttrs(ctx, slog.LevelError, "recovered panic in TGT auto-renewal", slog.Any("panic", r))
		}
	}()
	var backoff time.Duration
	for {
		wait := nextRenewalWait(s, backoff)
		if wait < 0 {
			return
		}
		timer := time.NewTimer(wait)
		select {
		case <-timer.C:
			renewal, err := cl.refreshSessionContext(ctx, s)
			if err != nil {
				cl.LogAttrs(ctx, slog.LevelWarn, "error refreshing session", slog.Any("err", err))
				backoff = nextRenewalBackoff(backoff)
				continue
			}
			backoff = 0
			if !renewal {
				// The new login started a replacement renewal goroutine.
				return
			}
		case <-ctx.Done():
			timer.Stop()
			return
		}
	}
}

func nextRenewalWait(s *session, backoff time.Duration) time.Duration {
	s.mux.RLock()
	remaining := time.Until(s.endTime)
	s.mux.RUnlock()
	if remaining <= 0 {
		return -1
	}
	if backoff > 0 {
		return min(backoff, remaining)
	}
	return (remaining * renewalElapsedParts) / renewalWindowParts
}

func nextRenewalBackoff(current time.Duration) time.Duration {
	if current <= 0 {
		return minRenewalBackoff
	}
	return min(current*2, maxRenewalBackoff)
}

// renewTGT renews the client's TGT session.
func (cl *Client) renewTGT(s *session) error {
	return cl.renewTGTContext(context.Background(), s)
}

func (cl *Client) renewTGTContext(ctx context.Context, s *session) error {
	realm, tgt, skey := s.tgtDetails()
	spn := types.PrincipalName{
		NameType:   nametype.KRB_NT_SRV_INST,
		NameString: []string{tgtServiceName, realm},
	}
	_, tgsRep, err := cl.TGSREQGenerateAndExchangeContext(ctx, spn, cl.credentials.Domain(), tgt, skey, true)
	if err != nil {
		return krberror.Wrap(krberror.ErrKRBMsg, err, "error renewing TGT for %s", realm)
	}
	s.update(tgsRep.Ticket, tgsRep.DecryptedEncPart)
	cl.sessions.update(s)
	cl.LogAttrs(
		ctx,
		slog.LevelInfo,
		"TGT session renewed",
		slog.String("realm", realm),
		slog.Time("end_time", tgsRep.DecryptedEncPart.EndTime),
	)
	return nil
}

// Renew renews the TGT session for the client's realm.
func (cl *Client) Renew() error {
	return cl.RenewContext(context.Background())
}

// RenewContext renews the TGT session for the client's realm using ctx for
// cancellation and deadline propagation.
func (cl *Client) RenewContext(ctx context.Context) error {
	s, ok := cl.sessions.get(cl.credentials.Domain())
	if !ok {
		return fmt.Errorf("TGT session not found for realm %s", cl.credentials.Domain())
	}
	return cl.renewTGTContext(ctx, s)
}

// refreshSession updates either through renewal or creating a new login.
// The boolean indicates if the update was a renewal.
func (cl *Client) refreshSession(s *session) (bool, error) {
	return cl.refreshSessionContext(context.Background(), s)
}

func (cl *Client) refreshSessionContext(ctx context.Context, s *session) (bool, error) {
	s.mux.RLock()
	realm := s.realm
	renewTill := s.renewTill
	s.mux.RUnlock()
	cl.LogAttrs(ctx, slog.LevelInfo, "refreshing TGT session", slog.String("realm", realm))
	if time.Now().UTC().Before(renewTill) {
		err := cl.renewTGTContext(ctx, s)
		return true, err
	}
	err := cl.realmLoginContext(ctx, realm)
	return false, err
}

// ensureValidSession makes sure there is a valid session for the realm
func (cl *Client) ensureValidSession(realm string) error {
	return cl.ensureValidSessionContext(context.Background(), realm)
}

func (cl *Client) ensureValidSessionContext(ctx context.Context, realm string) error {
	if cl.sessionWithinRenewalWindow(realm) {
		return nil
	}
	_, err := cl.sessionFlight.Do(ctx, strings.ToUpper(realm), func(flightCtx context.Context) (struct{}, error) {
		if cl.sessionWithinRenewalWindow(realm) {
			return struct{}{}, nil
		}
		if s, ok := cl.sessions.get(realm); ok && s != nil {
			_, err := cl.refreshSessionContext(flightCtx, s)
			return struct{}{}, err
		}
		return struct{}{}, cl.realmLoginContext(flightCtx, realm)
	})
	return err //nolint:wrapcheck // singleflight transparently returns the callback's classified error.
}

func (cl *Client) sessionWithinRenewalWindow(realm string) bool {
	s, ok := cl.sessions.get(realm)
	if !ok || s == nil {
		return false
	}
	s.mux.RLock()
	d := s.endTime.Sub(s.authTime) / renewalWindowParts
	valid := time.Until(s.endTime) > d
	s.mux.RUnlock()
	return valid
}

// sessionTGTDetails is a thread safe way to get the TGT and session key values for a realm
func (cl *Client) sessionTGT(realm string) (messages.Ticket, types.EncryptionKey, error) {
	return cl.sessionTGTContext(context.Background(), realm)
}

func (cl *Client) sessionTGTContext(ctx context.Context, realm string) (messages.Ticket, types.EncryptionKey, error) {
	var tgt messages.Ticket
	var sessionKey types.EncryptionKey
	if err := cl.ensureValidSessionContext(ctx, realm); err != nil {
		return tgt, sessionKey, err
	}
	s, ok := cl.sessions.get(realm)
	if !ok {
		return tgt, sessionKey, fmt.Errorf("could not find TGT session for %s", realm)
	}
	_, tgt, sessionKey = s.tgtDetails()
	return tgt, sessionKey, nil
}

// sessionTimes provides the timing information with regards to a session for the realm specified.
func (cl *Client) sessionTimes(realm string) (time.Time, time.Time, time.Time, time.Time, error) {
	var authTime time.Time
	var endTime time.Time
	var renewTime time.Time
	var sessionExp time.Time
	var err error
	s, ok := cl.sessions.get(realm)
	if !ok {
		err = fmt.Errorf("could not find TGT session for %s", realm)
		return authTime, endTime, renewTime, sessionExp, err
	}
	_, authTime, endTime, renewTime, sessionExp = s.timeDetails()
	return authTime, endTime, renewTime, sessionExp, err
}

// spnRealm resolves the realm name of a service principal name
func (cl *Client) spnRealm(spn types.PrincipalName) string {
	if cl == nil || cl.config == nil || len(spn.NameString) == 0 {
		return ""
	}
	return cl.config.ResolveRealm(spn.NameString[len(spn.NameString)-1])
}
