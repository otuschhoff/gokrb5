package client

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/otuschhoff/gokrb5/v9/config"
	"github.com/otuschhoff/gokrb5/v9/iana/etypeid"
	"github.com/otuschhoff/gokrb5/v9/iana/flags"
	"github.com/otuschhoff/gokrb5/v9/iana/msflags"
	"github.com/otuschhoff/gokrb5/v9/internal/test"
	"github.com/otuschhoff/gokrb5/v9/internal/test/testdata"
	"github.com/otuschhoff/gokrb5/v9/keytab"
	"github.com/otuschhoff/gokrb5/v9/messages"
	"github.com/otuschhoff/gokrb5/v9/types"
)

func TestMultiThreadedClientSession(t *testing.T) {
	test.Integration(t)

	b, _ := hex.DecodeString(testdata.KEYTAB_TESTUSER1_TEST_GOKRB5)
	kt := keytab.New()
	if err := kt.Unmarshal(b); err != nil {
		t.Fatal(err)
	}

	c := mustClientTestConfig(t, testdata.KRB5_CONF)
	addr := os.Getenv("TEST_KDC_ADDR")
	if addr == "" {
		addr = testdata.KDC_IP_TEST_GOKRB5
	}
	c.Realms[0].KDC = []string{addr + ":" + testdata.KDC_PORT_TEST_GOKRB5}
	cl := mustNewWithKeytab(t, "testuser1", "TEST.GOKRB5", kt, c)
	err := cl.Login()
	if err != nil {
		t.Fatalf("failed to log in: %v", err)
	}

	s, ok := cl.sessions.get("TEST.GOKRB5")
	if !ok {
		t.Fatal("error initially getting session")
	}
	go func() {
		for {
			err := cl.renewTGT(s)
			if err != nil {
				t.Logf("error renewing TGT: %v", err)
			}
			time.Sleep(time.Millisecond * 100)
		}
	}()

	var wg sync.WaitGroup
	wg.Add(10)
	for range 10 {
		go func() {
			defer wg.Done()
			tgt, _, err := cl.sessionTGT("TEST.GOKRB5")
			if err != nil || tgt.Realm != "TEST.GOKRB5" {
				t.Logf("error getting session: %v", err)
			}
			_, _, _, r, _ := cl.sessionTimes("TEST.GOKRB5")
			_, _ = fmt.Fprintf(io.Discard, "%v", r)
		}()
		time.Sleep(time.Second)
	}
	wg.Wait()
}

func TestClient_AutoRenew_Goroutine(t *testing.T) {
	test.Integration(t)

	// Tests that the auto renew of client credentials is not spawning goroutines out of control.
	addr := os.Getenv("TEST_KDC_ADDR")
	if addr == "" {
		addr = testdata.KDC_IP_TEST_GOKRB5
	}
	b, _ := hex.DecodeString(testdata.KEYTAB_TESTUSER2_TEST_GOKRB5)
	kt := keytab.New()
	if err := kt.Unmarshal(b); err != nil {
		t.Fatal(err)
	}

	c := mustClientTestConfig(t, testdata.KRB5_CONF)
	c.Realms[0].KDC = []string{addr + ":" + testdata.KDC_PORT_TEST_GOKRB5_SHORTTICKETS}
	// This KDC does not support the preferred preauth type, but renewal should still succeed.
	c.LibDefaults.PreferredPreauthTypes = []int{int(etypeid.DES3_CBC_SHA1_KD)}
	cl := mustNewWithKeytab(t, "testuser2", "TEST.GOKRB5", kt, c)

	err := cl.Login()
	if err != nil {
		t.Errorf("error on logging in: %v\n", err)
	}
	n := runtime.NumGoroutine()
	for range 24 {
		time.Sleep(time.Second * 5)
		_, endTime, _, _, err := cl.sessionTimes("TEST.GOKRB5")
		if err != nil {
			t.Errorf("could not get client's session: %v", err)
		}
		if time.Now().UTC().After(endTime) {
			t.Fatalf("session auto update failed")
		}
		assertAutoRenewServiceTicket(t, cl)
		if runtime.NumGoroutine() > n {
			t.Fatalf("number of goroutines is increasing: should not be more than %d, is %d", n, runtime.NumGoroutine())
		}
	}
}

func assertAutoRenewServiceTicket(t *testing.T, cl *Client) {
	t.Helper()
	spn := "HTTP/host.test.gokrb5"
	tkt, key, err := cl.GetServiceTicket(spn)
	if err != nil {
		t.Fatalf("error getting service ticket: %v\n", err)
	}
	b, _ := hex.DecodeString(testdata.HTTP_KEYTAB)
	skt := keytab.New()
	if err := skt.Unmarshal(b); err != nil {
		t.Fatal(err)
	}
	if err := tkt.DecryptEncPart(skt, nil); err != nil {
		t.Fatal(err)
	}
	assert.Equal(t, spn, tkt.SName.PrincipalNameString())
	assert.Equal(t, int32(18), key.KeyType)
}

func TestSessionsJSONRetainsEncodingFailure(t *testing.T) {
	t.Parallel()
	var sess session
	sess.realm = "DIAGNOSTICS.TEST"
	sess.endTime = time.Date(10000, time.January, 1, 0, 0, 0, 0, time.UTC)
	var store sessions
	store.Entries = map[string]*session{sess.realm: &sess}

	text, err := store.JSON()
	require.ErrorContains(t, err, "encode TGT sessions as JSON")
	var cause *json.MarshalerError
	require.ErrorAs(t, err, &cause)
	require.Empty(t, text)
}

func TestSessions_JSON(t *testing.T) {
	var s sessions
	s.Entries = make(map[string]*session)
	for i := range 3 {
		realm := fmt.Sprintf("test%d", i)
		var e session
		e.realm = realm
		e.authTime = time.Unix(int64(i), 0).UTC()
		e.endTime = time.Unix(int64(10+i), 0).UTC()
		e.renewTill = time.Unix(int64(20+i), 0).UTC()
		e.sessionKeyExpiration = time.Unix(int64(30+i), 0).UTC()
		s.Entries[realm] = &e
	}
	j, err := s.JSON()
	if err != nil {
		t.Errorf("error getting json: %v", err)
	}
	expected := `[
  {
    "Realm": "test0",
    "AuthTime": "1970-01-01T00:00:00Z",
    "EndTime": "1970-01-01T00:00:10Z",
    "RenewTill": "1970-01-01T00:00:20Z",
    "SessionKeyExpiration": "1970-01-01T00:00:30Z"
  },
  {
    "Realm": "test1",
    "AuthTime": "1970-01-01T00:00:01Z",
    "EndTime": "1970-01-01T00:00:11Z",
    "RenewTill": "1970-01-01T00:00:21Z",
    "SessionKeyExpiration": "1970-01-01T00:00:31Z"
  },
  {
    "Realm": "test2",
    "AuthTime": "1970-01-01T00:00:02Z",
    "EndTime": "1970-01-01T00:00:12Z",
    "RenewTill": "1970-01-01T00:00:22Z",
    "SessionKeyExpiration": "1970-01-01T00:00:32Z"
  }
]`
	assert.Equal(t, expected, j, "json output not as expected")
}

func TestRenewRequiresHomeRealmTGT(t *testing.T) {
	cl := mustNewWithPassword(t, "user", clientTestOrgRealm, "password", config.New())
	assert.EqualError(t, cl.Renew(), "TGT session not found for realm "+clientTestOrgRealm)
}

func TestRenewAndRefreshSessionRoundTrip(t *testing.T) {
	client, _, tgt, oldKey := newCoverageTGSRequest(t)
	now := time.Now().UTC()
	var current session
	current.realm = clientTestOrgRealm
	current.authTime = now.Add(-time.Hour)
	current.startTime = now.Add(-time.Hour)
	current.endTime = now.Add(time.Hour)
	current.renewTill = now.Add(2 * time.Hour)
	current.tgt = tgt
	current.sessionKey = oldKey
	client.sessions.update(&current)
	newKey := s4uTestKey(10)
	calls := 0
	client.sendToKDCFunc = func(requestBytes []byte, realm string) ([]byte, error) {
		calls++
		var request messages.TGSReq
		if err := request.Unmarshal(requestBytes); err != nil {
			t.Fatal(err)
		}
		if realm != clientTestOrgRealm || !types.IsFlagSet(&request.ReqBody.KDCOptions, flags.Renew) {
			t.Fatalf("renew request = realm %q, options %v", realm, request.ReqBody.KDCOptions)
		}
		return marshalS4UTGSReply(
			t, request, oldKey, newKey, client.Credentials().CName(), client.Credentials().Realm(), request.ReqBody.SName,
		), nil
	}
	if err := client.Renew(); err != nil {
		t.Fatal(err)
	}
	if string(current.sessionKey.KeyValue) != string(newKey.KeyValue) {
		t.Fatalf("renewed key = %x", current.sessionKey.KeyValue)
	}
	current.sessionKey = oldKey
	current.renewTill = now.Add(2 * time.Hour)
	if renewed, err := client.refreshSession(&current); err != nil || !renewed || calls != 2 {
		t.Fatalf("refresh = renewed %v, calls %d, error %v", renewed, calls, err)
	}
}

func TestAddSessionDefaultsStartTimeToAuthTime(t *testing.T) {
	cl := mustNewWithPassword(t, "user", clientTestOrgRealm, "password", config.New())
	authTime := time.Now().UTC().Truncate(time.Second)
	var ticket messages.Ticket
	ticket.SName = types.NewPrincipalName(2, "krbtgt/"+clientTestOrgRealm)
	var part messages.EncKDCRepPart
	part.Key = types.EncryptionKey{KeyType: etypeid.AES256_CTS_HMAC_SHA1_96, KeyValue: make([]byte, 32)}
	part.Flags = types.NewKrbFlags()
	part.AuthTime = authTime
	part.EndTime = authTime.Add(time.Hour)
	part.SRealm = clientTestOrgRealm
	part.SName = ticket.SName
	encoded, err := part.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	var decoded messages.EncKDCRepPart
	if err := decoded.Unmarshal(encoded); err != nil {
		t.Fatal(err)
	}
	cl.addSession(ticket, decoded)

	session, ok := cl.sessions.get(clientTestOrgRealm)
	if !ok || session == nil {
		t.Fatal("TGT session was not added")
	}
	assert.Equal(t, authTime, session.startTime)
}

func TestSessionsUseCaseInsensitiveRealmKeys(t *testing.T) {
	var s sessions
	s.Entries = make(map[string]*session)
	var want session
	want.realm = "Example.Org"
	s.update(&want)
	got, ok := s.get("example.org")
	assert.True(t, ok)
	assert.Same(t, &want, got)
}

func TestGetSupportedEncTypes(t *testing.T) {
	want := msflags.SupportedEncTypeAES256CTSHMACSHA196SK | msflags.SupportedEncTypeClaims
	pa, err := types.NewPASupportedEncTypesPAData(types.PASupportedEncTypes(want))
	if err != nil {
		t.Fatal(err)
	}
	got, err := getSupportedEncTypes(types.PADataSequence{pa})
	assert.NoError(t, err)
	assert.Equal(t, want, got)

	var s session
	s.supportedEncTypes = want
	var ticket messages.Ticket
	var part messages.EncKDCRepPart
	s.update(ticket, part)
	assert.Equal(t, msflags.SupportedEncTypes(0), s.supportedEncryptionTypes())
}

func TestReferralRealmUsesReplyMetadata(t *testing.T) {
	var referral types.PASvrReferralData
	referral.ReferredRealm = "CHILD.EXAMPLE.ORG"
	pa, err := types.NewPASvrReferralInfoPAData(referral)
	if err != nil {
		t.Fatal(err)
	}
	got, err := referralRealm(types.PADataSequence{pa}, "FALLBACK.EXAMPLE.ORG")
	assert.NoError(t, err)
	assert.Equal(t, "CHILD.EXAMPLE.ORG", got)

	got, err = referralRealm(nil, "FALLBACK.EXAMPLE.ORG")
	assert.NoError(t, err)
	assert.Equal(t, "FALLBACK.EXAMPLE.ORG", got)
}
