package spnego

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"html"
	"io"
	"log"
	"mime/multipart"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/otuschhoff/gokrb5/v9/client"
	"github.com/otuschhoff/gokrb5/v9/config"
	"github.com/otuschhoff/gokrb5/v9/credentials"
	"github.com/otuschhoff/gokrb5/v9/internal/test"
	"github.com/otuschhoff/gokrb5/v9/internal/test/testdata"
	"github.com/otuschhoff/gokrb5/v9/keytab"
	"github.com/otuschhoff/gokrb5/v9/service"
)

func mustHTTPRequest(t testing.TB, method, url string, body io.Reader) *http.Request {
	t.Helper()
	request, err := http.NewRequest(method, url, body)
	if err != nil {
		t.Fatal(err)
	}
	return request
}

func mustSPNEGOTestConfig(t testing.TB, content string) *config.Config {
	t.Helper()
	cfg, err := config.NewFromString(content)
	if err != nil {
		t.Fatal(err)
	}
	if cfg == nil {
		t.Fatal("NewFromString returned nil config without error")
	}
	return cfg
}

func mustSPNEGOClientWithPassword(
	t testing.TB, username, realm, password string, cfg *config.Config, settings ...func(*client.Settings),
) *client.Client {
	t.Helper()
	cl, err := client.NewWithPassword(username, realm, password, cfg, settings...)
	if err != nil {
		t.Fatalf("NewWithPassword failed: %v", err)
	}
	return cl
}

func mustSPNEGOClientWithKeytab(
	t testing.TB, username, realm string, kt *keytab.Keytab, cfg *config.Config, settings ...func(*client.Settings),
) *client.Client {
	t.Helper()
	cl, err := client.NewWithKeytab(username, realm, kt, cfg, settings...)
	if err != nil {
		t.Fatalf("NewWithKeytab failed: %v", err)
	}
	return cl
}

func TestClient_SetSPNEGOHeader(t *testing.T) {
	test.Integration(t)
	b, _ := hex.DecodeString(testdata.KEYTAB_TESTUSER1_TEST_GOKRB5)
	kt := keytab.New()
	if err := kt.Unmarshal(b); err != nil {
		panic(err)
	}

	c := mustSPNEGOTestConfig(t, testdata.KRB5_CONF)
	addr := os.Getenv("TEST_KDC_ADDR")
	if addr == "" {
		addr = testdata.KDC_IP_TEST_GOKRB5
	}
	c.Realms[0].KDC = []string{addr + ":" + testdata.KDC_PORT_TEST_GOKRB5}
	l := log.New(os.Stderr, "SPNEGO Client:", log.LstdFlags)
	cl := mustSPNEGOClientWithKeytab(t, "testuser1", "TEST.GOKRB5", kt, c, client.Logger(l))

	err := cl.Login()
	require.NoError(t, err)
	urls := []string{
		"http://cname.test.gokrb5",
		"http://host.test.gokrb5",
	}
	paths := []string{
		"/modkerb/index.html",
		// "/modgssapi/index.html",
	}
	for _, url := range urls {
		for _, p := range paths {
			r := mustHTTPRequest(t, "GET", url+p, nil)
			httpResp, err := http.DefaultClient.Do(r)
			if httpResp != nil {
				defer func(resp *http.Response) { _ = resp.Body.Close() }(httpResp)
			}
			require.NoError(t, err)
			assert.Equal(
				t,
				http.StatusUnauthorized,
				httpResp.StatusCode,
				"Status code in response to client with no SPNEGO not as expected",
			)

			err = SetSPNEGOHeader(cl, r, "")
			require.NoError(t, err)

			httpResp, err = http.DefaultClient.Do(r)
			if httpResp != nil {
				defer func(resp *http.Response) { _ = resp.Body.Close() }(httpResp)
			}
			require.NoError(t, err)
			assert.Equal(
				t,
				http.StatusOK,
				httpResp.StatusCode,
				"Status code in response to client SPNEGO request not as expected",
			)
		}
	}
}

func TestSPNEGOHTTPClient(t *testing.T) {
	test.Integration(t)
	b, _ := hex.DecodeString(testdata.KEYTAB_TESTUSER1_TEST_GOKRB5)
	kt := keytab.New()
	if err := kt.Unmarshal(b); err != nil {
		panic(err)
	}

	c := mustSPNEGOTestConfig(t, testdata.KRB5_CONF)
	addr := os.Getenv("TEST_KDC_ADDR")
	if addr == "" {
		addr = testdata.KDC_IP_TEST_GOKRB5
	}
	c.Realms[0].KDC = []string{addr + ":" + testdata.KDC_PORT_TEST_GOKRB5}
	l := log.New(os.Stderr, "SPNEGO Client:", log.LstdFlags)
	cl := mustSPNEGOClientWithKeytab(t, "testuser1", "TEST.GOKRB5", kt, c, client.Logger(l))

	err := cl.Login()
	if err != nil {
		t.Fatalf("error on AS_REQ: %v\n", err)
	}
	urls := []string{
		"http://cname.test.gokrb5",
		"http://host.test.gokrb5",
	}
	// This path issues a redirect which the http client will automatically follow.
	// It should cause a replay issue if the negInit token is sent in the first instance.
	paths := []string{
		"/modgssapi", // This issues a redirect which the http client will automatically follow. Could cause a replay issue
		"/redirect",
	}
	for _, url := range urls {
		for _, p := range paths {
			r := mustHTTPRequest(t, "GET", url+p, nil)
			httpCl := http.DefaultClient
			httpCl.CheckRedirect = func(req *http.Request, _ []*http.Request) error {
				t.Logf("http client redirect: %+v", *req)
				return nil
			}
			spnegoCl := NewClient(cl, httpCl, "")
			httpResp, err := spnegoCl.Do(r)
			if httpResp != nil {
				defer func(resp *http.Response) { _ = resp.Body.Close() }(httpResp)
			}
			if err != nil {
				t.Fatalf("%s request error: %v", url+p, err)
			}
			assert.Equal(
				t,
				http.StatusOK,
				httpResp.StatusCode,
				"Status code in response to client SPNEGO request not as expected",
			)
		}
	}
}

func TestService_SPNEGOKRB_NoAuthHeader(t *testing.T) {
	s := httpServer()
	defer s.Close()
	r := mustHTTPRequest(t, "GET", s.URL, nil)
	httpResp, err := http.DefaultClient.Do(r)
	if httpResp != nil {
		defer func(resp *http.Response) { _ = resp.Body.Close() }(httpResp)
	}
	if err != nil {
		t.Fatalf("Request error: %v\n", err)
	}
	assert.Equal(
		t,
		http.StatusUnauthorized,
		httpResp.StatusCode,
		"Status code in response to client with no SPNEGO not as expected",
	)
	assert.Equal(t, "Negotiate", httpResp.Header.Get("WWW-Authenticate"), "Negotiation header not set by server.")
}

func TestService_SPNEGOKRB_ValidUser(t *testing.T) {
	test.Integration(t)

	s := httpServer()
	defer s.Close()
	r := mustHTTPRequest(t, "GET", s.URL, nil)

	cl := getClient()
	err := SetSPNEGOHeader(cl, r, "HTTP/host.test.gokrb5")
	if err != nil {
		t.Fatalf("error setting client's SPNEGO header: %v", err)
	}

	httpResp, err := http.DefaultClient.Do(r)
	if httpResp != nil {
		defer func(resp *http.Response) { _ = resp.Body.Close() }(httpResp)
	}
	if err != nil {
		t.Fatalf("Request error: %v\n", err)
	}
	assert.Equal(t, http.StatusOK, httpResp.StatusCode, "Status code in response to client SPNEGO request not as expected")
}

func TestService_SPNEGOKRB_ValidUser_RawKRB5Token(t *testing.T) {
	test.Integration(t)

	s := httpServer()
	defer s.Close()
	r := mustHTTPRequest(t, "GET", s.URL, nil)

	cl := getClient()
	sc := NewInitiator(cl, "HTTP/host.test.gokrb5")
	err := sc.AcquireCred()
	if err != nil {
		t.Fatalf("could not acquire client credential: %v", err)
	}
	st, err := sc.InitSecContext()
	if err != nil {
		t.Fatalf("could not initialize context: %v", err)
	}

	// Use the raw KRB5 context token
	nb := mustSPNEGOTestType[*SPNEGOToken](t, st).NegTokenInit.MechTokenBytes
	hs := "Negotiate " + base64.StdEncoding.EncodeToString(nb)
	r.Header.Set(HTTPHeaderAuthRequest, hs)

	httpResp, err := http.DefaultClient.Do(r)
	if httpResp != nil {
		defer func(resp *http.Response) { _ = resp.Body.Close() }(httpResp)
	}
	if err != nil {
		t.Fatalf("Request error: %v\n", err)
	}
	assert.Equal(t, http.StatusOK, httpResp.StatusCode, "Status code in response to client SPNEGO request not as expected")
}

func TestService_SPNEGOKRB_Replay(t *testing.T) {
	test.Integration(t)

	s := httpServerWithoutSessionManager()
	defer s.Close()
	r1 := mustHTTPRequest(t, "GET", s.URL, nil)

	cl := getClient()
	err := SetSPNEGOHeader(cl, r1, "HTTP/host.test.gokrb5")
	require.NoError(t, err)

	// First request with this ticket should be accepted
	httpResp, err := http.DefaultClient.Do(r1)
	if httpResp != nil {
		defer func(resp *http.Response) { _ = resp.Body.Close() }(httpResp)
	}
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, httpResp.StatusCode, "Status code in response to client SPNEGO request not as expected")

	// Use ticket again should be rejected
	httpResp, err = http.DefaultClient.Do(r1)
	if httpResp != nil {
		defer func(resp *http.Response) { _ = resp.Body.Close() }(httpResp)
	}
	require.NoError(t, err)
	assert.Equal(t, http.StatusUnauthorized, httpResp.StatusCode, "first ticket replay should be rejected")

	// Form a 2nd ticket
	r2 := mustHTTPRequest(t, "GET", s.URL, nil)

	err = SetSPNEGOHeader(cl, r2, "HTTP/host.test.gokrb5")
	require.NoError(t, err)

	// First use of 2nd ticket should be accepted
	httpResp, err = http.DefaultClient.Do(r2)
	if httpResp != nil {
		defer func(resp *http.Response) { _ = resp.Body.Close() }(httpResp)
	}
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, httpResp.StatusCode, "Status code in response to client SPNEGO request not as expected")

	// Using the 1st ticket again should still be rejected
	httpResp, err = http.DefaultClient.Do(r1)
	if httpResp != nil {
		defer func(resp *http.Response) { _ = resp.Body.Close() }(httpResp)
	}
	require.NoError(t, err)
	assert.Equal(t, http.StatusUnauthorized, httpResp.StatusCode, "first ticket should still be rejected")

	// Using the 2nd again should be rejected as replay
	httpResp, err = http.DefaultClient.Do(r2)
	if httpResp != nil {
		defer func(resp *http.Response) { _ = resp.Body.Close() }(httpResp)
	}
	require.NoError(t, err)
	assert.Equal(t, http.StatusUnauthorized, httpResp.StatusCode, "second ticket replay should be rejected")
}

func TestService_SPNEGOKRB_ReplayCache_Concurrency(t *testing.T) {
	test.Integration(t)

	s := httpServerWithoutSessionManager()
	defer s.Close()
	r1 := mustHTTPRequest(t, "GET", s.URL, nil)

	cl := getClient()
	err := SetSPNEGOHeader(cl, r1, "HTTP/host.test.gokrb5")
	if err != nil {
		t.Fatalf("error setting client's SPNEGO header: %v", err)
	}
	r1h := r1.Header.Get(HTTPHeaderAuthRequest)

	r2 := mustHTTPRequest(t, "GET", s.URL, nil)

	err = SetSPNEGOHeader(cl, r2, "HTTP/host.test.gokrb5")
	if err != nil {
		t.Fatalf("error setting client's SPNEGO header: %v", err)
	}
	r2h := r2.Header.Get(HTTPHeaderAuthRequest)

	// Concurrent 1st requests should be OK
	var wg sync.WaitGroup
	wg.Add(2)
	go httpGet(r1, &wg)
	go httpGet(r2, &wg)
	wg.Wait()

	// A number of concurrent requests with the same ticket should be rejected due to replay
	var wg2 sync.WaitGroup
	noReq := 10
	wg2.Add(noReq * 2)
	for range noReq {
		rr1 := mustHTTPRequest(t, "GET", s.URL, nil)
		rr1.Header.Set(HTTPHeaderAuthRequest, r1h)
		rr2 := mustHTTPRequest(t, "GET", s.URL, nil)
		rr2.Header.Set(HTTPHeaderAuthRequest, r2h)
		go httpGet(rr1, &wg2)
		go httpGet(rr2, &wg2)
	}
	wg2.Wait()
}

func TestService_SPNEGOKRB_Upload(t *testing.T) {
	test.Integration(t)

	s := httpServer()
	defer s.Close()

	bodyBuf := &bytes.Buffer{}
	bodyWriter := multipart.NewWriter(bodyBuf)

	fileWriter, err := bodyWriter.CreateFormFile("uploadfile", "testfile.bin")
	if err != nil {
		t.Fatalf("error writing to buffer: %v", err)
	}

	data := make([]byte, 10240)
	rand.Read(data)
	br := bytes.NewReader(data)
	_, err = io.Copy(fileWriter, br)
	if err != nil {
		t.Fatalf("error copying bytes: %v", err)
	}
	if closeErr := bodyWriter.Close(); closeErr != nil {
		t.Fatal(closeErr)
	}

	r := mustHTTPRequest(t, "POST", s.URL, bodyBuf)
	r.Header.Set("Content-Type", bodyWriter.FormDataContentType())

	cl := getClient()
	cookieJar, err := cookiejar.New(nil)
	require.NoError(t, err)
	httpCl := s.Client()
	httpCl.Jar = cookieJar
	spnegoCl := NewClient(cl, httpCl, "HTTP/host.test.gokrb5")
	httpResp, err := spnegoCl.Do(r)
	require.NoError(t, err)
	defer httpResp.Body.Close() //nolint:errcheck // Best-effort test cleanup.
	if httpResp.StatusCode != http.StatusOK {
		bodyBytes, readErr := io.ReadAll(httpResp.Body)
		require.NoError(t, readErr)
		t.Fatalf("unexpected code from http server (%d): %s", httpResp.StatusCode, bodyBytes)
	}
}

type failingResponseBody struct {
	readErr  error
	closeErr error
}

func (body *failingResponseBody) Read([]byte) (int, error) { return 0, body.readErr }
func (body *failingResponseBody) Close() error             { return body.closeErr }

func TestDiscardAndCloseReportsReadAndCloseErrors(t *testing.T) {
	readErr := errors.New("read failed")
	closeErr := errors.New("close failed")
	err := discardAndClose(&failingResponseBody{readErr: readErr, closeErr: closeErr})
	if err == nil {
		t.Fatal("discardAndClose returned nil error")
	}
	if !errors.Is(err, readErr) {
		t.Fatalf("error %v does not wrap read failure", err)
	}
	if !strings.Contains(err.Error(), closeErr.Error()) {
		t.Fatalf("error %v does not report close failure", err)
	}
}

func httpGet(r *http.Request, wg *sync.WaitGroup) {
	defer wg.Done()
	discardedResponse, err := http.DefaultClient.Do(r)
	if err != nil {
		return
	}
	defer discardedResponse.Body.Close() //nolint:errcheck // Best-effort test cleanup.
}

func httpServerWithoutSessionManager() *httptest.Server {
	l := log.New(os.Stderr, "GOKRB5 Service Tests: ", log.LstdFlags)
	b, _ := hex.DecodeString(testdata.HTTP_KEYTAB)
	kt := keytab.New()
	if err := kt.Unmarshal(b); err != nil {
		panic(err)
	}

	th := http.HandlerFunc(testAppHandler)
	s := httptest.NewServer(SPNEGOKRB5Authenticate(th, kt, service.Logger(l)))
	return s
}

func httpServer() *httptest.Server {
	l := log.New(os.Stderr, "GOKRB5 Service Tests: ", log.LstdFlags)
	b, _ := hex.DecodeString(testdata.HTTP_KEYTAB)
	kt := keytab.New()
	if err := kt.Unmarshal(b); err != nil {
		panic(err)
	}

	th := http.HandlerFunc(testAppHandler)
	s := httptest.NewServer(SPNEGOKRB5Authenticate(
		th,
		kt,
		service.Logger(l),
		service.SessionManager(new(testHTTPSessions)),
	))
	return s
}

func testAppHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost {
		maxUploadSize := int64(11240)
		r.Body = http.MaxBytesReader(w, r.Body, maxUploadSize)
		if err := r.ParseMultipartForm(maxUploadSize); err != nil { //nolint:gosec // Body capped by MaxBytesReader above.
			http.Error(w, fmt.Sprintf("cannot parse multipart form: %v", err), http.StatusBadRequest)
			return
		}
		file, _, err := r.FormFile("uploadfile")
		if err != nil {
			http.Error(w, "INVALID_FILE", http.StatusBadRequest)
			return
		}
		defer func() { _ = file.Close() }()

		// write out to /dev/null
		_, err = io.Copy(io.Discard, file)
		if err != nil {
			http.Error(w, "WRITE_ERR", http.StatusInternalServerError)
			return
		}
	}
	id := credentials.FromHTTPRequestContext(r)
	if id == nil {
		http.Error(w, "NO_IDENTITY", http.StatusUnauthorized)
		return
	}
	w.WriteHeader(http.StatusOK)
	_, _ = fmt.Fprintf(w, "<html>\nTEST.GOKRB5 Handler\nAuthenticed user: %s\nUser's realm: %s\n</html>",
		html.EscapeString(id.UserName()),
		html.EscapeString(id.Domain()))
}

func getClient() *client.Client {
	b, _ := hex.DecodeString(testdata.KEYTAB_TESTUSER1_TEST_GOKRB5)
	kt := keytab.New()
	if err := kt.Unmarshal(b); err != nil {
		panic(err)
	}

	c, err := config.NewFromString(testdata.KRB5_CONF)
	if err != nil || c == nil {
		panic("invalid test KRB5 config")
	}
	c.LibDefaults.NoAddresses = true
	addr := os.Getenv("TEST_KDC_ADDR")
	if addr == "" {
		addr = testdata.KDC_IP_TEST_GOKRB5
	}
	c.Realms[0].KDC = []string{addr + ":" + testdata.KDC_PORT_TEST_GOKRB5}
	c.Realms[0].KPasswdServer = []string{addr + ":464"}
	cl, err := client.NewWithKeytab("testuser1", "TEST.GOKRB5", kt, c)
	if err != nil {
		panic(err)
	}
	return cl
}

const testSessionCookie = "gokrb5-test-session"

type testSessionEntry struct {
	key   string
	value []byte
}

// testHTTPSessions keeps credentials in memory; the test cookie only carries an opaque ID.
type testHTTPSessions struct {
	mu      sync.Mutex
	entries map[string]testSessionEntry
}

func (sessions *testHTTPSessions) Get(r *http.Request, key string) ([]byte, error) {
	cookie, err := r.Cookie(testSessionCookie)
	if err != nil {
		return nil, fmt.Errorf("read test session cookie: %w", err)
	}
	sessions.mu.Lock()
	defer sessions.mu.Unlock()
	entry, ok := sessions.entries[cookie.Value]
	if !ok || entry.key != key {
		return nil, errors.New("test session entry not found")
	}
	return slices.Clone(entry.value), nil
}

func (sessions *testHTTPSessions) New(w http.ResponseWriter, r *http.Request, key string, value []byte) error {
	id := rand.Text()
	sessions.mu.Lock()
	if sessions.entries == nil {
		sessions.entries = make(map[string]testSessionEntry)
	}
	sessions.entries[id] = testSessionEntry{key: key, value: slices.Clone(value)}
	sessions.mu.Unlock()
	// #nosec G124 -- The test cookie must also work over loopback HTTP.
	var cookie http.Cookie
	cookie.Name = testSessionCookie
	cookie.Value = id
	cookie.Path = "/"
	cookie.HttpOnly = true
	cookie.SameSite = http.SameSiteStrictMode
	cookie.Secure = r.TLS != nil
	http.SetCookie(w, &cookie)
	return nil
}
