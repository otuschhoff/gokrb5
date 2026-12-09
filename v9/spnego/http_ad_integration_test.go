package spnego

import (
	"html"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/otuschhoff/gokrb5/v9/client"
	"github.com/otuschhoff/gokrb5/v9/credentials"
	"github.com/otuschhoff/gokrb5/v9/internal/test/ad"
	"github.com/otuschhoff/gokrb5/v9/service"
)

// TestSPNEGO_AD_EndToEnd authenticates the discovered AD user against a gokrb5
// HTTP acceptor keyed with the host keytab and checks the PAC-derived identity.
func TestSPNEGO_AD_EndToEnd(t *testing.T) {
	env := ad.Environment(t)
	spn, err := env.ServiceSPN()
	if err != nil {
		t.Fatal(err)
	}

	l := slog.New(slog.NewTextHandler(os.Stderr, nil))
	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := credentials.FromHTTPRequestContext(r)
		_, _ = io.WriteString(
			w,
			html.EscapeString(id.UserName())+"@"+html.EscapeString(id.Domain())+"|"+strconv.Itoa(len(id.AuthzAttributes())),
		)
	})
	srv := httptest.NewServer(SPNEGOKRB5Authenticate(inner, env.Keytab, service.Logger(l)))
	defer srv.Close()

	cl := mustSPNEGOClientWithPassword(t,
		env.User,
		env.UserRealm,
		env.Password,
		env.Config,
		client.Logger(l),
		client.DisablePAReqEncPARep(true),
	)
	if ierr := cl.Login(); ierr != nil {
		t.Fatalf("Error on login: %v", ierr)
	}
	r, _ := http.NewRequest(http.MethodGet, srv.URL, nil)
	resp, err := NewClient(cl, srv.Client(), spn).Do(r)
	if err != nil {
		t.Fatalf("SPNEGO request failed: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck // test response cleanup is intentionally best effort
	body, _ := io.ReadAll(resp.Body)
	assert.Equal(t, http.StatusOK, resp.StatusCode, "acceptor should authenticate the AD user: %s", body)

	parts := strings.Split(string(body), "|")
	if assert.Len(t, parts, 2) {
		assert.True(
			t,
			strings.EqualFold(env.User+"@"+env.UserRealm, parts[0]),
			"authenticated identity %q should match %s@%s",
			parts[0],
			env.User,
			env.UserRealm,
		)
		assert.NotEqual(t, "0", parts[1], "PAC group SIDs should be exposed to the handler")
	}
}
