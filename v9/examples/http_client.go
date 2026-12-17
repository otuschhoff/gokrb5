//go:build examples
// +build examples

package main

import (
	"encoding/hex"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"

	"github.com/otuschhoff/gokrb5/v9/client"
	"github.com/otuschhoff/gokrb5/v9/config"
	"github.com/otuschhoff/gokrb5/v9/internal/test/testdata"
	"github.com/otuschhoff/gokrb5/v9/keytab"
	"github.com/otuschhoff/gokrb5/v9/spnego"
)

const (
	port     = ":9080"
	kRB5CONF = `[libdefaults]
  default_realm = TEST.GOKRB5
  dns_lookup_realm = false
  dns_lookup_kdc = false
  ticket_lifetime = 24h
  forwardable = yes
  default_tkt_enctypes = aes256-cts-hmac-sha1-96
  default_tgs_enctypes = aes256-cts-hmac-sha1-96

[realms]
 TEST.GOKRB5 = {
  kdc = 127.0.0.1:88
  admin_server = 127.0.0.1:749
  default_domain = test.gokrb5
 }

[domain_realm]
 .test.gokrb5 = TEST.GOKRB5
 test.gokrb5 = TEST.GOKRB5
 `
)

func main() {
	l := slog.New(slog.NewTextHandler(os.Stderr, nil))

	// defer profile.Start(profile.TraceProfile).Stop()
	// Load the keytab
	kb, _ := hex.DecodeString(testdata.KEYTAB_TESTUSER2_TEST_GOKRB5)
	kt := keytab.New()
	err := kt.Unmarshal(kb)
	if err != nil {
		l.Error("could not load client keytab", "err", err)
		os.Exit(1)
	}

	// Load the client krb5 config
	conf, err := config.NewFromString(kRB5CONF)
	if err != nil {
		l.Error("could not load krb5.conf", "err", err)
		os.Exit(1)
	}
	addr := os.Getenv("TEST_KDC_ADDR")
	if addr != "" {
		conf.Realms[0].KDC = []string{addr + ":88"}
	}

	// Create the client with the keytab
	cl, err := client.NewWithKeytab("testuser2", "TEST.GOKRB5", kt, conf, client.Logger(l), client.DisablePAReqEncPARep(true))
	if err != nil {
		l.Error("could not create client", "err", err)
		os.Exit(1)
	}

	// Log in the client
	err = cl.Login()
	if err != nil {
		l.Error("could not login client", "err", err)
		os.Exit(1)
	}

	// Form the request
	url := "http://localhost" + port
	r, err := http.NewRequest("GET", url, nil)
	if err != nil {
		l.Error("could not create request", "err", err)
		os.Exit(1)
	}

	spnegoCl := spnego.NewClient(cl, nil, "HTTP/host.test.gokrb5")

	// Make the request
	resp, err := spnegoCl.Do(r)
	if err != nil {
		l.Error("error making request", "err", err)
		os.Exit(1)
	}
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		l.Error("error reading response body", "err", err)
		os.Exit(1)
	}
	fmt.Println(string(b))
}
