//go:build examples
// +build examples

package main

import (
	"encoding/hex"
	"log/slog"
	"os"
	"time"

	"github.com/otuschhoff/gokrb5/v9/client"
	"github.com/otuschhoff/gokrb5/v9/config"
	"github.com/otuschhoff/gokrb5/v9/internal/test/testdata"
	"github.com/otuschhoff/gokrb5/v9/keytab"
)

const (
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
  kdc = 10.80.88.88:88
  admin_server = 10.80.88.88:749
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

	for {
		_, _, err := cl.GetServiceTicket("HTTP/host.test.gokrb5")
		if err != nil {
			l.Error("failed to get service ticket", "err", err)
		}
		time.Sleep(time.Minute * 5)
	}
}
