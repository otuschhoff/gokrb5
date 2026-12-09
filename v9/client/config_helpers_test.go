package client

import (
	"testing"

	"github.com/otuschhoff/gokrb5/v9/config"
	"github.com/otuschhoff/gokrb5/v9/keytab"
	"github.com/otuschhoff/gokrb5/v9/types"
)

func mustClientTestConfig(t testing.TB, content string) *config.Config {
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

func mustNewWithPassword(
	t testing.TB, username, realm, password string, cfg *config.Config, settings ...func(*Settings),
) *Client {
	t.Helper()
	cl, err := NewWithPassword(username, realm, password, cfg, settings...)
	if err != nil {
		t.Fatalf("NewWithPassword failed: %v", err)
	}
	return cl
}

func mustNewWithKeytab(
	t testing.TB, username, realm string, kt *keytab.Keytab, cfg *config.Config, settings ...func(*Settings),
) *Client {
	t.Helper()
	cl, err := NewWithKeytab(username, realm, kt, cfg, settings...)
	if err != nil {
		t.Fatalf("NewWithKeytab failed: %v", err)
	}
	return cl
}

func mustNewFromPrincipalName(
	t testing.TB, princ types.PrincipalName, realm string, cfg *config.Config, settings ...func(*Settings),
) *Client {
	t.Helper()
	cl, err := NewFromPrincipalName(princ, realm, cfg, settings...)
	if err != nil {
		t.Fatalf("NewFromPrincipalName failed: %v", err)
	}
	return cl
}
