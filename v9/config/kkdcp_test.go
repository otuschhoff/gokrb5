package config

import (
	"reflect"
	"testing"
)

func TestKKDCPURLsInRealmConfig(t *testing.T) {
	c, err := NewFromString(`[libdefaults]
 dns_lookup_kdc = true

[realms]
 EXAMPLE.ORG = {
  kdc = https://proxy.example.org/KdcProxy
  kpasswd_server = https://proxy.example.org/KdcProxy
 }
`)
	if err != nil {
		t.Fatal(err)
	}
	kdcs, err := c.GetKDCs("EXAMPLE.ORG", true)
	if err != nil {
		t.Fatal(err)
	}
	if len(kdcs) != 1 || kdcs[0] != "https://proxy.example.org/KdcProxy" {
		t.Fatalf("KDC URLs = %q", kdcs)
	}
	kpasswd, err := c.GetKpasswdServers("EXAMPLE.ORG", true)
	if err != nil {
		t.Fatal(err)
	}
	if len(kpasswd) != 1 || kpasswd[0] != "https://proxy.example.org/KdcProxy" {
		t.Fatalf("kpasswd URLs = %q", kpasswd)
	}
}

func TestServerOrderingDoesNotMutateConfig(t *testing.T) {
	configured := []string{"https://one.example.org/KdcProxy", "kdc.example.org:88"}
	want := append([]string(nil), configured...)
	for range 20 {
		ordered := randServOrder(configured)
		if len(ordered) != len(configured) {
			t.Fatalf("ordered server count = %d", len(ordered))
		}
	}
	if !reflect.DeepEqual(configured, want) {
		t.Fatalf("server ordering mutated configuration: %v", configured)
	}
}
