package config

import (
	"context"
	crand "crypto/rand"
	"fmt"
	"math/big"
	"net"
	"strconv"
	"strings"

	"github.com/otuschhoff/gokrb5/v9/types"
)

type srvLookup func(service, proto, name string) (string, []*net.SRV, error)

// GetKDCs returns available KDCs in preference order. Configured hosts take
// precedence over DNS. DNS results follow [net.LookupSRV] ordering.
func (c *Config) GetKDCs(realm string, tcp bool) ([]string, error) {
	return c.GetKDCsContext(context.Background(), realm, tcp)
}

// GetKDCsContext returns available KDCs in preference order, using ctx for any
// DNS SRV lookups.
func (c *Config) GetKDCsContext(ctx context.Context, realm string, tcp bool) ([]string, error) {
	return c.getKDCs(realm, tcp, func(service, proto, name string) (string, []*net.SRV, error) {
		return net.DefaultResolver.LookupSRV(ctx, service, proto, name)
	})
}

// GetKpasswdServers returns password-change servers in preference order.
// Configured kpasswd servers take precedence. If DNS lookup is disabled, the
// admin servers supply the hosts. DNS results follow [net.LookupSRV] ordering.
func (c *Config) GetKpasswdServers(realm string, tcp bool) ([]string, error) {
	return c.GetKpasswdServersContext(context.Background(), realm, tcp)
}

// GetKpasswdServersContext returns password-change servers in preference order,
// using ctx for any DNS SRV lookups.
func (c *Config) GetKpasswdServersContext(ctx context.Context, realm string, tcp bool) ([]string, error) {
	return c.getKpasswdServers(realm, tcp, func(service, proto, name string) (string, []*net.SRV, error) {
		return net.DefaultResolver.LookupSRV(ctx, service, proto, name)
	})
}

func (c *Config) getKDCs(realm string, tcp bool, lookup srvLookup) ([]string, error) {
	if realm == "" {
		realm = c.LibDefaults.DefaultRealm
	}
	var configured []string
	for _, r := range c.Realms {
		if types.RealmEqual(r.Realm, realm) {
			configured = r.KDC
		}
	}
	if len(configured) > 0 {
		return randServOrder(configured), nil
	}
	if !c.LibDefaults.DNSLookupKDC {
		return nil, fmt.Errorf("no KDCs defined in configuration for realm %s", realm)
	}

	domainController := "dc._msdcs." + realm
	names := []string{domainController, realm}
	if c.LibDefaults.ADSite != "" {
		names = []string{c.LibDefaults.ADSite + "._sites." + domainController, domainController, realm}
	}
	proto := srvProtocol(tcp)
	hosts, err := firstSRVHosts(names, func(name string) ([]*net.SRV, error) {
		_, records, err := lookup("kerberos", proto, name)
		return records, err
	})
	if err == nil && len(hosts) == 0 {
		err = fmt.Errorf("no KDC SRV records found for realm %s", realm)
	}
	return hosts, err
}

func (c *Config) getKpasswdServers(realm string, tcp bool, lookup srvLookup) ([]string, error) {
	var configured, adminServers []string
	for _, r := range c.Realms {
		if types.RealmEqual(r.Realm, realm) {
			configured = r.KPasswdServer
			adminServers = r.AdminServer
			break
		}
	}
	if len(configured) > 0 {
		return randServOrder(configured), nil
	}
	if !c.LibDefaults.DNSLookupKDC {
		return kpasswdFromAdminServers(realm, adminServers)
	}

	proto := srvProtocol(tcp)
	services := []string{"kpasswd", "kerberos-adm"}
	hosts, err := firstSRVHosts(services, func(service string) ([]*net.SRV, error) {
		_, records, err := lookup(service, proto, realm)
		return records, err
	})
	if err == nil && len(hosts) == 0 {
		err = fmt.Errorf("no kpasswd or kadmin SRV records found for realm %s", realm)
	}
	return hosts, err
}

func kpasswdFromAdminServers(realm string, adminServers []string) ([]string, error) {
	hosts := make([]string, 0, len(adminServers))
	for _, s := range adminServers {
		host, _, err := net.SplitHostPort(s)
		if err == nil {
			hosts = append(hosts, host+":"+defaultKPasswdPort)
		}
	}
	if len(hosts) == 0 {
		return nil, fmt.Errorf("no kpasswd or kadmin defined in configuration for realm %s", realm)
	}
	return randServOrder(hosts), nil
}

func srvProtocol(tcp bool) string {
	if tcp {
		return "tcp"
	}
	return "udp"
}

func firstSRVHosts(
	candidates []string,
	query func(string) ([]*net.SRV, error),
) ([]string, error) {
	var lastErr error
	for _, candidate := range candidates {
		addrs, err := query(candidate)
		if err != nil {
			lastErr = err
			continue
		}
		if len(addrs) == 0 {
			continue
		}
		hosts := make([]string, len(addrs))
		// LookupSRV has already ordered the records by priority and weight.
		for i, addr := range addrs {
			hosts[i] = strings.TrimRight(addr.Target, ".") + ":" + strconv.Itoa(int(addr.Port))
		}
		return hosts, nil
	}
	// Empty answers do not erase an earlier resolver failure.
	return nil, lastErr
}

func randServOrder(ks []string) []string {
	if len(ks) == 0 {
		return nil
	}
	ordered := append(make([]string, 0, len(ks)), ks...)
	for i := len(ordered) - 1; i > 0; i-- {
		index, err := crand.Int(crand.Reader, big.NewInt(int64(i+1)))
		if err != nil {
			return append(make([]string, 0, len(ks)), ks...)
		}
		j := int(index.Int64())
		ordered[i], ordered[j] = ordered[j], ordered[i]
	}
	return ordered
}
