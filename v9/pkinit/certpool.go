package pkinit

import "crypto/x509"

func cloneCertPool(pool *x509.CertPool) *x509.CertPool {
	return pool.Clone()
}
