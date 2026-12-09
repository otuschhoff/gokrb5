/*
Package gokrb5 provides a pure-Go Kerberos 5 implementation with zero
third-party runtime dependencies outside golang.org/x/*.

Features include:

# Server Side

HTTP handler middleware (`spnego.SPNEGOKRB5Authenticate` and
`spnego.SPNEGOContextAuthenticate`) for Kerberos, SPNEGO, and NEGOEX/PKU2U
authentication with Microsoft AD PAC verification, channel-binding enforcement,
user-to-user ticket decryption (`service.TicketKeyProvider`), and bounded
lifecycle-managed replay protection (`service.ReplayStore`).

# Client Side

Context-aware Kerberos client (`client.Client`) with password, keytab, CCache,
PKINIT (DH/RSA, RFC 8070 freshness, FAST), PKU2U/NEGOEX, S4U2self/S4U2proxy
(classic and resource-based), HTTPS KKDCP proxy transport, password changes,
and composable `spnego.Transport` (`http.RoundTripper`).

# General

MIT-compatible `gokinit`, `goklist`, and `gokdestroy` CLI tools; atomic keytab
management; bounded `krb5.conf` parsing with include/includedir support;
`FILE:`, `DIR:`, `MEMORY:`, `KCM:`, and Linux `KEYRING:` credential caches; and
RFC 4121 per-message protection with buffer-reusing `AppendMarshal` APIs.
*/
package gokrb5
