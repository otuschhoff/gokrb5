# gokrb5

It is recommended to use the latest version: [![Version](https://img.shields.io/github/release/otuschhoff/gokrb5.svg)](https://github.com/otuschhoff/gokrb5/releases)

Development will be focused on the latest major version. New features will only be targeted at this version.

| Versions | Dependency Management | Import Path | Usage | Godoc | Go Report Card |
|----------|-----------------------|-------------|-------|-------|----------------|
| [![v9](https://github.com/otuschhoff/gokrb5/workflows/v9/badge.svg)](https://github.com/otuschhoff/gokrb5/actions?query=workflow%3Av9) | Go modules (zero non-`x/*` runtime deps) | `import "github.com/otuschhoff/gokrb5/v9/{sub-package}"` | [![Usage](https://img.shields.io/badge/v9-usage-blue)](https://github.com/otuschhoff/gokrb5/blob/master/v9/USAGE.md) ([Migration](https://github.com/otuschhoff/gokrb5/blob/master/v9/MIGRATION.md)) | [![GoDoc](https://img.shields.io/badge/godoc-reference-blue)](https://pkg.go.dev/github.com/otuschhoff/gokrb5/v9) | [![Go Report Card](https://goreportcard.com/badge/github.com/otuschhoff/gokrb5/v9)](https://goreportcard.com/report/github.com/otuschhoff/gokrb5/v9) |
| [![v8](https://github.com/otuschhoff/gokrb5/workflows/v8/badge.svg)](https://github.com/otuschhoff/gokrb5/actions?query=workflow%3Av8) | Go modules | `import "github.com/otuschhoff/gokrb5/v8/{sub-package}"` | [![Usage](https://img.shields.io/badge/v8-usage-blue)](https://github.com/otuschhoff/gokrb5/blob/master/v8/USAGE.md) | [![GoDoc](https://img.shields.io/badge/godoc-reference-blue)](https://pkg.go.dev/github.com/otuschhoff/gokrb5/v8) | [![Go Report Card](https://goreportcard.com/badge/github.com/otuschhoff/gokrb5/v8)](https://goreportcard.com/report/github.com/otuschhoff/gokrb5/v8) |
| [![v7](https://github.com/otuschhoff/gokrb5/workflows/v7/badge.svg)](https://github.com/otuschhoff/gokrb5/actions?query=workflow%3Av7) | gopkg.in | import "gopkg.in/jcmturner/gokrb5.v7/{sub-package}" | [![Usage](https://img.shields.io/badge/v7-usage-blue)](https://github.com/otuschhoff/gokrb5/blob/master/USAGE.md) | [![GoDoc](https://img.shields.io/badge/godoc-reference-blue)](https://pkg.go.dev/github.com/otuschhoff/gokrb5@v7.5.0+incompatible) | [![Go Report Card](https://goreportcard.com/badge/gopkg.in/jcmturner/gokrb5.v7)](https://goreportcard.com/report/gopkg.in/jcmturner/gokrb5.v7) |


#### Go Version Support
![Go version](https://img.shields.io/badge/Go-1.27-brightgreen.svg)
![Go version](https://img.shields.io/badge/Go-1.26-brightgreen.svg)

gokrb5 may work with other versions of Go but they are not formally tested.
It has been reported that gokrb5 also works with the [gollvm](https://go.googlesource.com/gollvm/) compiler but this is not formally tested.

## Features
* **Pure Go** - no dependency on external libraries 
* Portable core with platform-specific filesystem locking where supported
* Server Side
  * HTTP handler wrapper implements SPNEGO Kerberos authentication
  * Generic multi-round SPNEGO handler supports NEGOEX with PKU2U certificate authentication
  * HTTP handler wrapper decodes Microsoft AD PAC authorization data
  * Channel-binding enforcement, mutual authentication, constrained delegation, and RFC 4121 message protection
* Client Side
  * Client that can authenticate to an SPNEGO Kerberos authenticated web service
  * Ability to change client's password
  * MIT-compatible `gokinit`, `goklist`, and `gokdestroy` command-line tools
  * PKINIT certificate authentication with DH or RSA key delivery, KDF agility, freshness tokens, and FAST
  * KDC-less PKU2U certificate authentication over NEGOEX using AES and DH
  * S4U2self, classic and resource-based S4U2proxy, FAST armor, and HTTPS KDC proxy transport
* General
  * Kerberos libraries for custom integration
  * RFC 4121 AES per-message integrity, confidentiality, replay detection, and NEGOEX key export
  * Parsing, creating, modifying, and atomically writing MIT keytab files
  * Parsing krb5.conf files
  * Parsing and writing MIT FILE credential caches such as `/tmp/krb5cc_$(id -u $(whoami))`
  * Tagged interoperability tests against MIT Kerberos command-line tools
  * Tagged integration tests against a pinned Samba AD domain controller and a manual Windows interoperability checklist
  * Writing MIT FILE credential caches and keytabs

#### Implemented Encryption & Checksum Types

| Implementation | Encryption ID | Checksum ID | RFC |
|-------|-------------|------------|------|
| des3-cbc-sha1-kd | 16 | 12 | 3961 |
| aes128-cts-hmac-sha1-96 | 17 | 15 | 3962 |
| aes256-cts-hmac-sha1-96 | 18 | 16 | 3962 |
| aes128-cts-hmac-sha256-128 | 19 | 19 | 8009 |
| aes256-cts-hmac-sha384-192 | 20 | 20 | 8009 |
| rc4-hmac | 23 | -138 | 4757 |

[RFC 8429](https://www.rfc-editor.org/rfc/rfc8429) deprecates Triple-DES and
RC4 for Kerberos. Use AES for new deployments and migrate existing principals
and keytabs to AES. The v8 client defaults to AES256 and AES128 (RFC 3962)
for AS and TGS requests. If a legacy deployment still requires RC4 or
Triple-DES, set `allow_weak_crypto = true` in `[libdefaults]` and explicitly
include `rc4-hmac` or `des3-cbc-sha1-kd` in the relevant
`default_tkt_enctypes`, `default_tgs_enctypes`, and `permitted_enctypes` lists.
Setting the flag alone does not change the default lists. These settings are
not a blanket ban on legacy crypto: they do not change direct library use,
acceptor key selection, or the separate PKINIT CMS compatibility algorithms.

The following is working/tested:
* Tested against MIT KDC (1.6.3 is the oldest version tested against) and Microsoft Active Directory (Windows 2008 R2)
* Tested against a KDC that supports PA-FX-FAST.
* Tested against users that have pre-authentication required using PA-ENC-TIMESTAMP.
* Microsoft PAC Authorization Data is processed and exposed in the HTTP request context. Available if Microsoft Active Directory is used as the KDC.

## Platform support

Linux, Windows, and macOS are tested in CI. CI also cross-builds the production package graph for Windows amd64, macOS amd64 and arm64, and Android arm64. Android is compile-validated but does not currently run the test suite in CI.

The iOS arm64 package graph is checked on a macOS runner. Building a final iOS binary requires Apple's SDK and external cgo linker, so iOS is compile-configuration validated rather than runtime tested. Applications on Android and iOS must provide platform-appropriate credential storage, configuration paths, DNS behavior, and network permissions.

## Error handling

Public operations return malformed protocol input, cryptographic failures, and network or persistent-storage I/O failures to the caller with operation context. Authentication and integrity checks fail closed. Cleanup that cannot affect the completed operation, such as releasing a best-effort advisory lock, is intentionally non-fatal where the public API cannot report it.

## Contributing
If you are interested in contributing to gokrb5, great! Please read the [contribution guidelines](https://github.com/otuschhoff/gokrb5/blob/master/CONTRIBUTING.md).

---

## References
* [RFC 3244 Microsoft Windows 2000 Kerberos Change Password and Set Password Protocols](https://tools.ietf.org/html/rfc3244)
* [RFC 4120 The Kerberos Network Authentication Service (V5)](https://tools.ietf.org/html/rfc4120)
* [RFC 3961 Encryption and Checksum Specifications for Kerberos 5](https://tools.ietf.org/html/rfc3961)
* [RFC 3962 Advanced Encryption Standard (AES) Encryption for Kerberos 5](https://tools.ietf.org/html/rfc3962)
* [RFC 4121 The Kerberos Version 5 GSS-API Mechanism](https://tools.ietf.org/html/rfc4121)
* [RFC 4178 The Simple and Protected Generic Security Service Application Program Interface (GSS-API) Negotiation Mechanism](https://tools.ietf.org/html/rfc4178.html)
* [RFC 4559 SPNEGO-based Kerberos and NTLM HTTP Authentication in Microsoft Windows](https://tools.ietf.org/html/rfc4559.html)
* [RFC 4757 The RC4-HMAC Kerberos Encryption Types Used by Microsoft Windows](https://tools.ietf.org/html/rfc4757)
* [RFC 6806 Kerberos Principal Name Canonicalization and Cross-Realm Referrals](https://tools.ietf.org/html/rfc6806.html)
* [RFC 6113 A Generalized Framework for Kerberos Pre-Authentication](https://tools.ietf.org/html/rfc6113.html)
* [RFC 8009 AES Encryption with HMAC-SHA2 for Kerberos 5](https://tools.ietf.org/html/rfc8009)
* [IANA Assigned Kerberos Numbers](http://www.iana.org/assignments/kerberos-parameters/kerberos-parameters.xhtml)
* [HTTP-Based Cross-Platform Authentication by Using the Negotiate Protocol - Part 1](https://msdn.microsoft.com/en-us/library/ms995329.aspx)
* [HTTP-Based Cross-Platform Authentication by Using the Negotiate Protocol - Part 2](https://msdn.microsoft.com/en-us/library/ms995330.aspx)
* [Microsoft PAC Validation](https://blogs.msdn.microsoft.com/openspecification/2009/04/24/understanding-microsoft-kerberos-pac-validation/)
* [Microsoft Kerberos Protocol Extensions](https://msdn.microsoft.com/en-us/library/cc233855.aspx)
* [Windows Data Types](https://msdn.microsoft.com/en-us/library/cc230273.aspx)

### Useful Links
* https://en.wikipedia.org/wiki/Ciphertext_stealing#CBC_ciphertext_stealing

## Thanks
* Greg Hudson from the MIT Consortium for Kerberos and Internet Trust for providing useful advice.

## Contributing
Thank you for your interest in contributing to gokrb5 please read the 
[contribution guide](https://github.com/otuschhoff/gokrb5/blob/master/CONTRIBUTING.md) as it should help you get started.

## Why v8 still uses gofork

Go's `encoding/asn1` encodes PKINIT DH parameters, the DH public integer,
RFC 8636 supplemental KDF data and KDF principals, FAST error METHOD-DATA
and armored request/reply wrappers, the SPNEGO channel-binding authorization-data
wrapper, Kerberos encrypted-data containers, and PKU2U trusted-certifier
metadata. These encoder changes leave decoding unchanged. The fork's
ASN.1 types still appear in the public Go API and are not interchangeable
with standard library types. Callers can also inspect wrapped fork errors.

On Go 1.26 and 1.27, the standard library can decode a sequence into
`[]asn1.RawValue` and marshal an explicit application tag with
`MarshalWithParams`. It still does not emit the required GeneralString
tag for Kerberos realms or principal-name components from `generalstring`
struct tags ([golang/go#18832](https://github.com/golang/go/issues/18832),
[golang/go#18834](https://github.com/golang/go/issues/18834)).

The [PKINIT KDF principal encoder](pkinit/kdf.go) uses `asn1.RawValue`
to emit GeneralString without changing the string octets. It is used only
to encode the client and server principals for RFC 8636. Production decoding
still uses the fork, which also accepts legacy inputs such as PrintableString
principal components.

The RFC 3962 key derivation uses the fork's `pbkdf2.Key64` to pass a
64-bit iteration count on all architectures. The standard library's
`crypto/pbkdf2.Key` takes an `int`, which cannot represent every count
from that path on 32-bit systems.
