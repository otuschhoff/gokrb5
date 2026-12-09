# Migrating from gokrb5 v8 to v9

This guide tracks breaking API changes introduced in `github.com/otuschhoff/gokrb5/v9`.

## Module Path

Update all imports from `github.com/otuschhoff/gokrb5/v8/...` to
`github.com/otuschhoff/gokrb5/v9/...`.

## Phase V9-1 Changes

### 1. Native `credentials.Identity` replaces `github.com/jcmturner/goidentity/v6`

`github.com/jcmturner/goidentity/v6` (and indirect `github.com/hashicorp/go-uuid`)
have been removed. Use `credentials.Identity`, `credentials.Authenticator`, and
the context helpers in `v9/credentials`:

```go
// Before (v8)
import "github.com/jcmturner/goidentity/v6"

id := goidentity.FromHTTPRequestContext(r)
r = goidentity.AddToHTTPRequestContext(creds, r)

// After (v9)
import "github.com/otuschhoff/gokrb5/v9/credentials"

id := credentials.FromHTTPRequestContext(r)
r = credentials.AddToHTTPRequestContext(creds, r)
// Or with context.Context directly:
ctx := credentials.NewContext(r.Context(), creds)
id, ok := credentials.FromContext(ctx)
```

### 2. Native `pac/mstypes` replaces `github.com/jcmturner/rpc/v2/mstypes`

`github.com/jcmturner/rpc/v2` has been removed. All Active Directory PAC/RPC
types (`RPCSID`, `RPCUnicodeString`, `FileTime`, `ClaimsSet`, etc.) now live in
`github.com/otuschhoff/gokrb5/v9/pac/mstypes` and use the bounded PAC-internal
NDR decoder and zero-tree RFC 7541 Huffman decoder:

```go
// Before (v8)
import "github.com/jcmturner/rpc/v2/mstypes"

// After (v9)
import "github.com/otuschhoff/gokrb5/v9/pac/mstypes"
```

### 3. Removed deprecated v8 aliases & stuttered constructors

- `client.DisablePAFXFAST(bool)` and `(*client.Settings).DisablePAFXFAST()` were
  removed; use `client.DisablePAReqEncPARep(bool)` and
  `(*client.Settings).DisablePAReqEncPARep()`.
- Unexported `credentials.principal` alias was removed; use `credentials.Principal`.
- Stuttered `spnego` constructors were renamed:
  - `spnego.SPNEGOClient` → `spnego.NewInitiator`
  - `spnego.SPNEGOClientWithOptions` → `spnego.NewInitiatorWithOptions`
  - `spnego.SPNEGOService` → `spnego.NewAcceptor`
  - `spnego.SPNEGOServiceWithMechTypes` → `spnego.NewAcceptorWithMechTypes`

### 4. Fixed legacy error spelling and capitalization

- `config`: `"error processing domaain_realm section:"` → `"error processing domain_realm section:"`
- `crypto/common` and `crypto/rfc8009`: error strings now use idiomatic
  lowercase Go style (`"invalid message block size when padding"`,
  `"data not valid to pad: zero size"`, `"invalid s2kparams length"`).

## Phase V9-1b Changes (Package & Layout Cleanup)

- **Lowercase `iana` package names:**
  - `github.com/otuschhoff/gokrb5/v9/iana/asnAppTag` → `github.com/otuschhoff/gokrb5/v9/iana/asnapptag`
  - `github.com/otuschhoff/gokrb5/v9/iana/etypeID` → `github.com/otuschhoff/gokrb5/v9/iana/etypeid`
- **Internalized helper & test packages:**
  - `v9/test/...` → `v9/internal/test/...`
  - `v9/asn1tools` → `v9/internal/asn1tools`
  - `v9/crypto/common` → `v9/crypto/internal/common`
- **Filename normalization:** All `.go` filenames in `v9/` now use lowercase
  `snake_case.go` (no impact on Go import paths or symbols).

## Phase V9-2 Changes (Standard Library `encoding/asn1` & Zero Non-`x/*` Runtime Deps)

- **Removed `github.com/jcmturner/gofork/encoding/asn1`:**
  - All exported ASN.1 types (`BitString`, `ObjectIdentifier`, `Enumerated`,
    `RawValue`, `SyntaxError`) now use Go's standard `encoding/asn1` package.
  - `v9` now has **zero third-party runtime dependencies outside `golang.org/x/*`**
    (`golang.org/x/crypto`, `golang.org/x/sys`, `golang.org/x/term`).
- **Buffer-reuse marshaling (`AppendMarshal`):**
  - Added `(*messages.APReq).AppendMarshal(dst []byte) ([]byte, error)` and
    `(*credentials.CCache).AppendMarshal(dst []byte) ([]byte, error)`.

## Phase V9-3 Changes (Security, Secret Hygiene, and Lifecycle Hardening)

### 1. Keytab secret redaction & explicit `Clear()` zeroing helpers (S-01)

- `keytab.Entry.String()` now redacts raw key material as `[REDACTED]` instead
  of hex-encoding the secret key bytes. Use `Entry.FormatWithKeys()` when
  explicit hex output is required for diagnostics.
- `(*keytab.Keytab).JSON()` omits raw key bytes (`types.EncryptionKey.KeyValue`
  is tagged `json:"-"`).
- Added explicit in-place zeroing helpers: `(*types.EncryptionKey).Clear()`,
  `(*keytab.Keytab).Clear()`, and `(*credentials.Credentials).Clear()`.
  `(*client.Client).Destroy()` now invokes `Clear()` on the client's credentials.

### 2. Read-only accessors replace mutable exported globals (S-02)

- `iana/etypeid`: unexported `ETypesByName` and `ETypesByID`; use
  `etypeid.LookupByName(name)` / `etypeid.LookupByID(id)` (or
  `etypeid.EtypeSupported(name)`).
- `negoex`: replaced mutable `var PKU2UAuthScheme` with `func PKU2UAuthScheme() AuthScheme`.
- `pkinit`: replaced all 11 mutable exported `var OID*` slices (`OIDPKINITAuthData`,
  `OIDPKINITDHKeyData`, `OIDPKINITRKeyData`, `OIDPKINITClientAuth`, `OIDPKINITKDC`,
  `OIDPKINITSAN`, `OIDKDFSHA1`, `OIDKDFSHA256`, `OIDKDFSHA384`, `OIDKDFSHA512`,
  `OIDDHPublicNumber`) with functions returning fresh `asn1.ObjectIdentifier` values.

### 3. Lifecycle-managed `service.ReplayStore` replaces global singleton (S-03)

- Removed the process-wide `service.GetReplayCache` singleton and its unbounded
  background goroutine.
- Added the `service.ReplayStore` interface, `service.NewReplayCache(d time.Duration) *service.Cache`,
  `(*service.Cache).Close() error`, and the `service.ReplayCache(store)` option
  on `service.Settings` (defaulting to an owned in-memory `*service.Cache`;
  `spnego.SPNEGOKRB5Authenticate` creates one shared middleware-scoped cache).

### 4. Encapsulated `client.Client` fields & validated constructors (S-04)

- Unexported `Client.Credentials` and `Client.Config`; use `cl.Credentials()`
  and `cl.Config()`.
- `client.NewWithPassword`, `client.NewWithKeytab`, and
  `client.NewFromPrincipalName` now validate inputs (non-nil `*config.Config`,
  and non-nil `*keytab.Keytab` for `NewWithKeytab`) and return `(*Client, error)`:

```go
// Before (v8)
cl := client.NewWithKeytab("user", "EXAMPLE.COM", kt, cfg)
realm := cl.Credentials.Realm()

// After (v9)
cl, err := client.NewWithKeytab("user", "EXAMPLE.COM", kt, cfg)
if err != nil {
    return err
}
realm := cl.Credentials().Realm()
```

### 5. User-to-user acceptor decryption via `service.TicketKeyProvider` (S-05)

- Added `service.TicketKeyProvider`, `service.TicketKeyProviderFunc`,
  `service.WithTicketKeyProvider(provider)`, and `(*messages.APReq).VerifyWithKey`.
- When `APOptionUseSessionKey` is set on an incoming `AP_REQ` and a
  `TicketKeyProvider` is configured on `service.Settings`, `service.VerifyAPREQ`
  decrypts the ticket with the provided session key; without a provider it
  continues to fail closed.

## Phase V9-4 Changes (`context.Context`, `*slog.Logger`, `spnego.Transport`, and Focused Interfaces)

### 1. Structured logging with `*slog.Logger` and logger-free decoders (E-01)

- `client.Logger(*slog.Logger)` and `service.Logger(*slog.Logger)` now accept
  `*slog.Logger` instead of `*log.Logger` and default to `slog.New(slog.DiscardHandler)`.
- Removed `*log.Logger` parameters from pure decoders:
  - `(*messages.Ticket).GetPACType(kt, sname)`
  - `(*messages.Ticket).GetPACTypeWithOptions(kt, sname, options)`
  - `(*pac.PACType).ProcessPACInfoBuffers(key)`
  - `(*pac.PACType).ProcessPACInfoBuffersWithCredentialKey(key, credentialKey)`

### 2. Named functional option types (E-02)

- `client.Option` (`type Option func(*Settings)`) and `service.Option`
  (`type Option func(*Settings)`) replace untyped `func(*Settings)` across
  `client`, `service`, and `spnego`.

### 3. Config warnings separated from fatal errors (E-03)

- `config.NewFromString`, `config.NewFromReader`, `config.NewFromScanner`,
  `config.Load`, and `config.LoadWithOptions` now guarantee that `err != nil`
  always indicates a fatal error (`cfg == nil`).
- Non-fatal warnings (such as legacy v4 directives or reader-mode unresolved
  directives) are recorded as `config.Warning` values accessible via
  `cfg.Warnings()` or the new `config.Parse`, `config.ParseReader`,
  `config.ParseScanner`, and `config.LoadWithWarnings` helpers.

### 4. `context.Context` propagation & network options (C-01, C-02)

- Added context-aware client methods: `LoginContext`, `LoginWithOptionsContext`,
  `AffirmLoginContext`, `ASExchangeContext`, `TGSExchangeContext`,
  `TGSREQGenerateAndExchangeContext`, `GetServiceTicketContext`, and
  `ChangePasswdContext`.
- Added configurable client network options: `client.WithDialer(*net.Dialer)`,
  `client.WithHTTPClient(*http.Client)`, and `client.WithAttemptTimeout(time.Duration)`.
- Added context-aware credential cache operations (`credentials.LoadCCacheContext`,
  `WriteCCacheContext`, `DestroyCCacheContext`, `ListCCachesContext`) threading
  cancellation and deadlines into KCM socket dials and I/O.

### 5. No stored `context.Context` in `spnego`; typed `AcceptResult` & `spnego.Transport` (C-03, P-01)

- Removed stored `context.Context` fields from `spnego.SPNEGO`, `spnego.SPNEGOToken`,
  and `spnego.KRB5Token`.
- Added typed `spnego.AcceptResult` with `(*SPNEGO).Accept(ct)` and
  `(*SPNEGO).Continue(ct)`, plus `Credentials()` accessors on `KRB5Token` and
  `SPNEGOToken`.
- Added `spnego.Transport` (`http.RoundTripper`) via `spnego.NewTransport` and
  `spnego.NewNegotiatingTransport` so callers can compose SPNEGO directly with
  any standard `*http.Client` without mutating caller requests.

### 6. Composed `crypto/etype` capability interfaces (P-03)

- Decomposed `etype.EType` into focused capability interfaces (`Descriptor`,
  `BlockLayout`, `Cipher`, `KeyDeriver`, `Checksummer`) embedded into `EType`.

## Phase V9-5 Release Polish

- **Context-aware DNS, S4U, and delegation:** Added `config.Config.GetKDCsContext`,
  `GetKpasswdServersContext`, `client.Client.GetServiceTicketForUserContext`,
  `GetServiceTicketOnBehalfOfContext`, and `GetDelegatedCredentialContext`.
- **RFC 5280 CRL verification:** `pkinit` CRL checks now use
  `x509.ParseRevocationList` + `CheckSignatureFrom` (preserving PEM CRL support
  while enforcing `KeyUsageCRLSign` on CRL issuers).
- **Per-message buffer reuse:** Added `AppendMarshal(dst []byte) ([]byte, error)`
  to `gssapi.WrapToken`, `gssapi.MICToken`, and `messages.Ticket`.
- **Key zeroing & bounded replay cache:** `(*client.Client).Destroy()` now zeroes
  session and cached service-ticket keys in place; added
  `service.NewReplayCacheWithLimit(d, maxEntries)` to bound in-memory replay
  tracking under flood conditions.
- **Error string normalization:** Remaining legacy capitalized error strings in
  `credentials/ccache.go`, `types/kkdcp.go`, `cmd/gokinit`, and
  `cmd/internal/krbcli` now use idiomatic lowercase Go phrasing (including
  fixing `"Keytab version"` → `"version"` in credential cache version errors).
- **Crypto function typo fixes:** Renamed `rfc8009.GetIntegityHash` →
  `rfc8009.GetIntegrityHash`, `rfc8009.S2KparamsToItertions` →
  `rfc8009.S2KparamsToIterations`, and `rfc3962.S2KparamsToItertions` →
  `rfc3962.S2KparamsToIterations`.
