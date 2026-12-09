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
