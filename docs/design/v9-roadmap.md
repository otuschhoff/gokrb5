# gokrb5 v9 Breaking-Release Roadmap

Status: **All v9 phases (V9-1, V9-1b, V9-2, V9-3, and V9-4) complete** (2026-12-09).
Assessment date: 2026-12-09.
Baseline revision: `61348d6` (`v8.6.3`, following refactoring Phase 6 and
dependency optimization Phases D1–D4).
Companion docs: [v8 Refactoring Roadmap](refactoring.md),
[v8 Dependency Review](dependency-review.md),
[MS-KILE Compliance](ms-kile-compliance.md),
[MIT Compatibility](mit-krb5-keytab-kinit-compatibility.md).

## 1. Goals

`v8` reached zero canonical lint findings, zero reachable `govulncheck`
vulnerabilities, 88.1% atomic cross-package coverage, and 8 direct dependencies.
The remaining structural, security, performance, and dependency debt in `v8` is
pinned strictly by **public API backward compatibility**.

A `v9` major release unlocks five categories of improvement:

1. **Zero third-party runtime dependencies outside `golang.org/x/*`**
   (Phase D5 from [dependency-review.md](dependency-review.md)).
2. **Fail-closed security & secret hygiene by default** (redacted key output,
   immutable lookup tables, injectable lifecycle-managed replay cache,
   encapsulated `Client` state, clean U2U acceptor support).
3. **First-class `context.Context` propagation and configurable timeouts**
   across all KDC, KKDCP, DNS, KCM, and SPNEGO operations, without storing
   `context.Context` inside structs.
4. **Modern Go idioms** (`*slog.Logger`, typed functional options, clean
   warning-vs-error returns, `http.RoundTripper` SPNEGO transport, removal of
   deprecated aliases and legacy typos).
5. **Higher wire-layer performance and lower heap pressure** (`cryptobyte`
   DER decoders/encoders, `AppendMarshal` buffer-reuse APIs, narrowed crypto
   interfaces).

## 2. Improvement inventory

### 2.1 Dependency elimination (Phase D5)

| Area | Current v8 constraint | Proposed v9 design | Impact |
| --- | --- | --- | --- |
| `github.com/jcmturner/gofork/encoding/asn1` | Exported `BitString`, `ObjectIdentifier`, `Enumerated`, `RawValue` fields across 13 prod packages | Replace with stdlib `encoding/asn1` types + `golang.org/x/crypto/cryptobyte` DER decoders/encoders (native `GeneralString` tag `0x1b`) | Removes unmaintained 2020 fork; cuts decode allocations ~80%+ (demonstrated by Phase 6 `spnego` migration) |
| `github.com/jcmturner/rpc/v2/mstypes` | `pac` and `credentials` structs embed `mstypes.*` fields | Insource `mstypes` data structures into `v9/pac/mstypes` alongside existing bounded `pac/internal/ndr` | Removes unmaintained module whose upstream decoder had an OOM DoS bug |
| `github.com/jcmturner/goidentity/v6` | `service.KRB5BasicAuthenticator.Authenticate()`, `spnego` HTTP context helpers, `credentials.Credentials` | Define native `Identity` interface + typed `FromContext`/`NewContext` helpers | Removes `goidentity/v6` and the last indirect reference to `hashicorp/go-uuid` |

### 2.2 Security & secret hygiene

| ID | Area | Current v8 issue | Proposed v9 design |
| --- | --- | --- | --- |
| **S-01** | Secret redaction | [v8/keytab/keytab.go](../../v8/keytab/keytab.go) `Entry.String()` prints raw hex `KeyValue`, and `Keytab.JSON()` exports raw keys | Redact key bytes in `String()`, `GoString()`, and `JSON()` by default; require explicit `FormatWithKeys()` / `ExportJSONWithKeys()`. Add `Clear()` zeroing helpers on `EncryptionKey`, `Credentials`, and session keys. |
| **S-02** | Mutable exported globals | Mutable maps/slices in [v8/iana/etypeID/constants.go](../../v8/iana/etypeID/constants.go), [v8/pkinit/dh.go](../../v8/pkinit/dh.go), [v8/pkinit/asn1.go](../../v8/pkinit/asn1.go), and [v8/negoex/scheme_pku2u.go](../../v8/negoex/scheme_pku2u.go) | Replace exported mutable maps/OID vars with read-only lookup functions (`Lookup`, `Parse`) and cloned/accessor OIDs to prevent process-wide races or poisoning. |
| **S-03** | Replay cache singleton | [v8/service/cache.go](../../v8/service/cache.go) `GetReplayCache(d)` spawns an unstoppable process-global goroutine with a frozen TTL | Make `ReplayCache` an explicit, `Close()`-able type implementing a small `ReplayStore` interface (enabling distributed Redis/shared stores) owned by `service.Settings`. |
| **S-04** | Mutable `Client` fields & fallible constructors | [v8/client/client.go](../../v8/client/client.go) exports `Client.Credentials` and `Client.Config`; `NewWithPassword`/`NewWithKeytab` cannot return errors | Unexport `credentials` and `config` behind read-only accessors; validate inputs in all constructors and return `(*Client, error)`. |
| **S-05** | U2U acceptor & legacy crypto gates | `KA-7` (U2U acceptor ticket-key support) blocked by `keytab`-only acceptor API; legacy `x509.IsEncryptedPEMBlock` / `x509.ParseCRL` shims retained | Add `service.TicketKeyProvider` interface for U2U acceptor decryption; gate legacy PEM/CRL/RC4 paths behind explicit opt-in options. |

### 2.3 `context.Context`, timeouts, and cancellation

| ID | Area | Current v8 issue | Proposed v9 design |
| --- | --- | --- | --- |
| **C-01** | KDC & network operations | [v8/client/network.go](../../v8/client/network.go) hardcodes `kdcTimeout = 5s`; `Login`, `GetServiceTicket`, `ASExchange`, `TGSExchange`, `ChangePasswd`, `GetServiceTicketForUser` accept no `context.Context` | Accept `ctx context.Context` as first parameter on all network-performing methods; expose `WithDialer`, `WithHTTPClient`, and `WithAttemptTimeout` options. |
| **C-02** | Credential cache I/O | `LoadCCache`, `WriteFile`, `DestroyCCache`, `ListCCaches` (especially `KCM:` socket RPCs) use fixed timeouts with no cancellation | Add `ctx context.Context` (or `LoadCCacheContext` / `Store` interface) so KCM socket dials and reads respect caller deadlines. |
| **C-03** | Context stored in structs | [v8/spnego/spnego.go](../../v8/spnego/spnego.go), [v8/spnego/krb5Token.go](../../v8/spnego/krb5Token.go), and [v8/gssapi/gssapi.go](../../v8/gssapi/gssapi.go) store `context.Context` in structs and return `(bool, context.Context, gssapi.Status)` | Return a typed `AcceptResult` struct carrying `Identity`, `ResponseToken`, `Delegated`, and `Status`; stop storing `context.Context` in structs. |

### 2.4 Modern Go ergonomics, logging, and error contracts

| ID | Area | Current v8 issue | Proposed v9 design |
| --- | --- | --- | --- |
| **E-01** | Structured logging | `*log.Logger` in `client`, `service`, `messages.Ticket.GetPACType`, and unused `_ *log.Logger` in `pac.PACType.ProcessPACInfoBuffersWithCredentialKey` | Adopt `*slog.Logger` (default `slog.New(slog.DiscardHandler)`) in `client`/`service` options; remove logger parameters from pure decoders (`messages`, `pac`). |
| **E-02** | Functional options | Untyped `func(*Settings)` in `client` and `service` | Use named `client.Option` and `service.Option` types consistently across all packages. |
| **E-03** | Config warnings vs errors | `config.NewFromString` / `Load` return non-nil `*Config` alongside non-nil `UnsupportedDirective` error | Return `(*Config, []Warning, error)` or `LoadResult` so `err != nil` always means failure. |
| **E-04** | Legacy typos & deprecated aliases | `"domaain_realm"` typo in [v8/config/krb5conf.go](../../v8/config/krb5conf.go); capitalized error strings (`crypto/common`, `credentials/ccache.go`, `rfc8009`, `types/kkdcp.go`); deprecated `DisablePAFXFAST`, `credentials.principal`, stuttered `spnego.SPNEGOClient`/`SPNEGOService` | Fix all typos and non-idiomatic error casing; remove deprecated aliases and stuttering names (`spnego.NewClient`, `spnego.NewService`). |

### 2.5 Performance & heap-friendly APIs

| ID | Area | Current v8 issue | Proposed v9 design |
| --- | --- | --- | --- |
| **P-01** | Unified SPNEGO HTTP transport | [v8/spnego/http.go](../../v8/spnego/http.go) maintains two parallel clients (`Client` and `NegotiatingClient`) with custom redirect mutation | Provide a single `spnego.Transport` implementing `http.RoundTripper` that composes cleanly with any standard `*http.Client`. |
| **P-02** | Buffer-reuse marshaling | `Marshal()`, `Wrap()`, `GetMIC()` allocate fresh slices on every call | Add `AppendMarshal(dst []byte) ([]byte, error)` / `AppendWrap` / `AppendMIC` on hot-path wire types (`messages`, `gssapi`, `credentials.CCache`). |
| **P-03** | Narrow `crypto/etype` interface | [v8/crypto/etype/etype.go](../../v8/crypto/etype/etype.go) triggers `interfacebloat` and accepts `string` in key derivation paths | Split into focused capability interfaces or a concrete `Etype` descriptor; accept `[]byte` where wire bytes are already present. |

## 3. Phased implementation plan for LLM execution

### Execution contract for every v9 phase

1. Create `v9/` as a new Go module (`module github.com/otuschhoff/gokrb5/v9`,
   `go 1.26.0`) copied from `v8/` at the start of Phase V9-1; keep `v8/`
   frozen for security/bugfix maintenance only.
2. Execute **one phase per PR/commit series**. Do not mix dependency/type
   migrations with unrelated API redesigns.
3. For every phase, update `v9/MIGRATION.md` with exact before/after code
   snippets for downstream callers.
4. Run the mandatory verification gate before closing each phase:
   ```sh
   (cd v9 && go vet ./... && go mod tidy -diff && go -C examples mod tidy -diff)
   (cd v9 && go test -race ./...)
   (cd v9 && GOOS=linux go build ./... && GOOS=windows go build ./... && GOOS=darwin go build ./...)
   GOTOOLCHAIN=go1.26.11 bash scripts/lint.sh full
   ```
   Require **0 canonical lint findings**, passing race tests, and `benchstat`
   verification on any wire/crypto/decoder phase.

---

### Phase V9-1 — Bootstrap `v9/` module and eliminate `goidentity/v6` & `rpc/v2`

- **Status:** **complete** (2026-12-09; `v9/go.mod` has 6 direct dependencies:
  `gofork`, `x/crypto`, `x/sys`, `x/term`, plus test-only `creack/pty` and
  `stretchr/testify`; `goidentity/v6`, `rpc/v2`, `go-uuid`, and `x/net` are
  absent from `v9/go.mod`; `scripts/lint.sh full` reports 0 issues on both v8
  and v9)
- **Scope:** Phase D5a + D5b + E-04 (deprecated alias removal).
- **Steps:**
  1. Initialize `v9/` module (`github.com/otuschhoff/gokrb5/v9`) and wire CI
     workflows + `scripts/lint.sh` to cover `v9`.
  2. Replace `github.com/jcmturner/goidentity/v6` with native `Identity`
     interface and `context.Context` helpers; remove indirect `hashicorp/go-uuid`.
  3. Insource `mstypes` structs into `v9/pac/mstypes` and remove
     `github.com/jcmturner/rpc/v2`.
  4. Remove deprecated v8 aliases (`DisablePAFXFAST`, `credentials.principal`,
     stuttered `SPNEGO*` constructors) and fix legacy error typos/casing.
- **Exit criteria:** `goidentity/v6`, `rpc/v2`, and `go-uuid` absent from
  `v9/go.mod` and `v9/go.sum`; full gate green.

---

### Phase V9-1b — Package, directory, and filename structure cleanup

- **Status:** **complete** (2026-12-09; 0 canonical lint issues on both v8 and v9; all v9 race tests, cross-builds, and examples pass)
- **Steps:**
  1. Remove empty `v9/bin/` and collapse obsolete Go 1.18/1.19 `pkinit/certpool_go11*.go` shims into `v9/pkinit/certpool.go`.
  2. Lowercase mixed-case `iana` subpackages: `iana/asnAppTag` → `iana/asnapptag` and `iana/etypeID` → `iana/etypeid`.
  3. Internalize non-public helper and fixture packages: `v9/test/` → `v9/internal/test/`, `v9/asn1tools/` → `v9/internal/asn1tools/`, and `v9/crypto/common/` → `v9/crypto/internal/common/`.
  4. Normalize all 75 mixed-case/kebab-case/phase-named `.go` files across `v9/` to lowercase `snake_case.go`.
- **Exit criteria:** Zero uppercase/hyphen `.go` filenames in `v9/`; zero exported test/fixture packages; full v8+v9 lint, race, vet, examples, and cross-build gates green.

---

### Phase V9-2 — Eliminate `gofork/encoding/asn1` with stdlib `encoding/asn1` + `cryptobyte`

- **Status:** **complete** (2026-12-09; `github.com/jcmturner/gofork` removed
  from `v9/go.mod`/`v9/go.sum`; **zero third-party runtime dependencies outside
  `golang.org/x/*`**; `BenchmarkAPReqUnmarshal`: `11,372 → 911 ns/op`
  **-92.0%**, `1,929 → 64 B/op` **-96.7%**, `73 → 4 allocs/op` **-94.5%**;
  `FuzzMessageUnmarshal`, `FuzzUnmarshalNegToken`, `FuzzFASTUnmarshal`, and
  `FuzzKDCProxyMessage` all passed with 0 crashes; `scripts/lint.sh full` 0
  issues on both v8 and v9)
- **Scope:** Phase D5c + P-02 (`AppendMarshal` on core wire types).
- **Steps:**
  1. Replace exported `gofork/encoding/asn1` types across `types`, `messages`,
     `config`, `credentials`, `gssapi`, `kadmin`, `pkinit`, `pku2u`, `spnego`
     with stdlib `encoding/asn1`.
  2. Migrate hot-path Kerberos DER decoders/encoders (`messages.APReq`,
     `Ticket`, `ASReq`/`ASRep`, `TGSReq`/`TGSRep`, `KRBError`, `types`) to
     `golang.org/x/crypto/cryptobyte` with native `GeneralString` (`0x1b`)
     handling.
  3. Remove `github.com/jcmturner/gofork` from `v9/go.mod` and `v9/go.sum`.
  4. Verify wire byte-for-byte parity against all existing test vectors,
     60-second fuzz runs (`FuzzMessageUnmarshal`, `FuzzUnmarshalNegToken`,
     `FuzzFASTUnmarshal`, `FuzzKDCProxyMessage`), and `benchstat` on
     `BenchmarkAPReqUnmarshal`.
- **Exit criteria:** **Zero third-party runtime dependencies outside
  `golang.org/x/*`** in `v9/go.mod`; full gate and fuzzing green.

---

### Phase V9-3 — Security, secret hygiene, and lifecycle hardening

- **Status:** **complete** (2026-12-09; S-01–S-05 implemented; 0 canonical lint
  issues on both v8 and v9 including NilAway; `go test -race -count=20 ./service/...`,
  full `v9` race tests, `adintegration` build tags, cross-OS builds, and all 5
  examples pass)
- **Scope:** S-01, S-02, S-03, S-04, S-05.
- **Steps:**
  1. Redact key material in `keytab.Entry.String()` / `Keytab.JSON()` by
     default and add explicit `Clear()` zeroing helpers on key/credential types.
  2. Replace mutable exported lookup maps/OIDs/GUIDs with read-only accessors.
  3. Replace global `service.GetReplayCache` singleton with an explicit
     `ReplayStore` interface + `Close()`-able `MemoryReplayCache`.
  4. Encapsulate `Client` fields and make all `client.New*` constructors
     validate inputs and return `(*Client, error)`.
  5. Add `service.TicketKeyProvider` for U2U acceptor decryption (`KA-7`) and
     gate legacy PEM/CRL/RC4 paths behind explicit options.
- **Exit criteria:** Zero `gochecknoglobals` suppressions for mutable runtime
  state; race tests with `-count=20` pass; leak-free replay cache shutdown
  verified.

---

### Phase V9-4 — `context.Context`, `*slog.Logger`, and `spnego.Transport`

- **Status:** **complete** (2026-12-09; C-01, C-02, C-03, E-01, E-02, E-03,
  P-01, and P-03 implemented; 0 canonical lint issues on both v8 and v9
  including NilAway; 88.0% cross-package atomic coverage; `go vet`,
  `go mod tidy -diff`, `go test -race ./...`, `adintegration` build tags,
  cross-OS builds, and all 5 examples pass; `v9/MIGRATION.md` complete)
- **Scope:** C-01, C-02, C-03, E-01, E-02, E-03, P-01, P-03.
- **Steps:**
  1. Thread `ctx context.Context` through all `client` KDC/KKDCP/DNS methods
     and `credentials` backend I/O; add configurable dialer/timeout options.
  2. Remove stored `context.Context` from `spnego`/`gssapi` structs; return
     typed `AcceptResult` from `AcceptSecContext`.
  3. Replace `*log.Logger` with `*slog.Logger` in `client`/`service` options
     and remove logger parameters from pure decoders (`messages`, `pac`).
  4. Convert `client`/`service` functional options to named `Option` types and
     separate `config` warnings from fatal errors.
  5. Replace dual SPNEGO HTTP clients with a single `spnego.Transport`
     (`http.RoundTripper`) and narrow `crypto/etype` interfaces.
- **Exit criteria:** Full `v9` unit, race, coverage (≥ 88%), MIT integration,
  and Samba AD integration suites pass; `v9/MIGRATION.md` complete.
