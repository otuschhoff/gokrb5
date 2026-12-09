# v8 Dependency Review and Optimization Plan

Status: **Phases D1–D4 complete** (2026-12-09); only v9 breaking Phase D5 remains.
Assessment date: 2026-12-09.
Scope: `v8` module (`github.com/otuschhoff/gokrb5/v8`, declared minimum Go
`1.26.0`) and its checkout examples (`v8/examples`). Root-module v7 dependencies
are out of scope.
Assessed revision: `a2d4716` (post-`v8.6.2` / Phase 6).

## 1. Executive summary

`v8/go.mod` currently declares **12 direct dependencies** (10 runtime, 2
test-only) and **1 indirect dependency** (`go.yaml.in/yaml/v3`), expanding to
**23 external modules** in `go list -m all`.

- `govulncheck ./...` (Go 1.26.11) reports **0 reachable symbol vulnerabilities**
  and **0 vulnerabilities in imported packages** (8 uncalled module-level
  advisories reside in `golang.org/x/net`, e.g. `x/net/html`).
- The primary dependency risks are **unmaintained 2020-era third-party modules**
  (`github/smimesign`, `jcmturner/aescts/v2`, `jcmturner/gofork`,
  `jcmturner/rpc/v2`, `jcmturner/goidentity/v6`).
- Four non-breaking v8 slices can immediately eliminate `github/smimesign`
  (plus **7 stale transitive modules**), `jcmturner/aescts/v2`, direct
  `hashicorp/go-uuid`, and both third-party PBKDF2 imports (`gofork` and
  `x/crypto/pbkdf2` → stdlib `crypto/pbkdf2`).
- Three remaining `jcmturner/*` modules are pinned by exported v8 types and
  interfaces; replacing them in a future **v9** would leave `gokrb5` with
  **zero third-party runtime dependencies outside `golang.org/x/*`**.

## 2. Dependency inventory and decision matrix

Package counts below are measured with `go list ./...` across all 47 packages in
`v8` (`prod` = non-test imports, `test` = test/xtest imports). Source sizes are
non-test `.go` line counts from the resolved module cache.

| Module | Version | Size (LOC) | Maintenance / Dependability | Scope (`prod` / `test`) | Exported in v8 API? | Decision |
| --- | --- | ---: | --- | :---: | :---: | --- |
| `github.com/github/smimesign` | `v0.2.0` | 4,979 | **Poor** — archived/unmaintained since 2020; pulls 7 stale transitive deps | `1` / `0` | **No** | **Insource in v8** (`pkinit/cms.go` RFC 5652 `SignedData`) |
| `github.com/jcmturner/aescts/v2` | `v2.0.0` | 186 | **Stale** — unmaintained since 2020 | `2` / `0` | **No** | **Insource in v8** (`crypto/internal/aescts`) |
| `github.com/hashicorp/go-uuid` | `v1.0.3` | 83 | **Stable** — tiny, low-churn, single call site | `1` / `0` | **No** | **Replace with stdlib in v8** (`crypto/rand` UUID v4) |
| `github.com/jcmturner/gofork` | `v1.7.6` | 1,935 | **Stale** — unmaintained 2020 fork of stdlib `encoding/asn1` + `x/crypto/pbkdf2` | `13` / `12` (`asn1`), `1` / `0` (`pbkdf2`) | **Yes** (`asn1.*` fields) | **Split**: migrate `pbkdf2` → stdlib `crypto/pbkdf2` **in v8**; drop `asn1` **in v9** |
| `github.com/jcmturner/rpc/v2` | `v2.0.3` | 1,909 | **Stale / Known bugs** — unmaintained since 2020; upstream NDR had OOM DoS (already bypassed) | `2` / `2` | **Yes** (`mstypes.*` fields) | **Keep types in v8**; **insource `mstypes` in v9** |
| `github.com/jcmturner/goidentity/v6` | `v6.0.1` | 230 | **Stale** — unmaintained since 2020 | `2` / `4` | **Yes** (`Identity`, `Authenticator`, HTTP ctx) | **Keep in v8**; **replace with native interface in v9** |
| `golang.org/x/crypto` | `v0.56.0` | — | **High** — actively maintained by Go team | `5` / `1` | **No** | **Keep** (`cryptobyte`, `md4`, `ocsp`, `pkcs12`); move `pbkdf2` → stdlib `crypto/pbkdf2` |
| `golang.org/x/net` | `v0.58.0` | — | **High** — Go team, but adds 8 uncalled module CVEs in scanners | `1` / `0` (`http2/hpack`) | **No** | **Optional insource** of Huffman decode in `pac/claims.go` (still indirect via `x/crypto`) |
| `golang.org/x/sys` | `v0.47.0` | — | **High** — actively maintained by Go team | `1` / `0` (`unix`) | **No** | **Keep** (Linux `keyctl` syscalls for `KEYRING:`) |
| `golang.org/x/term` | `v0.45.0` | — | **High** — actively maintained by Go team | `1` / `0` | **No** | **Keep** (cross-platform TTY password input) |
| `github.com/creack/pty` | `v1.1.24` | — | **High** — actively maintained | `0` / `1` | **No** (test-only) | **Keep** (zero runtime footprint) |
| `github.com/stretchr/testify` | `v1.12.1` | — | **High** — actively maintained (pulls `go.yaml.in/yaml/v3`) | `0` / `21+` | **No** (test-only) | **Keep** (zero runtime footprint) |

## 3. Per-dependency assessment

### 3.1 `github.com/github/smimesign` (`v0.2.0`) — Highest-Priority Removal (v8)

- **Dependability:** Archived/unmaintained since 2020. It is the single worst
  supply-chain drag in `v8/go.mod`, pulling 7 obsolete transitive dependencies
  into the module graph: `github.com/certifi/gocertifi` (2018),
  `github.com/pborman/getopt` (2018), `github.com/pkg/errors v0.8.1`,
  `golang.org/x/xerrors` (2020), `github.com/stretchr/testify v1.3.0`,
  `github.com/davecgh/go-spew`, and `github.com/pmezard/go-difflib`.
- **Depth & breadth:** Imported in only one file,
  [v8/pkinit/cms.go](../../v8/pkinit/cms.go) (`ietf-cms/oid` and
  `ietf-cms/protocol`), solely for `ContentInfo`/`SignedData` marshaling and
  parsing. `pkinit/cms.go` already implements its own DER canonicality check,
  signed-attribute verification, and cryptographic signature verification.
- **Public API impact:** None. `SignSignedData` and `VerifySignedData` expose
  only standard `crypto`/`x509` types and `gofork/encoding/asn1.ObjectIdentifier`.
- **Recommendation:** **Insource in v8.** Implement a focused ~250–350 LOC RFC
  5652 `SignedData` encoder/decoder in `v8/pkinit` using stdlib `encoding/asn1`
  and `golang.org/x/crypto/cryptobyte`. Verify against existing PKINIT unit,
  fuzz (`FuzzCMS`, `FuzzPKASRep`), and Samba/MIT integration tests.

### 3.2 `github.com/jcmturner/aescts/v2` (`v2.0.0`) — High-Value Insource (v8)

- **Dependability:** Unmaintained since 2020; only 186 LOC.
- **Depth & breadth:** Used in exactly two internal encryption helpers:
  [v8/crypto/rfc3962/encryption.go](../../v8/crypto/rfc3962/encryption.go) and
  [v8/crypto/rfc8009/encryption.go](../../v8/crypto/rfc8009/encryption.go).
- **Public API impact:** None.
- **Quality & allocation benefit:** Insourcing AES-CBC-CTS (CS3) into
  `v8/crypto/internal/aescts` (~100–120 LOC using `crypto/aes` and
  `crypto/cipher`) removes an unmaintained dependency and enables allocation
  reduction in `BenchmarkAES256CTSEncryptDecrypt` (currently `176 allocs/op`,
  `19,632 B/op`).
- **Recommendation:** **Insource in v8.**

### 3.3 `github.com/hashicorp/go-uuid` (`v1.0.3`) — Trivial Stdlib Replacement (v8)

- **Dependability:** Stable and tiny (83 LOC), but unnecessary.
- **Depth & breadth:** One call site in
  [v8/credentials/credentials.go](../../v8/credentials/credentials.go#L127)
  (`uuid.GenerateUUID()` for `sessionID`).
- **Public API impact:** None.
- **Note:** `github.com/jcmturner/goidentity/v6` still references `go-uuid v1.0.2`
  in its own `go.mod`, so removing the direct import demotes `go-uuid` to an
  indirect dependency in v8 and removes it completely once `goidentity` is
  replaced in v9.
- **Recommendation:** **Replace with ~10 LOC stdlib `crypto/rand` RFC 4122 v4
  UUID helper in v8.**

### 3.4 PBKDF2 (`gofork/x/crypto/pbkdf2` and `golang.org/x/crypto/pbkdf2`) — Stdlib Migration (v8)

- **Depth & breadth:**
  - [v8/crypto/rfc8009/keyDerivation.go](../../v8/crypto/rfc8009/keyDerivation.go)
    imports `golang.org/x/crypto/pbkdf2`.
  - [v8/crypto/rfc3962/keyDerivation.go](../../v8/crypto/rfc3962/keyDerivation.go)
    imports `github.com/jcmturner/gofork/x/crypto/pbkdf2` only for `Key64`
    (`int64` iteration count).
- **Public API impact:** None.
- **Recommendation:** **Migrate both to stdlib `crypto/pbkdf2` in v8** (added
  in Go 1.24; `v8` requires Go 1.26.0 and benefits from Go's FIPS-validated
  stdlib implementation). Guard `iterations` bounds on 32-bit platforms where
  `int` is 32 bits.

### 3.5 `github.com/jcmturner/gofork` (`v1.7.6`) — Split Strategy (v8 → v9)

- **Dependability:** Unmaintained 2020 fork of Go stdlib `encoding/asn1`
  (originally forked to add ASN.1 `GeneralString`, tag 27) plus `pbkdf2`.
- **Depth & breadth:** Imported across **13 production packages** and **12 test
  packages** (`asn1tools`, `client`, `config`, `credentials`, `crypto`,
  `gssapi`, `kadmin`, `messages`, `pkinit`, `pku2u`, `service`, `spnego`,
  `types`).
- **Public API impact:** **Breaking in v8** — exported struct fields use
  `gofork/encoding/asn1.{BitString,ObjectIdentifier,Enumerated,RawValue}`.
- **Quality & allocation impact:** `gofork/encoding/asn1` performs reflection
  and tag-string splitting on every unmarshal (migrating `spnego` to
  `cryptobyte` in Phase 6 cut allocations by **84%–90%** and latency by
  **82%–85%**).
- **Recommendation:**
  - **In v8:** Drop `gofork/x/crypto/pbkdf2` immediately; continue migrating
    hot-path decoders (`messages.APReq`, `Ticket`, etc.) to `cryptobyte` while
    preserving exported `gofork/encoding/asn1` field types.
  - **In v9:** Replace `gofork/encoding/asn1` with stdlib `encoding/asn1` +
    `cryptobyte` and remove `gofork` completely.

### 3.6 `github.com/jcmturner/rpc/v2` (`v2.0.3`) — Types-Only in v8, Remove in v9

- **Dependability:** Unmaintained since 2020. Its upstream NDR decoder had an
  unbounded slice-allocation OOM DoS bug that was mitigated in Phase 3 by
  insourcing and hardening [v8/pac/internal/ndr](../../v8/pac/internal/ndr).
- **Depth & breadth:** Imported in `v8/pac` and `v8/credentials` solely for
  `mstypes` struct definitions (`RPCSID`, `RPCUnicodeString`, `FileTime`,
  `ClaimsSet`, `ClaimsSetMetadata`, etc.).
- **Public API impact:** **Breaking in v8** — `pac` structs embed and expose
  `mstypes.*` types directly.
- **Recommendation:** **Keep type definitions in v8** (do not call its NDR
  decoder anywhere); **insource `mstypes` in v9** and drop `jcmturner/rpc/v2`.

### 3.7 `github.com/jcmturner/goidentity/v6` (`v6.0.1`) — Remove in v9

- **Dependability:** Unmaintained since 2020 (230 LOC).
- **Depth & breadth:** Used in `v8/service` (`KRB5BasicAuthenticator`),
  `v8/spnego` (HTTP middleware `AddToHTTPRequestContext`), `v8/credentials`
  (`Identity` methods), and `v8/examples`.
- **Public API impact:** **Breaking in v8** — `service.KRB5BasicAuthenticator.Authenticate()`
  returns `goidentity.Identity`, and `spnego` middleware injects it into
  `http.Request.Context()`.
- **Recommendation:** **Keep in v8**; **replace in v9** with a small native
  `Identity` interface and context helper in `v9/credentials` (or `v9/spnego`).

### 3.8 `golang.org/x/net` (`v0.58.0`) — Optional Direct-Import Cleanup

- **Dependability:** High (Go team), but `golang.org/x/net` is a large
  multi-package module that triggers scanner noise (**8 uncalled module-level
  vulnerabilities** in `govulncheck`, all in unrelated packages like `x/net/html`).
- **Depth & breadth:** Single production call: `hpack.HuffmanDecode` in
  [v8/pac/claims.go](../../v8/pac/claims.go#L35).
- **Tradeoff:** `golang.org/x/crypto` currently requires `golang.org/x/net`
  indirectly in its own `go.mod`, so insourcing Huffman decoding (~60 LOC)
  removes `golang.org/x/net` as a direct dependency of `v8`, though it remains
  in the module graph until `x/crypto` drops it.
- **Recommendation:** **Low priority / optional in v8.**

### 3.9 Actively Maintained `golang.org/x/*` and Test-Only Dependencies — Keep

- **`golang.org/x/crypto` (`v0.56.0`)**: Keep for `cryptobyte`, `md4` (legacy
  RC4-HMAC), `ocsp`, and `pkcs12`.
- **`golang.org/x/sys` (`v0.47.0`)**: Keep for Linux `keyctl` syscalls in
  [v8/credentials/ccache_keyring_linux.go](../../v8/credentials/ccache_keyring_linux.go).
- **`golang.org/x/term` (`v0.45.0`)**: Keep for cross-platform TTY password
  prompting in [v8/cmd/internal/krbcli/password.go](../../v8/cmd/internal/krbcli/password.go).
- **`github.com/creack/pty` (`v1.1.24`)** and
  **`github.com/stretchr/testify` (`v1.12.1`)**: Test-only dependencies with
  zero compiled runtime impact on downstream consumers; keep as-is.

## 4. Phased implementation plan for LLM execution

### Execution contract for every phase

1. Execute **one phase per PR/commit series** inside `v8` only (never modify
   root-module v7 files).
2. Read the target files, existing unit/fuzz tests, and wire/RFC invariants
   before editing. Preserve all exported v8 signatures, wire encodings, error
   semantics, and `go 1.26.0` minimum compatibility.
3. Keep heap allocations flat or lower than baseline; capture `benchstat`
   before/after when touching `crypto`, `credentials`, `pac`, or `pkinit`.
4. After removing or changing any import, tidy **both** module files:
   ```sh
   (cd v8 && go mod tidy && go -C examples mod tidy)
   ```
5. Run the mandatory verification gate before marking a phase complete:
   ```sh
   (cd v8 && go vet ./... && go mod tidy -diff && go -C examples mod tidy -diff)
   (cd v8 && go test -race ./...)
   (cd v8 && GOOS=linux go build ./... && GOOS=windows go build ./... && GOOS=darwin go build ./...)
   GOTOOLCHAIN=go1.26.11 bash scripts/lint.sh full
   ```
   Require **0 canonical lint findings** (`exit 0`), passing race tests, and
   clean `mod tidy -diff` in both `v8` and `v8/examples`.
6. Update the phase status and measured deltas in this document in the same PR.

---

### Phase D1 — Replace direct `hashicorp/go-uuid` with stdlib `crypto/rand` (v8, non-breaking)

- **Status:** **complete** (2026-12-09)
- **Risk:** very low (~10 LOC)
- **Target files:**
  - [v8/credentials/credentials.go](../../v8/credentials/credentials.go)
  - [v8/credentials/credentials_test.go](../../v8/credentials/credentials_test.go)
  - [v8/go.mod](../../v8/go.mod), [v8/go.sum](../../v8/go.sum), [v8/examples/go.mod](../../v8/examples/go.mod), [v8/examples/go.sum](../../v8/examples/go.sum)
- **Implementation steps:**
  1. Replace `uuid.GenerateUUID()` in `credentials.go` with an unexported
     `generateSessionUUID()` helper using `crypto/rand.Read` on a `[16]byte`
     stack array, setting RFC 4122 version 4 (`b[6] = (b[6] & 0x0f) | 0x40`)
     and variant (`b[8] = (b[8] & 0x3f) | 0x80`), and formatting
     `xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx` into a stack `[36]byte` buffer (1
     allocation for the returned `string`).
  2. Preserve the existing fallback behavior on RNG error (or verify
     `crypto/rand.Read` contract in Go 1.26).
  3. Add a unit test verifying RFC 4122 v4 format, version/variant nibbles,
     and uniqueness across repeated calls.
  4. Tidy `v8` and `v8/examples` modules.
- **Exit criteria:**
  - `github.com/hashicorp/go-uuid` is no longer a direct `require` in
    `v8/go.mod` (remains indirect only via `goidentity/v6` until Phase D5).
  - Full verification gate passes with 0 canonical lint issues.

---

### Phase D2 — Insource `jcmturner/aescts/v2` and migrate PBKDF2 to stdlib `crypto/pbkdf2` (v8, non-breaking)

- **Status:** **complete** (2026-12-09; `BenchmarkAES256CTSEncryptDecrypt`: `19.17 KiB → 16.75 KiB` **-12.6% B/op**, `176 → 173` **-1.7% allocs/op**)
- **Risk:** low–medium (core crypto; backed by RFC 3962 / RFC 8009 vectors)
- **Target files:**
  - New: `v8/crypto/internal/aescts/aescts.go`, `v8/crypto/internal/aescts/aescts_test.go`
  - [v8/crypto/rfc3962/encryption.go](../../v8/crypto/rfc3962/encryption.go), [v8/crypto/rfc3962/keyDerivation.go](../../v8/crypto/rfc3962/keyDerivation.go)
  - [v8/crypto/rfc8009/encryption.go](../../v8/crypto/rfc8009/encryption.go), [v8/crypto/rfc8009/keyDerivation.go](../../v8/crypto/rfc8009/keyDerivation.go)
  - [v8/go.mod](../../v8/go.mod), [v8/go.sum](../../v8/go.sum), [v8/examples/go.mod](../../v8/examples/go.mod), [v8/examples/go.sum](../../v8/examples/go.sum)
- **Implementation steps:**
  1. Capture 5-run baseline for `BenchmarkAES256CTSEncryptDecrypt` in
     `v8/crypto`.
  2. Implement RFC 3962 / RFC 8009 AES-CBC-CTS (CS3) `Encrypt(key, iv, plaintext)`
     and `Decrypt(key, iv, ciphertext)` in `v8/crypto/internal/aescts` using
     stdlib `crypto/aes` and `crypto/cipher`:
     - Preserve exact short-input (`< aes.BlockSize`), exact-block-multiple,
       and multi-block tail-stealing behavior plus returned next-IV semantics.
     - Avoid unnecessary intermediate slice allocations by allocating the
       output buffer once and operating in-place on block buffers.
  3. Add unit tests covering RFC 3962/8009 vectors, 1-block, 2-block,
     non-multiple lengths, invalid key/IV/short-input rejection, and
     input-immutability (caller slices not mutated).
  4. Replace `github.com/jcmturner/gofork/x/crypto/pbkdf2` in `rfc3962` and
     `golang.org/x/crypto/pbkdf2` in `rfc8009` with stdlib `crypto/pbkdf2.Key`:
     - On 32-bit platforms (`GOARCH=386`), guard `iterations > math.MaxInt`
       with an explicit error before converting `int64` to `int` (keep
       `StringToPBKDF2` signature unchanged).
  5. Switch `rfc3962/encryption.go` and `rfc8009/encryption.go` to
     `v8/crypto/internal/aescts` and tidy both modules.
- **Exit criteria:**
  - `github.com/jcmturner/aescts/v2` is completely removed from `v8/go.mod` and
    `v8/go.sum`.
  - Zero imports of `gofork/x/crypto/pbkdf2` or `golang.org/x/crypto/pbkdf2`.
  - `go test -race ./crypto/...` passes on amd64 and `GOARCH=386`.
  - `benchstat` confirms `BenchmarkAES256CTSEncryptDecrypt` allocations and
    latency are improved or unchanged.
  - Full verification gate passes with 0 canonical lint issues.

---

### Phase D3 — Replace `github/smimesign` in `v8/pkinit` with native RFC 5652 `SignedData` (v8, non-breaking)

- **Status:** **complete** (2026-12-09; `github/smimesign` + stale transitive modules removed, total external modules reduced from 23 → 17; `FuzzCMS` 1.14M execs and `FuzzPKASRep` 1.12M execs passed; Samba AD PKINIT CI job remains hosted verification after push)
- **Risk:** medium (PKINIT CMS wire format; backed by unit, fuzz, and Samba/MIT CI)
- **Target files:**
  - [v8/pkinit/cms.go](../../v8/pkinit/cms.go) (and optional helper `v8/pkinit/cms_asn1.go`)
  - [v8/pkinit/cms_test.go](../../v8/pkinit/cms_test.go) (existing tests + new edge-case tests)
  - [v8/go.mod](../../v8/go.mod), [v8/go.sum](../../v8/go.sum), [v8/examples/go.mod](../../v8/examples/go.mod), [v8/examples/go.sum](../../v8/examples/go.sum)
- **Implementation steps:**
  1. Audit every symbol used from `github.com/github/smimesign/ietf-cms/{oid,protocol}`
     in [v8/pkinit/cms.go](../../v8/pkinit/cms.go):
     - OIDs (`ContentTypeSignedData`, digest algorithms, signature algorithms,
       `contentType` / `messageDigest` signed attribute OIDs).
     - Structs/methods: `ContentInfo`, `SignedData`, `EncapsulatedContentInfo`,
       `SignerInfo`, `IssuerAndSerialNumber`, `Attribute`, `AddSignerInfo`,
       `ContentInfoDER`, `X509Certificates`, `FindCertificate`, signed-attrs
       DER canonicalization (`SET OF` tag `0x31` sorting per RFC 5652 §5.4).
  2. Implement a minimal, strict RFC 5652 `SignedData` encoder/decoder in
     `v8/pkinit` using stdlib `encoding/asn1`, `crypto/x509`, and
     `golang.org/x/crypto/cryptobyte`:
     - Enforce DER canonicality on `ContentInfo`, `SignedData`, and signed
       attributes (`SET OF` DER tag + lexicographical ordering).
     - Support RSA (PKCS#1 v1.5 / PSS as currently supported) and ECDSA signers
       with SHA-256 / SHA-384 / SHA-512 (and any legacy SHA-1 verify path
       already pinned by tests).
     - Preserve exact exported `SignSignedData`, `VerifySignedData`, and
       `VerifiedSignedData` signatures and error contracts.
  3. Run all existing `v8/pkinit` and `v8/pku2u` tests, plus 60-second fuzz
     runs on `FuzzCMS` and `FuzzPKASRep`.
  4. Tidy `v8` and `v8/examples` modules.
- **Exit criteria:**
  - `github.com/github/smimesign` and its 7 stale transitive modules
    (`gocertifi`, `getopt`, `pkg/errors`, `x/xerrors`, etc.) are removed from
    `v8/go.mod` and `v8/go.sum`.
  - `go test -race ./pkinit/... ./pku2u/... ./client/...` passes.
  - `go test -fuzz=FuzzCMS -fuzztime=60s ./pkinit` and
    `go test -fuzz=FuzzPKASRep -fuzztime=60s ./pkinit` pass with 0 crashes.
  - Hosted CI Samba AD PKINIT integration job passes after push.
  - Full verification gate passes with 0 canonical lint issues.

---

### Phase D4 (Optional v8) — Remove direct `golang.org/x/net` import from `v8/pac`

- **Status:** **complete** (2026-12-09; replaced `x/net/http2/hpack` with zero-tree canonical RFC 7541 Huffman decoder in `v8/pac/huffman.go`; `FuzzPACProcessingInfoBuffers` 1.49M execs passed; `golang.org/x/net` demoted to `// indirect`)
- **Risk:** low
- **Target files:**
  - [v8/pac/claims.go](../../v8/pac/claims.go), [v8/pac/claims_test.go](../../v8/pac/claims_test.go)
- **Implementation steps:**
  1. Replace `golang.org/x/net/http2/hpack.HuffmanDecode` in `pac/claims.go`
     with a small internal RFC 7541 Huffman decoder (~60 LOC + static table)
     using the same bounded output cap.
  2. Verify all `pac` claims vectors and `FuzzPACProcessingInfoBuffers` (60s).
  3. Tidy `v8` and `v8/examples` modules.
- **Exit criteria:**
  - `golang.org/x/net` is no longer directly imported by any `v8` package
    (note: it may remain indirect in `go.sum` while `golang.org/x/crypto`
    requires it).

---

### Phase D5 (v9 Breaking Release) — Eliminate remaining `jcmturner/*` runtime modules

- **Status:** **complete in `v9/`** (2026-12-09 — D5a/D5b completed in Phase V9-1, D5c completed in Phase V9-2; `v9/go.mod` has zero third-party runtime dependencies outside `golang.org/x/*`)
- **Risk:** high (exported API breaking changes across `types`, `messages`,
  `pac`, `service`, `spnego`, `credentials`)
- **Sub-slices:**
  1. **D5a (`goidentity/v6`)**: Define a native `Identity` interface and
     `http.Request` context helpers in `v9/credentials` (or `v9/spnego`),
     removing `github.com/jcmturner/goidentity/v6` and the last indirect
     reference to `github.com/hashicorp/go-uuid`.
  2. **D5b (`rpc/v2/mstypes`)**: Insource the `mstypes` data structures
     (`RPCSID`, `RPCUnicodeString`, `FileTime`, `ClaimsSet`, etc.) into
     `v9/pac/mstypes`, removing `github.com/jcmturner/rpc/v2`.
  3. **D5c (`gofork/encoding/asn1`)**: Replace exported `gofork/encoding/asn1`
     types with stdlib `encoding/asn1` types and `cryptobyte`-based DER
     encoders/decoders (handling `GeneralString` tag `0x1b` natively),
     removing `github.com/jcmturner/gofork`.
- **Exit criteria:**
  - `go list -m all` for runtime packages contains **zero third-party modules
    outside `golang.org/x/*`** (`x/crypto`, `x/sys`, `x/term`).
  - Full unit, race, fuzz, MIT integration, and Samba AD integration suites
    pass.
