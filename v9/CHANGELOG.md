# Changelog

## [v9.7.14] - 2026-12-20

### Lint & Performance

- **SPNEGO bootstrap complexity & allocation cleanup** (`v9/spnego`):
  - Flattened `runBootstrapIteration` in `v9/spnego/http_session.go` to resolve
    `gocognit` and `nestif` CI lint findings.
  - Reused `encodeNegotiateHeader` in `advanceBootstrapRound` for
    single-allocation `Authorization: Negotiate` header construction.

## [v9.7.13] - 2026-12-20

### Fixes

- **SPNEGO HTTP session bootstrap connection binding** (`v9/spnego`):
  - Deferred TCP connection binding in `BootstrapHTTPSession` until an
    authenticated SPNEGO token has been sent (or a non-401 response is
    received), preventing unnecessary bootstrap resets when servers such as
    `Microsoft-HTTPAPI/2.0` send `Connection: close` on the initial
    unauthenticated `401` challenge.

## [v9.7.12] - 2026-12-17

### Security, Panic Safety & Lint

- **Decrypted DER buffer zeroing on success** (`v9/messages`):
  - Cloned ASN.1-aliased byte slices and cleared decrypted plaintext DER
    buffers via `defer clear(b)` in `(*APRep).DecryptEncPart`,
    `(*KRBPriv).DecryptEncPart`, and `(*KRBCred).DecryptEncPart`.
- **NDR decoder nil & panic safety** (`v9/pac/internal/ndr`):
  - Guarded nil `*Decoder` receivers and wrapped `(*Decoder).Decode` with a
    `recover()` boundary converting reflection panics into `ndr.MalformedError`.
- **CI lint fixes** (`v9/spnego`, `v9/keytab`):
  - Extracted `resolveInitiatorExpiry` and `recordInitiatorTokenState` from
    `(*SPNEGO).InitSecContextContext` (`gocognit`).
  - Returned non-nil empty slices for nil `*Keytab` in `Principals()` and
    `ETypesForPrincipal()` (`nilaway`) and removed `err` shadowing in
    `keytab_test.go`.

## [v9.7.11] - 2026-12-17

### Panic Safety & Defensive Bounds

- **Proactive bounds & nil guards across wire and API paths** (`v9/messages`,
  `v9/client`, `v9/spnego`, `v9/keytab`, `v9/service`, `v9/gssapi`, `v9/pkinit`,
  `v9/examples`):
  - Guarded empty `NameString` slices in `authenticatorKeyUsage`,
    `(*Client).addSession`, `(*Client).spnRealm`, `followTGSReferralContext`,
    and `s4uReferralRealm`.
  - Guarded nil receivers/dependencies and empty/nil slice entries in
    `(*SPNEGO).AcquireCredContext`, `(*SPNEGO).InitSecContextContext`,
    `(*keytab.Keytab).Version`/`Principals`/`ETypesForPrincipal`/`GetEntry`,
    `verifyServiceAPREQ`, `preferredArmorPrincipal`, `gssapi.TLSServerEndPoint`,
    and `pkinit.ValidateCertificateChainContext`.
  - Replaced unchecked `ADCredentials` type assertion in `examples/example_ad.go`
    with a comma-`ok` check.
- **Graceful panic recovery in concurrency & background loops**
  (`v9/internal/singleflight`, `v9/client`, `v9/service`):
  - Converted recovered panics in `singleflight.Group.run` into returned errors
    instead of re-panicking across waiting callers.
  - Added `recover()` boundaries to `(*Client).autoRenewSession` and
    `(*service.Cache).cleanupLoop`.

## [v9.7.10] - 2026-12-17

### Performance & Logging

- **Zero-allocation discard logging & structured `slog.Attr` records**
  (`v9/client`, `v9/service`, `v9/spnego`):
  - Reused a shared stateless `discardLogger` in `(*client.Settings).Logger()`
    and `(*service.Settings).Logger()` and added
    `(*service.Settings).HasLogger()` so unconfigured logging avoids per-call
    `*slog.Logger` allocations on the HTTP/SPNEGO hot path.
  - Added `(*client.Client).LogAttrs` and `(*spnego.SPNEGO).LogAttrs` and
    migrated internal `client` and `spnego` log events to structured `slog.Attr`
    fields with request/operation context propagation while preserving `Log`.
  - Reused `encodeNegotiateHeader` in `spnegoResponseAcceptCompleted` and
    `SetSPNEGOHeaderWithOptions`.

## [v9.7.9] - 2026-12-17

### Performance & Logging

- **Cached `Ke`/`Ki` key reuse in `WrapEx`/`UnwrapEx`** (`v9/gssapi`):
  - Reused pre-derived `sendSealKe`/`sendSealKi` and `recvSealKe`/`recvSealKi`
    keys in `WrapEx`, `decryptWrapExCiphertext`, `computeWrapExMACRFC3962`, and
    `computeWrapExMACRFC8009` via `resolveWrapExKey`, and extracted
    `encryptWrapExPlaintext` to keep cognitive complexity low.
- **Consistent `log/slog` usage in examples** (`v9/examples`):
  - Migrated remaining stdlib `log` usages across `example.go`,
    `example_ad.go`, `http_client.go`, `http_server.go`, and
    `long_running_client.go` to `log/slog`.

## [v9.7.8] - 2026-12-17

### Lint & Code Quality

- **CI `golangci-lint` fixes** (`v9/credentials`, `v9/cmd`, `v9/client`,
  `v9/config`, `v9/gssapi`, `v9/internal/singleflight`):
  - Extracted `writeKCMRequest` from `(*kcmClient).callContext` to reduce
    cognitive complexity and eliminated `err` variable shadowing.
  - Invoked `stop()` before `os.Exit` in `gokinit`, `goklist`, and `gokdestroy`
    (`exitAfterDefer`).
  - Wrapped `conn.Write` in `writeAll` and crypto error returns in
    `SecurityContext.sealMessage`/`unsealMessage` (`wrapcheck`), and documented
    intentional `singleflight` passthrough, generic `Do`, and non-crypto
    `rand.Shuffle` annotations (`gosec`/`ireturn`/`wrapcheck`).

## [v9.7.7] - 2026-12-17

### Performance, Security & Fixes

- **Pre-derived sealed RFC 4121 keys** (`v9/gssapi`):
  - Pre-derived `Ke` and `Ki` keys alongside `Kc` on `gssapi.SecurityContext`
    (zeroed on `Close()`) and used them in confidential `AppendWrap`,
    `WrapSplit`, and `Unwrap`/`UnwrapSplit` to avoid per-message KDF derivation
    across both RFC 3962 and RFC 8009 AES enctypes.
- **Lazy principal index on large keytabs** (`v9/keytab`):
  - Added a lock-free `*atomic.Pointer` principal-component index to
    `keytab.Keytab` for keytabs with >= 16 entries, invalidated on mutation,
    cleared removed tail slots in `removeEntries`, and tightened `Merge`
    deduplication.
- **Kpasswd transport discovery, key zeroing & RC4 allocation** (`v9/client`,
  `v9/crypto/rfc4757`):
  - Marshaled `kadmin.Request` before calling `GetKpasswdServersContext` so UDP
    requests query `_kpasswd._udp` SRV records, and cleared temporary
    `kadmin/changepw` session and subkeys on return from `ChangePasswdContext`.
  - Used `slices.Concat` in `rfc4757.EncryptMessage` for exact-sized
    checksum+ciphertext allocation.

## [v9.7.6] - 2026-12-17

### Security & Context Control

- **`MEMORY:` ccache secret zeroing** (`v9/credentials`):
  - Zeroed cloned temporary buffers after unmarshaling in `loadMemoryCCache`,
    replaced cache bytes in `writeMemoryCCache`, and deleted cache bytes in
    `destroyMemoryCCache`.
- **Active KCM cancellation & CLI signal handling** (`v9/credentials`,
  `v9/cmd/goklist`, `v9/cmd/gokdestroy`):
  - Registered `context.AfterFunc` deadline interruption on active KCM socket
    reads/writes in `kcmClient.callContext`.
  - Wired `signal.NotifyContext` (`SIGINT`/`SIGTERM`) into `goklist` and
    `gokdestroy`, threading `context.Context` into `LoadCCacheContext` and
    `DestroyCCacheContext`.

## [v9.7.5] - 2026-12-17

### Concurrency, Security & Context Control

- **Ticket cache key isolation & bounds** (`v9/client`):
  - Cloned `SessionKey.KeyValue` and `Ticket.DecryptedEncPart.Key.KeyValue` on
    both cache insertion and lookup in `v9/client/cache.go` so concurrent
    eviction or `(*Client).Destroy()` cannot race with active callers.
  - Bounded the service ticket cache to `4096` entries and purged expired
    entries on miss in `getCachedTicketContext` when past `RenewTill`.
- **Isolated DNS SRV cache on config clone** (`v9/config`):
  - Initialized a fresh `srvCache` in `(*Config).Clone()` so cloned
    configurations do not share mutable SRV cache state with their parent.
- **Signal-aware cancellation & cleanup in `gokinit`** (`v9/cmd/gokinit`,
  `v9/credentials`):
  - Wired `signal.NotifyContext` (`SIGINT`/`SIGTERM`) in `gokinit`, threaded
    `context.Context` into `LoginWithOptionsContext`, `ChangePasswdContext`,
    `LoadCCacheContext`, and `RenewContext`, and added `defer cl.Destroy()`.
  - Checked `ctx.Err()` per entry during `DIR:` credential cache directory
    listing (`listDirCCachesContext`).

## [v9.7.4] - 2026-12-17

### Concurrency, Security & Performance

- **Bounded S4U cache & S4U2self coalescing** (`v9/client`):
  - Bounded `s4uCache` to `4096` entries with expired-entry sweeping and
    oldest-entry eviction (zeroing evicted session keys), and purged expired
    entries on lookup in `GetCachedServiceTicketForUserInfo`.
  - Coalesced concurrent `GetServiceTicketForUserContext` calls per
    `(userRealm, user, spn)` via `singleflight` and cleared the copied
    `subjectCertificate` buffer in `s4u2SelfExchange`.
- **End-to-end PKINIT context propagation & CRL coalescing** (`v9/pkinit`,
  `v9/client`):
  - Added `(*pkinit.Exchange).ProcessReplyContext` and threaded `context.Context`
    from `ASExchangeContext` through PKINIT DH/RSA reply processing into
    `ValidateKDCCertificateContext`.
  - Coalesced concurrent in-flight PKINIT CRL HTTP fetches per endpoint via
    `singleflight`.
- **GSS-API WrapEx bounds & helper deduplication** (`v9/gssapi`):
  - Bounded total sealed IOV payload size in `validateIOVBuffers` to `64 MiB`
    and reused `fillKeyUsageBytes` in `deriveChecksumKey`.

## [v9.7.3] - 2026-12-17

### Concurrency, Security & Performance

- **Sharded replay cache & middleware settings reuse** (`v9/service`,
  `v9/spnego`):
  - Sharded `service.NewReplayCache` and `service.NewReplayCacheWithLimit`
    across 32 FNV-1a buckets (for unbounded caches or limits >= 32) to reduce
    lock contention under concurrent Kerberos/SPNEGO authentication.
  - Added `(*service.Settings).CloneWithClientAddress` and pre-built the base
    `*service.Settings` once in `spnego.SPNEGOKRB5Authenticate` instead of
    rebuilding options per HTTP request.
- **PKINIT revocation context propagation & redirect hardening** (`v9/pkinit`):
  - Added `ValidateCertificateChainContext` and `ValidateKDCCertificateContext`
    and threaded `context.Context` into OCSP and CRL HTTP fetches via
    `http.NewRequestWithContext`.
  - Disabled HTTP redirects on the default revocation `http.Client`.
  - Replaced redundant `asn1.Unmarshal(cert.Raw, ...)` in
    `matchSignerCertificate` with `asn1.RawValue{FullBytes: cert.Raw}`.
- **GSS-API & keytab allocation reductions** (`v9/gssapi`, `v9/keytab`):
  - Eliminated the duplicate plaintext allocation and copy in confidential
    `(*gssapi.SecurityContext).UnwrapSplit` (clearing stripped tail bytes in
    place) and documented `cachedKeyMatches`.
  - Pre-sized the output slice in `(*keytab.Keytab).Marshal`.

## [v9.7.2] - 2026-12-17

### Concurrency, Security & Performance

- **Panic-safe `singleflight` & bounded DNS SRV cache**
  (`v9/internal/singleflight`, `v9/config`):
  - Recovered panics inside `singleflight.Group.run`, cleaned up in-flight
    state, and re-panicked on caller goroutines so waiters never hang.
  - Bounded `config.srvCache` to `256` entries with expired-entry sweeping and
    oldest-entry eviction.
- **FAST context propagation, KKDCP client reuse & zero-copy TCP framing**
  (`v9/client`):
  - Threaded `context.Context` through `newFASTState`, `fastState.activate`,
    `activateAdvertisedFAST`, and `fastArmorForRealm` (`LoginContext`,
    `ensureValidSessionContext`, `sessionTGTContext`).
  - Cached the no-redirect KKDCP `*http.Client` once in `NewSettings` while
    preserving the caller's original `*http.Client` reference.
  - Eliminated per-request TCP framing buffer copies and header heap
    allocations in `exchangeTCP`, and preserved `session.supportedEncTypes` if
    renewal PA-data parsing fails.
- **RFC 4121 `SecurityContext` key caching & hot-path allocation reduction**
  (`v9/gssapi`, `v9/spnego`):
  - Cached the resolved `etype.EType` and pre-derived the four RFC 4121
    checksum usage keys on `SecurityContext` (zeroed on `Close()`), computing
    integrity-only `Wrap`/`Unwrap`/`WrapSplit`/`GetMIC`/`VerifyMIC` HMACs
    without re-deriving keys or allocating concatenated scratch buffers.
  - Deduplicated `defaultReplayCacheMaxEntries` in `v9/spnego` and added
    single-allocation `encodeNegotiateHeader` for SPNEGO HTTP headers.
- **PKINIT KDF & crypto hardening** (`v9/pkinit`, `v9/crypto/rfc3961`,
  `v9/crypto/rfc3962`, `v9/crypto/rfc8009`):
  - Reused a single `hash.Hash` via `Reset()` and zeroed leftover tail digest
    bytes in `pkinit.counterKDF`.
  - Rejected `usage == 0` explicitly in `EncryptMessage` across RFC 3961,
    RFC 3962, and RFC 8009, and used `slices.Concat` in RFC 3962.

## [v9.7.1] - 2026-12-17

### Concurrency, Security & Performance

- **Session lifecycle & concurrency hardening** (`v9/client`):
  - Replaced `session.cancel chan bool` with idempotent `context.CancelFunc`
    invoked outside `session.mux` to eliminate deadlocks on repeated
    `destroy()`/`update()` calls.
  - Added bounded exponential backoff (`1s` to `1m`) in `autoRenewSession` to
    prevent tight KDC retry loops on renewal failure.
  - Cloned `sessionKey.KeyValue` in `tgtDetails()` and synchronized
    `(*Client).Destroy()` with `loginMux` to prevent key-zeroing races and
    post-destroy session installation.
  - Threaded `context.Context` through `getCachedTicketContext`,
    `renewTicketContext`, `autoRenewSession`, `s4uRealmTGT`, and
    `GetDelegatedCredentialContext`, and added `(*Client).RenewContext`.
- **Request coalescing & DNS SRV caching** (`v9/internal/singleflight`,
  `v9/client`, `v9/config`):
  - Added a context-aware generic `singleflight.Group[K, V]` where one caller's
    cancellation does not abort a shared flight while other callers remain.
  - Coalesced concurrent `GetServiceTicketContext`, `ensureValidSessionContext`,
    double-checked `AffirmLoginContext`, and DNS SRV lookups (with a 30s TTL
    cache in `config.Config`).
- **PBKDF2 DoS cap & `[]byte` derivation** (`v9/crypto/rfc3962`,
  `v9/crypto/rfc8009`):
  - Capped `StringToPBKDF2` at `10_000_000` iterations and switched from
    stdlib `crypto/pbkdf2` (`string`) to `golang.org/x/crypto/pbkdf2` (`[]byte`)
    so passphrases are not copied into unzeroable heap strings.
- **Replay cache hardening & cleanup** (`v9/service`, `v9/client`, `v9/config`,
  `v9/crypto`, `v9/spnego`):
  - Bounded `service.NewReplayCache` to `65536` entries by default, removed
    unused `subKey`/`seqNumber` retention, computed replay keys outside the
    mutex, and switched from `sync.RWMutex` to `sync.Mutex`.
  - Deduplicated UDP/TCP KDC fallback logic in `v9/client/network.go` and realm
    lookup in `v9/config/hosts.go`, switched KDC host shuffling to
    `math/rand/v2.Shuffle`, used `slices.Concat` for exact ciphertext+HMAC
    allocation, used `subtle.ConstantTimeCompare` for DES3 weak-key checks, and
    replaced runtime `hex.DecodeString` of fixed KRB5 token IDs with literal
    bytes.

## [v9.7.0] - 2026-12-16

### Fixes & Hardening

- **RFC 4757 UTF-16LE encoding** (`v9/crypto/rfc4757`):
  - Fixed `StringToKey` encoding for multi-byte UTF-8 passwords (including
    surrogate pairs via `utf16.EncodeRune`) so UTF-16LE code units are appended
    contiguously and the full buffer capacity is cleared via `clear(...)`.
- **Additional secret zeroing & guardrails** (`v9/client`, `v9/gssapi`,
  `v9/krberror`, `v9/config`):
  - Zeroed the temporary password slice returned by `cl.credentials.Password()`
    in `(*client.Client).Key`.
  - Zeroed `checksumInput` buffers on the non-confidential `AppendWrap` and
    `wrapSplitIntegrity` paths in `v9/gssapi`.
  - Guarded `e.Kind == nil` in `(*krberror.Error).Is` and simplified
    `randServOrder` in `v9/config/hosts.go` with `slices.Clone`.
- **Documentation** (`v9/USAGE.md`):
  - Updated `NewWithPassword`, `NewWithKeytab`, and `ChangePasswd` examples to
    match the `[]byte` password and constructor signatures.

## [v9.6.0] - 2026-12-16

### API & Security Improvements

- **`[]byte` password APIs with deterministic zeroing** (`v9/credentials`,
  `v9/client`, `v9/crypto`, `v9/keytab`, `v9/kadmin`, `v9/gssapi/sspi`,
  `v9/service`, `v9/cmd`):
  - Changed password parameters and storage from `string` to `[]byte` across
    `credentials.Credentials` (`WithPassword`, `Password`, `Clear`),
    `client.NewWithPassword`, `(*client.Client).ChangePasswd*`,
    `kadmin.ChangePasswdMsg`, `etype.KeyDeriver.StringToKey`,
    `crypto.GetKeyFromPassword*`, `rfc3961.DES3StringToKey`,
    `rfc3962`/`rfc8009` `StringToKey*`, `rfc4757.StringToKey`,
    `(*keytab.Keytab).AddEntry*`, `sspi.WithUserCredentials`, and
    `krbcli.ReadPassword`, enabling `clear(...)` on sensitive buffers.
- **Destination-buffer GSS-API message protection** (`v9/gssapi`):
  - Added `AppendMessageProtector` (`AppendWrap`, `AppendUnwrap`) and
    implemented it on `*gssapi.SecurityContext` for buffer reuse on hot paths.
- **Explicit error returns for channel bindings & PBKDF2** (`v9/gssapi`,
  `v9/crypto/rfc3962`, `v9/crypto/rfc8009`):
  - Updated `ChannelBindings.MD5Hash() ([md5.Size]byte, error)`,
    `NewAuthenticatorChecksum(...) (AuthenticatorChecksum, error)`, and
    `rfc3962`/`rfc8009` `StringToPBKDF2(...) ([]byte, error)` to return errors
    explicitly instead of silent fallbacks.
- **Sentinel errors & typed `*krberror.Error`** (`v9/krberror`, `v9/client`,
  `v9/messages`, `v9/kadmin`, `v9/spnego`):
  - Replaced `krberror.Krberror` with category sentinel errors (`ErrEncoding`,
    `ErrNetworking`, `ErrDecrypting`, `ErrEncrypting`, `ErrChecksum`,
    `ErrKRBMsg`, `ErrConfig`, `ErrKDC`), `*krberror.Error`, and
    `New`/`Newf`/`Wrap` for standard `errors.Is`/`errors.As` inspection.
- **Slice-returning KDC & kpasswd discovery** (`v9/config`, `v9/client`):
  - Changed `(*Config).GetKDCs*` and `(*Config).GetKpasswdServers*` from
    `(int, map[int]string, error)` to `([]string, error)`.

## [v9.5.9] - 2026-12-16

### Security & Allocation Improvements

- **RFC 3961 key zeroing & allocation cleanup** (`v9/crypto/rfc3961`):
  - Zeroed intermediate n-folded seed and temporary key in `DES3StringToKey`,
    and zeroed the derived PRF key in `PseudoRandom`.
  - Preallocated the 24-byte key slice in `DES3RandomToKey` and used a stack
    digest buffer in `PseudoRandom`.
- **AES-CTS IV isolation & block-swap deduplication** (`v9/crypto/internal/aescts`):
  - Returned an independent `nextIV` slice for single-block inputs so `nextIV`
    and `ciphertext` never alias.
  - Extracted `swapLastTwoBlocks` shared by `Encrypt` and `decryptAligned`.
- **HTTP session framing allocation cleanup** (`v9/spnego`):
  - Precomputed `contentType` once in `NewSessionMessageFramer` instead of
    formatting it on every `(*SessionMessageFramer).Seal` call.

## [v9.5.8] - 2026-12-16

### Security, Allocation & Concurrency Improvements

- **Crypto plaintext & signing-key zeroing** (`v9/crypto`):
  - Zeroed intermediate plaintext buffers (`confounder || message`) in
    `rfc3962.EncryptMessage`, `rfc8009.EncryptMessage`,
    `rfc4757.EncryptMessage`, and `rfc3961.DES3EncryptMessage`, and cleared
    decrypted buffers on integrity or length failures in the corresponding
    `DecryptMessage` functions.
  - Zeroed the derived signing key `ksign` in `rfc4757.Checksum`.
- **Crypto hot-path allocation reductions & lock scope** (`v9/crypto`,
  `v9/client`):
  - Replaced heap-allocated scratch slices with stack buffers in
    `rfc8009.KDF_HMAC_SHA2`, `rfc4757.Checksum`, `rfc3961.DES3EncryptData`, and
    `rfc3961.DES3DecryptData`.
  - Eliminated redundant full-buffer copy in `rfc4757.EncryptData` and
    throwaway padding slices in `common.ZeroPad` / `common.PKCS7Pad`.
  - Released `sessions.mux.RUnlock()` before `json.MarshalIndent` in
    `(*sessions).JSON()`.

## [v9.5.7] - 2026-12-16

### Security, Allocation & Code Quality Improvements

- **Key/secret zeroing & PBKDF2 error propagation** (`v9/pkinit`, `v9/crypto`,
  `v9/client`):
  - Zeroed Diffie-Hellman shared secrets (`defer clear(secret)`) in
    `pkinit.RespondASReq` and `(*pkinit.ASExchange).FinishASExchange`.
  - Zeroed intermediate PBKDF2 seeds/keys in `rfc3962.StringToKeyIter` and
    `rfc8009.StringToKeyIter`, propagated `pbkdf2.Key` errors directly in
    `rfc8009.StringToKeyIter`, and zeroed the UTF-16LE password buffer in
    `rfc4757.StringToKey`.
  - Replaced manual byte-zeroing loops in `(*client.Client).Destroy` with
    `clear(...)`.
- **Allocations, lock scope & cleanup** (`v9/crypto`, `v9/client`, `v9/config`,
  `v9/pku2u`):
  - Replaced `bytes.NewReader` + `io.Copy` in `RC4HMAC.RandomToKey` with direct
    `h.Write(b)`.
  - Released `Cache.mux.RUnlock()` before `json.MarshalIndent` in
    `(*client.Cache).JSON()`.
  - Preallocated `parseETypes` in `v9/config/krb5conf.go`, removed the
    single-use `s4uProxyTGT` wrapper in `v9/client/s4u.go`, and replaced magic
    `999999` with `maxAuthenticatorMicroseconds` in `v9/pku2u/acceptor.go`.

## [v9.5.6] - 2026-12-16

### Security, Allocation & Code Quality Improvements

- **Plaintext DER & KDF buffer zeroing** (`v9/messages`, `v9/pkinit`):
  - Zeroed marshaled plaintext DER buffers after encryption in `APRep`,
    `KRBPriv`, and `KRBCred`, and cleared decrypted DER buffers on unmarshal
    errors in `APRep`, `APReq`, `ASRep`, `TGSRep`, `KRBCred`, `KRBPriv`, and
    `Ticket`.
  - Replaced per-iteration slice allocations in `pkinit.DeriveLegacyReplyKey`
    with a single preallocated buffer cleared via `defer clear(input)`.
- **ASN.1 length encoding & slice preallocation** (`v9/internal/asn1tools`,
  `v9/client`):
  - Rewrote `asn1tools.MarshalLengthBytes` using a stack `[9]byte` buffer and
    bit-shifts, eliminating repeated prepend allocations and integer overflow
    risk.
  - Preallocated `js` in `(*sessions).JSON()` when sessions are present.
- **Deduplication & cleanup** (`v9/pkinit`, `v9/cmd`, `v9/credentials`,
  `v9/types`):
  - Removed the single-function `v9/pkinit/certpool.go` wrapper in favor of
    `policy.Intermediates.Clone()`.
  - Deduplicated `displayCacheName` into `krbcli.DisplayCacheName` across
    `gokinit` and `goklist`.
  - Extracted `readTypedDataCount` and `configDataPrefix` in `v9/credentials`,
    and fixed minor error/doc typos in `v9/types/pa_data.go` and
    `v9/credentials/ccache.go`.

## [v9.5.5] - 2026-12-16

### Security, Allocation & Code Quality Improvements

- **Secret zeroing & Basic-auth client cleanup** (`v9/pac`, `v9/kadmin`,
  `v9/service`):
  - Zeroed decrypted PAC credential plaintext in
    `(*pac.CredentialsInfo).DecryptEncPart` and plaintext password / marshaled
    change-password buffers in `kadmin.ChangePasswdMsg`.
  - Zeroed decoded Basic auth credentials in `service.parseBasicHeaderValue`,
    stopped and destroyed the temporary `client.Client` in
    `KRB5BasicAuthenticator.Authenticate`, and removed unused credential fields
    from `KRB5BasicAuthenticator`.
- **Hot-path allocation reductions & helper cleanup** (`v9/gssapi`, `v9/kadmin`):
  - Eliminated intermediate header allocations in `MICToken`, `WrapToken`,
    `(*SecurityContext).Wrap`, and `verifyIntegrityWrap` (with `defer clear`),
    streamed `ChannelBindings.MD5Hash` directly into `md5.New()`, preallocated
    `TLSServerEndPoint` / `TLSUnique` slices, and replaced trivial byte-array
    and little-endian append wrappers with constants and stdlib
    `binary.LittleEndian.AppendUint16`/`AppendUint32`.
  - Simplified `(*kadmin.Request).Marshal` to a single frame allocation with
    named protocol constants and clean `nil` error returns.
- **Deduplication & named constants** (`v9/keytab`, `v9/client`, `v9/service`,
  `v9/pac`):
  - Delegated `readInt16`/`readUint32` bounds checks to `readSlice` in
    `v9/keytab/marshal.go`, consolidated S4U referral limits onto
    `maxExchangeReferrals`, used `md5.Size` for zero channel-binding checks,
    and replaced raw `UPN_DNS_INFO` extended-header offsets with
    `upnDNSHeaderLength`-relative expressions.

## [v9.5.4] - 2026-12-16

### Refactoring & Project Structure

- **Split large multi-concern source files** (no API or import-path changes):
  - `v9/gssapi`: extracted `SplitMessageProtector` methods into `wrap_split.go`
    and `ExtendedMessageProtector` (RFC 4121 IOV AEAD) methods into `wrap_ex.go`
    from `security_context.go`; reused `activeEtype("split unwrap")` in
    `UnwrapSplit`.
  - `v9/spnego`: split `http.go` into `http_client.go` (client transport and
    header negotiation) and `http_server.go` (server authentication middleware
    and session helpers).
  - `v9/keytab`: extracted principal parsing/escaping into `principal.go` and
    binary wire marshaling/unmarshaling into `marshal.go` from `keytab.go`.
  - `v9/config`: extracted DNS canonicalization mode helpers, `(*Config).Clone`,
    and enctype policy enforcement (`EnforceAESOnly`, `EnforcePermittedEnctypes`)
    into `policy.go` from `krb5conf.go`.
- **File naming cleanup**:
  - Renamed `v9/gssapi/sspi/kerberos_{windows,other}.go` to
    `mechanism_{windows,other}.go`.
  - Renamed `v9/client/tgsexchange_coverage_test.go` to
    `tgs_exchange_coverage_test.go`.

## [v9.5.3] - 2026-12-16

### Correctness Fixes

- Cancel active TCP and UDP KDC reads promptly when the request context is
  cancelled or its deadline expires; preserve the context error for callers.

## [v9.5.2] - 2026-12-16

### Security & Performance Improvements

- **RFC 4121 `Wrap` / `Unwrap` secret zeroing & allocation reductions**
  (`v9/gssapi`):
  - Zeroed intermediate `plaintext`, `body`, and `message` buffers via
    `defer clear(...)` in `(*SecurityContext).Wrap` and `Unwrap`.
  - Eliminated wasted `wrapHeader` / `checksumWrapHeader` temporary allocations
    on the non-confidential `Wrap` path using direct `writeWrapHeader` writes,
    reused `activeEtype("unwrap")` in `Unwrap`, and replaced remaining literal
    header offsets in `parseWrapExTrailer` with named constants.
- **Windows SSPI `Wrap` / `Unwrap` deduplication & allocation cleanup**
  (`v9/gssapi/sspi`):
  - Called `EncryptMessage` directly in Windows `(*SecurityContext).Wrap`
    instead of splitting and re-concatenating `WrapSplit` output.
  - Shared `decryptStreamLocked` between `Unwrap` and `UnwrapSplit` and
    consolidated repeated nil/closed error literals into sentinel errors.
- **Realm control-character validation & error casing** (`v9/config`,
  `v9/spnego`):
  - Replaced ASCII control-character bounds in `config.NewDNSAutoDiscovery`
    with `unicode.IsControl`.
  - Normalized error string casing in `(*spnego.KerberosMechanism).AcceptSecContext`.

## [v9.5.1] - 2026-12-15

### Security & Correctness Fixes

- **Fail-closed `SecurityContext.Close()` & 64-bit replay window** (`v9/gssapi`):
  - Marked `SecurityContext` closed in `Close()` so subsequent `Wrap`, `Unwrap`,
    `WrapSplit`, `UnwrapSplit`, `WrapEx`, `UnwrapEx`, `GetMIC`, `VerifyMIC`,
    and `SessionKey` calls fail closed instead of operating on a zeroed key.
  - Switched `checkReceiveSequence` / `commitReceiveSequence` to full 64-bit
    RFC 4121 `SndSeqNum` arithmetic (eliminating 32-bit wraparound replay
    bypass) and clamped `offset >= 64` before shifting `receiveMask`.
  - Replaced heap-allocated `encryptedHeader` in `unwrapSealed` with a stack
    `[HdrLen]byte` and cleared `plaintext` on error paths.
  - Removed low-value `verifyWrapExMACRFC8009`/`verifyWrapExMACRFC3962`
    wrappers and replaced magic RFC 4121 header offsets with named constants.
- **Accurate ticket `EndTime` propagation** (`v9/client`, `v9/spnego`):
  - Added `(*client.Client).CachedTicketEndTime(spn)` and updated
    `(*spnego.SPNEGO).InitSecContextContext` to derive context `Expiry()` from
    the actual service ticket `EndTime` rather than fabricating `now + TicketLifetime`.
- **Windows SSPI `Unwrap` & stub cleanup** (`v9/gssapi/sspi`):
  - Updated Windows `(*SecurityContext).Unwrap` to decrypt `token` directly via
    `DecryptMessage` instead of slicing at `cbSecurityTrailer` and
    re-concatenating.
  - Collapsed redundant internal SSPI sub-interfaces, removed duplicate
    `NegotiateMechanism.OID()`, and embedded `KerberosMechanism` in the
    non-Windows `NegotiateMechanism` stub.
- **Config loading & realm validation** (`v9/config`):
  - Updated `LoadDefault` to fall through to subsequent `KRB5_CONFIG` entries
    only on `fs.ErrNotExist`, preserving parse/read errors on existing files.
  - Hardened `NewDNSAutoDiscovery` to reject all whitespace and ASCII control
    characters in realm names, and switched `DefaultPaths` to `strings.SplitSeq`
    with named path/env constants.

## [v9.5.0] - 2026-12-15

### Added

- **Default config loading & DNS auto-discovery** (`v9/config`):
  - Added `DefaultPaths()`, `LoadDefault(opts ...LoadOption)`, and
    `NewDNSAutoDiscovery(realm string)`.
- **Keytab-file & default-ccache client constructors** (`v9/client`):
  - Added `NewWithKeytabFile(username, realm, ktPath, cfg, settings...)` and
    `NewFromDefaultCCache(cfg, settings...)`.

## [v9.4.0] - 2026-12-15

### Added

- **RFC 4121 replay-window mode, expiry, and lifecycle** (`v9/gssapi`):
  - Added `NewSecurityContextWithOptions`, `SecurityContextOption`,
    `WithReplayDetection(replay, sequence bool)`, `WithExpiry(time.Time)`,
    `(*SecurityContext).Expiry() time.Time`, `(*SecurityContext).Close() error`,
    and sentinel errors `ErrDuplicateToken`, `ErrOldToken`, `ErrUnseqToken`,
    and `ErrGapToken`.
- **Exported client-side Kerberos 5 `ContextMechanism`** (`v9/spnego`):
  - Added `KerberosMechanism`, `NewKerberosMechanism`, and
    `NewKerberosMechanismWithContext` implementing `gssapi.ContextMechanism`
    for raw GSS-API KRB5 AP-REQ/AP-REP exchanges.
  - Propagated ticket expiry and replay-only flag detection from `SPNEGO` into
    `gssapi.SecurityContext`.

## [v9.3.0] - 2026-12-15

### Added

- **Windows SSPI Negotiate, explicit credentials, and expiry** (`v9/gssapi/sspi`):
  - Added `NewNegotiateMechanism` / `NegotiateMechanism` supporting the Windows
    SSPI Negotiate (SPNEGO) package alongside `KerberosMechanism`.
  - Added `WithUserCredentials(domain, username, password)` (zeroing password
    bytes after credential acquisition and on close) and `WithVerifyFlags(bool)`.
  - Added `(*SecurityContext).Expiry() time.Time`.

## [v9.2.0] - 2026-12-10

### Added

- **RFC 4121 Split / RRC-Rotated Wrap & Unwrap (`EC = 0`)** (`v9/gssapi`):
  - Added `SplitMessageProtector` (`WrapSplit`, `UnwrapSplit`, `WrapOverhead`)
    and implemented it on `*gssapi.SecurityContext` for all four AES enctypes
    (`17`, `18`, `19`, `20`), producing 60/64/72-byte security headers with
    `EC = 0`, `RRC = HdrLen + hmacLen`, and `len(payload) == len(message)`,
    zeroing intermediate plaintext/body buffers and leaving sequence numbers
    untouched on error.
- **First-class AES-only & permitted-enctype policy** (`v9/iana/etypeid`,
  `v9/config`, `v9/credentials`, `v9/keytab`, `v9/client`):
  - Added `etypeid.AESEnctypeIDs()`, `etypeid.AESEnctypeNames()`, and
    `etypeid.IsAES(id)`.
  - Added `(*config.Config).Clone()`, `(*config.Config).EnforceAESOnly()`,
    `(*config.Config).EnforcePermittedEnctypes(permitted)`, and
    `config.WithAESOnly()` `LoadOption`.
  - Added `(*credentials.CCache).ValidateEnctypes(permitted)` and
    `(*credentials.CCache).ValidateAESOnly()`.
  - Added non-mutating `(*keytab.Keytab).FilterEnctypes(permitted)` and
    `(*keytab.Keytab).FilterAESOnly()`.
  - Added `client.RequireAESOnly(bool)` and `client.PermittedEnctypes(...int32)`
    enforced across `NewWithPassword`, `NewWithKeytab`, `NewFromPrincipalName`,
    `NewFromPrincipalString`, and `NewFromCCache` without mutating caller-shared
    `*config.Config`.
- **Connection-bound HTTP SPNEGO session & `Transport.Context()`** (`v9/spnego`):
  - Added thread-safe `(*Transport).Context() gssapi.Context`.
  - Updated `NewClientWithOptions` to shallow-copy caller `*http.Client` so
    `Jar` and `CheckRedirect` are not mutated in place.
  - Added `HTTPSession`, `BootstrapHTTPSession`, `BootstrapKerberosHTTPSession`,
    and options (`WithMaxBootstrapExchanges`, `WithMaxBootstrapBodyBytes`,
    `WithRequireMutualAuth`, `WithKerberosOptions`) with `httptrace.GotConn`
    connection tracking, mid-handshake reset/retry within budget, fail-closed
    `ErrConnectionChanged` post-bootstrap, and `ErrMutualAuthRequired`
    enforcement.
- **`application/HTTP-SPNEGO-session-encrypted` (`multipart/encrypted`) framing**
  (`v9/spnego`):
  - Added `SessionEncryptedProtocol`, `SessionMessageFramer`,
    `NewSessionMessageFramer`, `SealHTTPMessage`, and `OpenHTTPMessage` over
    `gssapi.SplitMessageProtector` with strict MIME, boundary, size,
    `OriginalContent`, and pre-unwrap length validation.
- **Windows SSPI Kerberos mechanism (`v9/gssapi/sspi`)**:
  - Added `gssapi/sspi` (`NewKerberosMechanism`, `WithFlags`, `DefaultFlags`,
    `ErrUnsupportedPlatform`) backed by `github.com/alexbrainman/sspi/kerberos`
    on Windows (and returning `ErrUnsupportedPlatform` on non-Windows),
    implementing `gssapi.ContextMechanism`, `gssapi.Context`,
    `gssapi.SplitMessageProtector`, and `io.Closer`.
- **Local CCache identity & TGT validity inspection** (`v9/credentials`):
  - Added `CCacheInspection`, `InspectCCache`, `(*CCache).Inspect`, sentinel
    errors (`ErrNoValidTGT`, `ErrCCachePrincipalMismatch`,
    `ErrCCacheRealmMismatch`), and `InspectOption` helpers (`InspectWithUsername`,
    `InspectWithRealm`, `InspectWithPermittedEnctypes`, `InspectWithAESOnly`,
    `InspectWithClockSkew`, `InspectWithNow`, `InspectRequireValidTGT`).

## [v9.1.3] - 2026-12-10

### Added

- **MIT Kerberos-style `dns_canonicalize_hostname = fallback` & bounded CNAME SPN fallback**
  (`v9/config`, `v9/client`, `v9/spnego`):
  - Added `config.DNSCanonicalizeMode` (`DNSCanonicalizeFalse`,
    `DNSCanonicalizeTrue`, `DNSCanonicalizeFallback`),
    `config.ParseDNSCanonicalizeMode`,
    `LibDefaults.DNSCanonicalizeHostnameMode()`, and
    `(*LibDefaults).SetDNSCanonicalizeHostnameMode(mode)` while preserving
    `LibDefaults.DNSCanonicalizeHostname` boolean compatibility.
  - Updated `[libdefaults]` parsing for `dns_canonicalize_hostname` to accept
    `"fallback"` (case-insensitive) in addition to boolean values, with
    `fallback` as the default effective mode.
  - Added `client.CNAMEResolver` and `client.WithCNAMEResolver` option for
    injectable DNS CNAME resolution (defaulting to `net.DefaultResolver`).
  - Implemented bounded iterative CNAME SPN fallback (max 5 hops, cycle
    detection, hostname/label/IP validation, context cancellation, and
    per-attempt timeout bounding) in `(*Client).GetServiceTicketContext` when
    a host-based 2-component SPN fails with `KDC_ERR_S_PRINCIPAL_UNKNOWN` (7).
  - Added `(*SPNEGO).AcquireCredContext` and `(*SPNEGO).InitSecContextContext`
    so HTTP SPNEGO propagates `r.Context()` and only eagerly canonicalizes HTTP
    SPNs when `dns_canonicalize_hostname = true`.

## [v9.1.2] - 2026-12-10

### Fixed

- **Full 32-bit `UInt32` GSSAPI sequence number acceptance**
  (`v9/spnego/spnego.go`):
  - Updated `sequenceNumberUint64` to accept the full RFC 4120 §5.2.4 `UInt32`
    range (`0 .. math.MaxUint32` / `0xffffffff`) instead of rejecting peer
    sequence numbers above `0x3fffffff`. Previously, Windows AD acceptors
    returning sequence numbers in `0x40000000 .. 0xffffffff` caused ~75% of
    real Windows DCE-RPC / SPNEGO handshakes to fail with
    `invalid GSSAPI sequence number`.
  - Kept `randomSequenceNumber` generating non-negative 30-bit values
    (`maxGeneratedSequence = 0x3fffffff`) for locally generated sequence
    numbers.
- **CI lint compliance** (`v9/gssapi/security_context.go`,
  `v9/gssapi/wrap_ex_test.go`, `v9/spnego/spnego.go`):
  - Resolved `gochecknoglobals`, `gocognit`, `govet` (`shadow`), and `gosec`
    (`G115`) findings reported by the GitHub Actions Lint workflow.

## [v9.1.1] - 2026-12-09

### Security & Performance Improvements

- **RFC 4121 `WrapEx` / `UnwrapEx` secret hygiene & allocation reductions**
  (`v9/gssapi/security_context.go`):
  - Zeroed `cipherPlaintext` in `WrapEx` and decrypted `plaintext` in `UnwrapEx`
    via `defer clear(...)`, ensuring plaintext and confounders are wiped even on
    MAC or header verification failure.
  - Added defensive length checks on `ciphertext` and decrypted `plaintext`
    before slicing.
  - Made `rotateLeft` zero-alloc in-place using three `slices.Reverse` passes.
  - Eliminated the duplicate full-payload buffer copy and rotation in `UnwrapEx`
    by partitioning the detached trailer directly into
    `encTail || receivedTag || encConfounder` and assembling `ciphertext` once.
  - Removed per-call small heap allocations (`ecFiller`, zero IV, wire/encrypted
    headers, key-usage slices, MAC digest buffer, and `expectedHeader`) using
    package-level arrays, stack arrays, and direct buffer writes.
  - Split `computeWrapExMAC` into `computeWrapExMACRFC3962` and
    `computeWrapExMACRFC8009` and typed `writeIOVBuffersToMAC` with `io.Writer`.

### Fixed

- **DCE-style SPNEGO continuation validation** (`v9/spnego/spnego.go`):
  - Explicitly rejected non-response `*SPNEGOToken` inputs in
    `continueDCEInitiator` with `StatusDefectiveToken`.
  - Added operation context (`"create DCE final AP_REP: %w"`) when wrapping
    `messages.NewAPRep` errors in `dceFinalReply`.

## [v9.1.0] - 2026-12-09

### Added

- **RFC 4121 AEAD / IOV `WrapEx` and `UnwrapEx`** (`v9/gssapi/mechanism.go`,
  `v9/gssapi/security_context.go`):
  - Added `IOVBufferType` (`IOVBufferSignOnly`, `IOVBufferData`), `IOVBuffer`,
    and the `ExtendedMessageProtector` interface.
  - Implemented `(*SecurityContext).WrapEx` and `(*SecurityContext).UnwrapEx`
    for MS-RPCE `AuthLevelPktPrivacy` / DCE-style framing across all four AES
    enctypes (`AES128_CTS_HMAC_SHA1_96`, `AES256_CTS_HMAC_SHA1_96`,
    `AES128_CTS_HMAC_SHA256_128`, `AES256_CTS_HMAC_SHA384_192`), encrypting
    sealed buffers in-place while authenticating ordered associated data and
    emitting a detached RFC 4121 Wrap trailer rotated with `EC = 16` and
    `RRC = 16 + hmacLen` (with `UnwrapEx` accepting both DCE-style and strict
    RFC 4121 rotation counts).
- **Trailer size helpers** (`v9/gssapi/security_context.go`):
  - Added `(*SecurityContext).MICSize() int` and
    `(*SecurityContext).WrapExSize() int` (also exposed on
    `ExtendedMessageProtector`) so callers such as DCE/RPC can compute
    `AuthLength` and `FragLength` before signing or sealing.
- **Dedicated `SessionKey()` accessor** (`v9/gssapi/mechanism.go`,
  `v9/gssapi/security_context.go`, `v9/spnego/spnego.go`):
  - Added `SessionKeyProvider`, `(*SecurityContext).SessionKey() (types.EncryptionKey, bool)`,
    and `(*SPNEGO).SessionKey() (types.EncryptionKey, bool)` returning a
    defensive copy of the negotiated context key.
- **`gssapi.ContextFlagIdentify`** (`v9/gssapi/context_flags.go`):
  - Exported `ContextFlagIdentify = 0x2000` (`GSS_C_IDENTIFY_FLAG` per MS-KILE).
- **SPNEGO-framed DCE-style option** (`v9/spnego/krb5_token.go`,
  `v9/spnego/spnego.go`):
  - Added `KRB5TokenAPREQOptions.SPNEGOFramedDCE` so `ContextFlagDCEStyle` can
    negotiate over SPNEGO `NegTokenInit`/`NegTokenResp` framing (as used by
    MS-RPCE `AuthTypeGSSNegotiate`) instead of forcing raw `KRB5Token` framing.

### Fixed

- **DCE-style 3-leg Kerberos handshake interop** (`v9/spnego/spnego.go`):
  - Added `s.replyKey` → `s.ticketKey` fallback in `continueDCEInitiator` when
    verifying the leg-2 `AP-REP` (matching `verifyInitiatorAPRep`).
  - Encrypted the leg-3 `AP-REP` in `dceFinalReply` with the verified
    reply/ticket key rather than the acceptor subkey, echoing the peer's
    `CTime`/`Cusec` and acceptor `SequenceNumber` with no subkey, and updated
    `continueDCEAcceptor` to verify leg-3 with `s.replyKey` → `s.ticketKey`
    fallback for MS-KILE / Windows DCE-RPC interoperability.

## [v9.0.2] - 2026-12-09

### Fixed

- Implemented exclusive whole-file locking on Windows in `keytab.AppendToFile`
  (`v8/keytab/file_windows.go` and `v9/keytab/file_windows.go`) using
  `windows.LockFileEx` (`LOCKFILE_EXCLUSIVE_LOCK`) and `windows.UnlockFileEx`
  from `golang.org/x/sys/windows`. Previously, `lockFile` and `unlockFile` were
  no-ops on Windows, allowing concurrent `AppendToFile` calls to race when
  inspecting file size and writing the keytab header or entries, corrupting the
  keytab and failing `TestAppendToFileCreatesHeaderAndAppendsConcurrently` on
  `windows-latest`.

## [v9.0.1] - 2026-12-09

### Fixed

- Fixed GitHub Actions CI workflow failures across `v7`, `v8`, and `v9`:
  - Added an Ubuntu archive APT sources fallback before installing `krb5-user`
    in the `v7` and `v8` integration jobs to handle `ubuntu-26.04` runner
    images (`20261207.23.1`) missing default Ubuntu APT mirrors.
  - Switched the `v8` and `v9` macOS unit-test matrix jobs from `macos-latest`
    (`macos-26-arm64`) to `macos-26-intel` to avoid macOS arm64 runner capacity
    acquisition timeouts while preserving macOS 26 test coverage.
  - Moved the `v8` `Check iOS package graph` job (`GOOS=ios GOARCH=arm64
    CGO_ENABLED=1 go list -deps ./...`) from `macos-latest` to `ubuntu-26.04`.

## [v9.0.0] - 2026-12-09

### Breaking Changes

See [MIGRATION.md](MIGRATION.md) for full upgrade instructions from `v8`.

- **Zero third-party runtime dependencies outside `golang.org/x/*`:**
  - Removed `github.com/jcmturner/gofork/encoding/asn1`; migrated all exported
    ASN.1 types to Go's standard `encoding/asn1` and hot-path Kerberos wire
    codecs to `golang.org/x/crypto/cryptobyte` (`BenchmarkAPReqUnmarshal`:
    -92.0% `ns/op`, -96.7% `B/op`, -94.5% `allocs/op`).
  - Replaced `github.com/jcmturner/goidentity/v6` (and indirect
    `hashicorp/go-uuid`) with native `credentials.Identity` and context helpers.
  - Replaced `github.com/jcmturner/rpc/v2/mstypes` with native `pac/mstypes`.
- **Package & filename normalization:**
  - Lowercased `iana/asnapptag` and `iana/etypeid`; internalized `internal/test`,
    `internal/asn1tools`, and `crypto/internal/common`; normalized all `.go`
    filenames to lowercase `snake_case.go`.
- **Security, secret hygiene, and lifecycle hardening:**
  - `keytab.Entry.String()` redacts raw keys as `[REDACTED]` by default
    (explicit hex via `FormatWithKeys()`); added `Clear()` zeroing helpers on
    `types.EncryptionKey`, `keytab.Keytab`, `credentials.Credentials`, and
    automatic key zeroing on `(*client.Client).Destroy()`.
  - Replaced mutable exported lookup tables/OIDs/GUIDs in `iana/etypeid`,
    `negoex`, and `pkinit` with read-only accessor functions.
  - Replaced global `service.GetReplayCache` singleton with pluggable
    `service.ReplayStore`, `Close()`-able `service.NewReplayCache`, and bounded
    `service.NewReplayCacheWithLimit`.
  - Encapsulated `Client.Credentials()` / `Client.Config()` and made
    `client.NewWithPassword`, `NewWithKeytab`, and `NewFromPrincipalName`
    validate inputs and return `(*Client, error)`.
  - Added `service.TicketKeyProvider` and `(*messages.APReq).VerifyWithKey` for
    user-to-user acceptor decryption.
  - Replaced deprecated `x509.ParseCRL` in `pkinit` with
    `x509.ParseRevocationList` + `CheckSignatureFrom` (RFC 5280 `KeyUsageCRLSign`).
- **Modern Go idioms, `context.Context`, and `spnego.Transport`:**
  - Adopted `*slog.Logger` (defaulting to `slog.DiscardHandler`) in `client`
    and `service` options; removed logger parameters from pure decoders
    (`messages`, `pac`).
  - Added named `client.Option` and `service.Option` functional option types.
  - Separated non-fatal `config.Warning` values from fatal parse errors
    (`config.Parse`, `ParseReader`, `ParseScanner`, `LoadWithWarnings`,
    `(*Config).Warnings()`).
  - Threaded `context.Context` through KDC/KKDCP/kpasswd/DNS/S4U/delegation
    operations and credential cache/KCM I/O, plus `WithDialer`,
    `WithHTTPClient`, and `WithAttemptTimeout` client options.
  - Removed stored `context.Context` fields from `spnego` structs, added typed
    `spnego.AcceptResult`, and added composable `spnego.Transport`
    (`http.RoundTripper`).
  - Decomposed `crypto/etype.EType` into focused capability interfaces and
    added `AppendMarshal` on `messages.APReq`, `messages.Ticket`,
    `credentials.CCache`, `gssapi.WrapToken`, and `gssapi.MICToken`.
  - Fixed fail-open edge case in `crypto/internal/common.VerifyChecksum` when
    key derivation fails with an empty checksum, and normalized remaining legacy
    error strings.
  - Fixed legacy crypto function typos: `rfc8009.GetIntegityHash` →
    `GetIntegrityHash`, `rfc8009.S2KparamsToItertions` →
    `S2KparamsToIterations`, and `rfc3962.S2KparamsToItertions` →
    `S2KparamsToIterations`.

### Security & Performance Improvements

- **DoS & memory safety hardening:**
  - Bounded `spnego.SPNEGOKRB5Authenticate` default replay cache (65,536
    entries) and `spnego.SPNEGOContextAuthenticate` concurrent exchanges (4,096
    entries), both backed by $O(1)$ FIFO expiration/eviction queues.
  - Enforced regular-file checks and a 16 MiB size cap on keytab, FILE ccache,
    and NDR stream reads (`internal/fileio.ReadRegularFile`, `ReadLimited`).
  - Validated `http`/`https` schemes on PKINIT OCSP/CRL endpoints before issuing
    HTTP requests.
  - Enforced Encrypt-then-MAC verification order in `rfc8009.DecryptMessage`.
  - Used `subtle.ConstantTimeCompare` for PKINIT `paChecksum` verification and
    keytab key deduplication; zeroed derived per-usage keys (`defer clear`) across
    `rfc3961`, `rfc3962`, `rfc4757`, `rfc8009`, `crypto/internal/common`, and
    evicted replay-cache subkeys.
- **CPU & heap-allocation reductions:**
  - `BenchmarkAPReqUnmarshal`: `11,372 → 914 ns/op` (**-92.0%**),
    `1,929 → 64 B/op` (**-96.7%**), `73 → 4 allocs/op` (**-94.5%**).
  - `BenchmarkAES256CTSEncryptDecrypt` (byte-level `rfc3961.Nfold`, zero-copy
    `common.GetHash`, single-block `aescts.Encrypt`, single-cipher AES
    `DeriveRandom`): `67,315 → 26,424 ns/op` (**-60.7%**),
    `17,152 → 8,101 B/op` (**-52.8%**), `173 → 45 allocs/op` (**-74.0%**).
  - `BenchmarkKeytabUnmarshal` (direct `readSizedString` and header-reserved
    marshaling): `10,408 → 6,491 ns/op` (**-37.6%**),
    `5,088 → 4,704 B/op` (**-7.5%**), `77 → 53 allocs/op` (**-31.2%**).
  - `BenchmarkConfigNewFromString` (`scanner.Bytes()` comment skipping and
    `strings.Cut`): `37,759 → 31,263 ns/op` (**-17.2%**),
    `13,600 → 11,984 B/op` (**-11.9%**), `145 → 113 allocs/op` (**-22.1%**).
  - Pooled 64 KiB UDP KDC receive buffers (`sync.Pool`) with right-sized reply
    copies, guarded disabled `slog` formatting, replaced reflection-based
    `replayCacheKeys` with a length-prefixed builder (`335 ns/op`, 2 allocs/op),
    and replaced per-call `fmt.Sprintf` ASN.1 tag params with compile-time
    constants.

## [v8.6.3] - 2026-12-09

### Changed

- Reduced `v8` direct dependencies from 12 to 8 and total external modules from
  23 to 17 with zero public API breakage:
  - Replaced archived `github.com/github/smimesign` (and 7 stale transitive
    modules) in `pkinit` with a native RFC 5652 `SignedData` encoder/decoder
    using stdlib `encoding/asn1` and `crypto/x509`.
  - Insourced `github.com/jcmturner/aescts/v2` into `crypto/internal/aescts`
    (-12.6% `B/op` on `BenchmarkAES256CTSEncryptDecrypt`) and migrated
    `rfc3962`/`rfc8009` PBKDF2 derivation to stdlib `crypto/pbkdf2`.
  - Replaced direct `github.com/hashicorp/go-uuid` in `credentials` with a
    stack-buffered stdlib `crypto/rand` RFC 4122 v4 UUID helper.
  - Replaced direct `golang.org/x/net/http2/hpack` in `pac` with a zero-tree
    canonical RFC 7541 Huffman decoder.
- Reduced heap allocations and latency across `spnego` (single-pass
  `cryptobyte` decoder: -83.7% to -90.5% `allocs/op`, -82.3% to -85.2%
  `ns/op`), `credentials` (eliminated scalar `binary.Write`/`Read` boxing and
  preallocated `NameString`: -46.1% to -59.1% `allocs/op`), `pac/internal/ndr`
  (inline conformant-count buffer: -22.0% to -26.7% `allocs/op`), `config`
  (removed per-call `regexp.MustCompile`), and `messages`.

### Fixed

- Fixed Windows SID RID extraction in `credentials` UID token expansion and
  POSIX-rooted path validation on Windows.
- Synced `v8/examples/go.mod` and `v8/examples/go.sum` and resolved all
  canonical `golangci-lint` + NilAway findings.

## [v8.6.2] - 2026-12-09

### Added

- Credential cache backend support for `MEMORY:`, `DIR:`, `KCM:`, and
  `KEYRING:` in `credentials` alongside `FILE:`, dispatched through
  `LoadCCache`, `(*CCache).WriteFile`, `DestroyCCache`, `ListCCaches`,
  `ParseCCacheName`, `DefaultCCacheName`, `ResolveDefaultCCache`, and
  `gokdestroy`.
- `MEMORY:` process-scoped in-memory cache registry with snapshot isolation.
- `DIR:` MIT-compatible collection (`DIR:/path`) and subsidiary
  (`DIR::/path/tkt*`) cache support with atomic `0600` writes, bounded
  `primary` file reads, traversal protection, and `SwitchDirPrimary`.
- `KCM:` MIT/Heimdal/SSSD Unix domain socket client (`KRB5_KCM_SOCKET` and
  standard socket paths) using scatter-gather `writev` framing, bounded
  request/reply sizes, KDC offset support, and `KCMError` wrapping
  `fs.ErrNotExist` for not-found status codes.
- `KEYRING:` Linux kernel keyring backend via `golang.org/x/sys/unix`
  (`thread`, `process`, `session`, `user`, `persistent:<uid>`, and `legacy`
  anchors; `big_key` fallback for credentials exceeding 32767 bytes).

### Changed

- `DefaultCCacheResolution` now exposes `Name` and `Residual` alongside
  `Source`, `Scheme`, `Path`, and `ConfigPath`.
- `DefaultCCacheName` returns canonical `SCHEME:residual` names for
  non-`FILE` backends while preserving bare filesystem paths for `FILE:`.

## [v8.6.1] - 2026-12-09

### Added

- `config.LoadWithOptions` with bounded, cycle-safe MIT-compatible `include`
  and `includedir` resolution (`WithDisableIncludes`, `WithMaxFileSize`,
  `WithMaxTotalSize`, `WithMaxIncludeDepth`, `WithMaxIncludedFiles`),
  non-blocking regular-file reads, and fail-closed `module` handling.
- `LibDefaults.DefaultCCacheNameExplicit()` and `Config.HasUnresolvedDirectives()`
  / `Config.UnresolvedDirectives()` so callers can distinguish explicit
  `default_ccache_name` settings from built-in defaults and detect unresolved
  directives when parsing from readers.
- `credentials.ResolveDefaultCCache` and `credentials.ValidateCCacheFilePath`
  providing MIT-precedence default FILE ccache resolution with source/scheme
  diagnostics and classified, non-leaking errors (`UnsupportedCCacheSchemeError`,
  `InvalidCCachePathError`, `UnexpandableCCacheTokenError`,
  `ConfigResolutionError`, and associated sentinel errors).

### Changed

- Updated the built-in default credential cache template in `config` and
  `credentials` from `FILE:/tmp/krb5cc_%{uid}` to `FILE:/tmp/krb5cc_%{euid}`
  to match MIT `libkrb5` `DEFCCNAME` on Linux/Unix.
- Reduced memory allocations across PAC/NDR and credential cache decoders.

### Fixed

- Fail closed in `credentials.ResolveCCacheName` / `DefaultCCacheName` when
  `%{username}`, `%{uid}`, `%{euid}`, `%{TEMP}`, or unknown `%{...}` tokens
  cannot be expanded, and reject NUL bytes, relative paths, and non-clean
  FILE cache paths.
- Preserve fail-closed semantics for explicit vs. unset `KRB5_CONFIG` and
  unreadable, malformed, or directive-bearing `krb5.conf` files without
  opening or creating the resolved cache file.

## [v8.6.0] - 2026-11-21

### Upgrade notes

- The minimum Go version remains **1.26.0**. The module path is
  `github.com/otuschhoff/gokrb5/v8`.
- The built-in client enctype lists now contain only AES. If your deployment
  still needs RC4 or Triple-DES, explicitly list the required enctypes and set
  `allow_weak_crypto = true` in `[libdefaults]`. The flag alone does not add
  them. The exported `config.WeakETypeList` constant retains its v8.5.4 value.
- The legacy SPNEGO HTTP client requires `http.Request.GetBody` when it needs
  to replay a nonempty body during authentication. The authentication exchange
  is limited to ten round trips, with a separate redirect budget per request.

### Added

- `client.KDCTimeOffset` sets an initial client offset for KDC clock skew.
- New GSS interfaces describe token-based contexts, message protection, and
  NEGOEX key export. NEGOEX exports `ErrInvalidConversationState`.
- CI v3]: https://github.com/otuschhoff/gokrb5/compare/v8.6.2...v8.6.3
[v8.6.2]: https://github.com/otuschhoff/gokrb5/compare/v8.6.1...v8.6.2
[v8.6.erifies certificate-only PKINIT against a pinned Samba AD fixture with
  MIT 2]: https://github.com/otuschhoff/gokrb5/compare/v8.6.1...v8.6.2
[v8.6.Kerberos. The test requires an RFC 8636 KDF and has verified SHA-256;
  it does not cover native Windows AD or Samba with Heimdal.

### Changed

- KDC and password-change SRV discovery uses Go's standard resolver instead
  of `dnsutils/v2`. Gorilla session support remains in the checkout examples,
  outside the v8 library module.
- Selected DER encoders, including RFC 8636 KDF principal encoding, now use
  the standard library. `gofork` remains for public types, legacy decoding,
  and other compatibility requirements.
- More crypto, protocol, and I/O errors preserve their causes for
  `errors.Is` and `errors.As`, including failures during cleanup.

### Fixed

- Receive UDP KDC replies larger than 4 KiB without silently truncating them.
- Close intermediate HTTP negotiation responses without taking ownership of
  the final response body. Reopen replayable bodies when following redirects.
- Make replay-cache checks and updates atomic and distinguish exact client
  principals, realms, and services.
- Bound PAC/NDR multidimensional array handling and return errors for invalid
  decode targets rather than panicking in reflection.
- Return errors when exporting an incompletely initialized client or
  importing a nil credential cache.

For earlier changes, see the [changelog at v8.5.4].

[v8.6.1]: https://github.com/otuschhoff/gokrb5/compare/v8.6.0...v8.6.1
[v8.6.0]: https://github.com/otuschhoff/gokrb5/compare/v8.5.4...v8.6.0
[changelog at v8.5.4]: https://github.com/otuschhoff/gokrb5/blob/v8.5.4/v8/CHANGELOG.md
