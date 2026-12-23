# Step 0.3 — Known-Issues Register

Consolidated from frozen commit `3ccefec60fd0af105fd8d37257fc1477d52e45b1`. Items listed here must **not** be reported as new vulnerabilities; each justification is flagged for challenge during Phases 1–4.

---

## 1. `tools/tls-limbo/xfail.tsv` (22 entries: 21 `false_accept`, 1 `false_reject`)

| Direction | ID | Stated Reason | Challenge for Later Phases |
|---|---|---|---|
| `false_accept` | `rfc5280::aki::cross-signed-root-missing-aki` | AKI not required on cross-signed root (RFC 5280 §4.2.1.1) | Check whether missing AKI relaxes issuer matching in ambiguous chains |
| `false_accept` | `rfc5280::aki::intermediate-missing-aki` | AKI not required on intermediate (RFC 5280 §4.2.1.1) | Confirm path building still verifies signature & DN properly |
| `false_accept` | `rfc5280::aki::leaf-missing-aki` | AKI not required on leaf (RFC 5280 §4.2.1.1) | Confirm path building still verifies signature & DN properly |
| `false_accept` | `rfc5280::nc::invalid-dnsname-leading-period` | Leading-dot DNS name constraint accepted for Go/OpenSSL compat (RFC 5280 §4.2.1.10) | **Challenge:** verify leading-dot parsing cannot widen a constraint unexpectedly or cause off-by-one matching |
| `false_accept` | `rfc5280::root-non-critical-basic-constraints` | Non-critical BasicConstraints accepted on trust anchors (RFC 5280 §4.2.1.9 vs §6.1) | **Challenge:** verify non-critical BasicConstraints is rejected on non-anchor intermediates |
| `false_accept` | `rfc5280::san::underscore-dns` | Underscore allowed in DNS SAN labels (RFC 5280 §4.2.1.6) | Check interaction with wildcard matching (`*._foo.example`) |
| `false_accept` | `rfc5280::ski::intermediate-missing-ski` | SKI not required on intermediate (RFC 5280 §4.2.1.2) | Low risk; check against path-building ambiguity |
| `false_accept` | `rfc5280::ski::root-missing-ski` | SKI not required on trust anchor (RFC 5280 §4.2.1.2) | Low risk; check against path-building ambiguity |
| `false_accept` | `webpki::aki::root-with-aki-all-fields` | Root AKI with issuer+serial retained for legacy OS roots (CABF §7.1.2.1.3) | Low risk if only trust anchors allow it |
| `false_accept` | `webpki::cn::case-mismatch` | Subject CN ignored (not cross-checked against SAN) | Valid since CN is never used for host matching; verify CN is never read anywhere in verify path |
| `false_accept` | `webpki::cn::ipv4-hex-mismatch` | Subject CN ignored | Same as above |
| `false_accept` | `webpki::cn::ipv4-leading-zeros-mismatch` | Subject CN ignored | Same as above |
| `false_accept` | `webpki::cn::ipv6-non-rfc5952-mismatch` | Subject CN ignored | Same as above |
| `false_accept` | `webpki::cn::ipv6-uncompressed-mismatch` | Subject CN ignored | Same as above |
| `false_accept` | `webpki::cn::ipv6-uppercase-mismatch` | Subject CN ignored | Same as above |
| `false_accept` | `webpki::cn::not-in-san` | Subject CN ignored | Same as above |
| `false_accept` | `webpki::cn::punycode-not-in-san` | Subject CN ignored | Same as above |
| `false_accept` | `webpki::cn::utf8-vs-punycode-mismatch` | Subject CN ignored | Same as above |
| `false_accept` | `webpki::eku::ee-without-eku` | Absent EKU on leaf accepted (pedantic-webpki-eku) | Acceptable for RFC 5280; verify non-`serverAuth` EKUs *are* rejected |
| `false_accept` | `webpki::eku::root-has-eku` | EKU on trust anchor accepted if `serverAuth` or `anyExtendedKeyUsage` | **Challenge:** verify trust anchors with *other* EKUs only (e.g., `emailProtection`) are rejected |
| `false_accept` | `webpki::san::public-suffix-multi-label-wildcard-san` | No embedded Public Suffix List (PSL) | Real limitation: document clearly for callers; verify single-label wildcards (`*`, `*.com`) still rejected |
| `false_reject` | `pathlen::validation-ignores-pathlen-in-leaf` | Rejected with `CertError.CaAsLeaf@0` (leaf sets `cA=true`; webpki policy) | Fail-closed policy difference; no security weakening |

---

## 2. `tools/tls-limbo/skips.tsv` (9 rules, ~48 non-goal cases)

| Kind | Value | Stated Reason | Challenge |
|---|---|---|---|
| `validation_kind` | `CLIENT` | `verify_server_chain` only (no mTLS) | Confirmed non-goal |
| `feature` | `has-crl` | No CRL/OCSP revocation | Confirmed non-goal |
| `feature` | `has-mldsa` | No RFC 9881 ML-DSA | Confirmed non-goal |
| `feature` | `has-policy-constraints` | No X.509 `PolicyConstraints` | **Challenge:** confirm critical `PolicyConstraints` extension is still rejected as unrecognized critical extension |
| `feature` | `max-chain-depth` | Fixed depth limit of 8 (no per-call knob) | **Challenge:** verify cycles / self-issued intermediates cannot cause exponential backtracking within depth 8 |
| `feature` | `rfc5280-incompatible-with-webpki` | Implements webpki profile | Check individual conflicting vector assumptions |
| `field` | `missing-peer-name` | Requires DNS or IP `ServerName` | Good fail-closed default |
| `id` | `pathological::intermediate-cycle-distinct-cas-max-depth` | Sets `max_chain_depth=255`; `pkg/tls` caps at 8 | Verify no blowup at depth 8 |
| `id` | `rfc5280::ca-as-leaf` | Conflicts with `webpki::ca-as-leaf` | Fail-closed policy |

---

## 3. `tools/tls-bogo/config.json` — `XFailTests` (20 entries)

| Test | Stated Reason | Challenge |
|---|---|---|
| `DuplicateExtensionClient-TLS-TLS13` | Rejects with `unsupported_extension` instead of `decode_error` | Alert-code mismatch; confirm handshake aborts immediately |
| `DuplicateExtensionServer-TLS-TLS13` | Rejects with `illegal_parameter` instead of `decode_error` | Alert-code mismatch; confirm handshake aborts immediately |
| `GarbageCertificate-Client-TLS13` | Emits encrypted `bad_certificate` instead of `decode_error` | Alert-code mismatch; confirm alert is sent & no secret leaked |
| `TrailingMessageData-TLS13-ServerFinished-TLS` | Emits `decode_error` instead of `decrypt_error` (RFC 8446 §4.4.4) | Check exact RFC 8446 §4.4.4 requirement |
| `TrailingMessageData-TLS13-ClientFinished-TLS` | Emits `decode_error` instead of `decrypt_error` (RFC 8446 §4.4.4) | Check exact RFC 8446 §4.4.4 requirement |
| `UnencryptedEncryptedExtensions` | Emits `unexpected_message` instead of `bad_record_mac` | Confirm unencrypted post-SH handshake messages are always rejected |
| `EmptySessionID-TLS13` | Server omits dummy CCS when `ClientHello.session_id` is empty (RFC 8446 §D.4) | Check RFC 8446 §D.4 exact MUST/MAY wording |
| `SendWarningAlerts-TLS13` | Treats TLS 1.3 warning alert as fatal peer alert without reply | Acceptable fail-closed behavior; verify RFC 8446 §6 |
| `SendUserCanceledAlerts-TooMany-TLS13` | `HS_MAX_IDLE` allows 32 consecutive idle records; BoGo expects rejection after 4 | **Challenge:** assess whether 32 consecutive idle records enables low-bandwidth DoS/state stalling |
| `CheckRecordVersion-TLS13` | Ignores TLS 1.3 record version (RFC 8446 §5.1) | Check exact RFC 8446 §5.1 wording (`MUST be ignored for all purposes`) |
| `GarbageInitialRecordVersion-TLS13` | Ignores TLS 1.3 initial record version (RFC 8446 §5.1) | Check RFC 8446 §5.1 |
| `TLS13-EmptyRecords-TLS` | Rejects empty inner plaintext with `unexpected_message` (RFC 8446 §5.4) | Fail-closed; check alert code |
| `TLS13-OnlyPadding-TLS` | Rejects all-zero-padding inner plaintext with `unexpected_message` (RFC 8446 §5.4) | Fail-closed; check alert code |
| `SkipEarlyData-TLS13` | Rejects `early_data` without PSK (`server_wire.blood:366`) | Confirm RFC 8446 §4.2.10; 0-RTT is non-goal |
| `SkipEarlyData-Interleaved-TLS13` | Same (`server_wire.blood:366`) | Same |
| `SkipEarlyData-TooMuchData-TLS13` | Same (`server_wire.blood:366`) | Same |
| `SkipEarlyData-HRR-FatalAlert-TLS13` | Same (`server_wire.blood:366`) | Same |
| `SkipEarlyData-HRR-Interleaved-TLS13` | Same (`server_wire.blood:366`) | Same |
| `SkipEarlyData-HRR-TooMuchData-TLS13` | Same (`server_wire.blood:366`) | Same |
| `SkipEarlyData-SecondClientHelloEarlyData-TLS13` | Same (`server_wire.blood:366`) | Same |

---

## 4. `tools/tls-bogo/config.json` — `DisabledTests` Summary (200 entries)

Grouped by stated reason (full list remains in `upstream/tools/tls-bogo/config.json`):

| Category | Count | Notable Challenge / Coverage Gap |
|---|---:|---|
| Legacy versions (SSL3, TLS 1.0–1.2, CBC, downgrade, compression, renegotiation, no-suffix TLS 1.2 defaults) | ~130+ | Expected non-goals (TLS 1.3 only). Double-check no TLS 1.3-only test was accidentally disabled by a wildcard like `*TLS12*` or `*-Async*`. |
| Resumption, PSK, 0-RTT / `early_data`, tickets | ~26 | Expected non-goals. |
| **HRR tests forcing P-384** (`HelloRetryRequest-*`, `SecondHelloRetryRequest-TLS13`, `SecondServerHello*`, `SkipHelloRetryRequest-TLS13`, `UnknownCurve-HelloRetryRequest-TLS13`, etc.) | **13** | **Major test gap:** because BoGo triggers HRR via P-384 (unsupported group), 13 TLS 1.3 HRR conformance tests are skipped! Must cover HRR thoroughly in Phase 2 & Phase 3 (via OpenSSL / TLS-Anvil / tlsfuzzer / custom hostile-server harness using X25519 ↔ P-256). |
| Unsupported extensions/features (DTLS, QUIC, ECH, PAKE/SPAKE, DelegatedCredentials, ALPS, RawPublicKey, CertCompression, TrustAnchor, ChannelID, OCSP, SCT, Exporter, mTLS `certificate_authorities`, server_certificate_type) | ~20 | Expected non-goals. |
| Post-quantum (`*PostQuantum*`, `*MLKEM*`, `*MLDSA*`) | 3 | Expected non-goals. |
| Policy / preference / DoS-cap differences (`Ed25519DefaultDisable-*`, `Client-VerifyDefault-Ed25519-TLS13`, `TLS13-CipherPreference-Server-ChaCha20-AES`, `LargeMessage`, `UnsolicitedServerNameAck-TLS-TLS13`) | 5 | **Challenge `LargeMessage`:** confirm the 64 KiB / 8-cert cap is enforced *before* expensive parsing or allocation. |
| BoringSSL harness/infra (`*-Async*`, `*Compliance*`, `*HintMismatch*`, `*-Hints`, `Server-JDK11-NoWorkaround-*`) | 5 | Infra/vendor-specific. |

---

## 5. Capped `ctgrind` Known-Leak Suites (`tools/ctgrind/src/valgrind.blood`)

All 4 suites run only when `--include-known-leaks` is passed. Caps come directly from `KNOWN_LEAKS` in `tools/ctgrind/src/valgrind.blood:68-107`.

| Suite | Max Errors / Max Contexts | Location | Documented Root Cause | Challenge for Phase 4 |
|---|---|---|---|---|
| `tls-ec-mul` | `3 / 3` | `pkg/tls/ecdsa.blood` (`ec_scalar_accepted` inlined into `ec_p256_mul`, `ec_p256_mul_gen`, `ec_p384_mul`) | `requires` check on `1 <= d < n` without declassification hook | Verify `0` errors inside `ec_point_mul` / `ec_mod_inv_scratch` and check whether a trap skips `defer` wipes |
| `tls-ecdsa-sign` | `16 / 16` | `pkg/tls/ecdsa.blood`, `pkg/tls/sign.blood` (`SignNonce`, `ecdsa_*_sign_inner`, `sign_der_integer`) | Scalar/nonce range checks, RFC 6979 `r == 0 \|\| s == 0` retry, public DER `(r, s)` serialization | Inspect raw logs to confirm zero errors in RFC 6979 HMAC, scalar ladder, or modular inversion |
| `tls-rsa-pss` | `56 / 46` | `pkg/tls/rsa_sign.blood` (`rsa_private_validate`, `rsa_pss_sign_secret`, `rsa_crt_sign`); `mont.blood` (`mont_n0inv`); `rsa.blood` (`rsa_below`) | Load-time validation & `mont_n0inv` `requires`; sign-time `n0inv` check & Bellcore CRT fault check | **High priority:** `56 / 46` is a large cap; inspect raw Valgrind logs line-by-line to confirm no secret-dependent branches in signing/blinding |
| `tls-record-open` | `1590 / 81` | `pkg/tls/record.blood` (`HalfConn.open`); `std/crypto/{aes_gcm,chacha20_poly1305}.blood`; `std/bytes.blood`; `tls.blood` (`copy_open_output`) | Single-bit AEAD tag checks, post-auth padding-index decode/truncation, `copy_open_output` reads across all 3 suites + 1,420 B stitched ChaCha20 | **Highest priority:** huge cap (`1590 / 81`) can easily mask a newly introduced leak if another finding drops; inspect raw logs directly |

---

## 6. Documented Non-Goals (Do Not Report as New)
- TLS 1.2 and earlier; SSL 3.0; DTLS; QUIC
- Session resumption (`NewSessionTicket` parsed and discarded) and 0-RTT early data
- Client certificate authentication (mTLS)
- Revocation checking (OCSP, OCSP stapling, CRL)
- Post-quantum key exchange / signatures (`X25519MLKEM768`, ML-DSA), `X448`, `secp384r1` ECDHE negotiation
- Encrypted private key loading; `rsa_pss_pss_*` server signing
- Common-name (CN) host matching
- Linux kTLS (`std/os/ktls.blood`)
- `--dev` builds, `--opt 0`, BIR VM
- P2 (unless approved): `pkg/jwt`, `bls`, `secp256k1`, `kzg`, `merkle`, `pbkdf2`, `scrypt`, `argon2`, `blake3`
