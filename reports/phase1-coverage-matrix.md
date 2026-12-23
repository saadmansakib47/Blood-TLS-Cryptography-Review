# Phase 1 — Coverage Matrix (Requirement × File × Existing Test × Gap)

Frozen commit: `3ccefec60fd0af105fd8d37257fc1477d52e45b1`.
Ranked by **(Impact × Test Weakness)**: **R1 (Highest)** → **R3 (Standard)**.

---

## Priority R1 — Highest Risk / Weakest Existing Coverage

| ID | Requirement / Standard | Primary File(s) | Existing Test Coverage | Key Gap(s) |
|---|---|---|---|---|
| **M-01** | **Constant-time AEAD open & tag verification** (RFC 8439, SP 800-38D §5.2.2, RFC 8446 §5.2) | `std/crypto/{aes_gcm,chacha20_poly1305}.blood`, `pkg/tls/{aead,record}.blood` | Wycheproof (functional); `ctgrind` fail-closed tests *unpoisoned* `open`; poisoned `HalfConn.open` only in capped `tls-record-open` (`1590/81`); omitted from `binsec` | Huge cap masks new leaks; no `binsec` proof; stitched ChaCha20 writes spare tail before tag check (`truncate_zeroize` on fail) |
| **M-02** | **Constant-time RSA-PSS CRT signing & blinding** (RFC 8017 §8.1/§9.1) | `pkg/tls/rsa_sign.blood`, `pkg/tls/mont.blood` | Unit tests; `ctgrind` `tls-rsa-pss` capped (`56/46`, measured `44/44`); omitted from `binsec` | Large cap; no `binsec`; verify base & exponent blinding, Bellcore fault check, and wipe on every error/trap |
| **M-03** | **Constant-time ECDSA P-256/P-384 signing (RFC 6979)** | `pkg/tls/sign.blood`, `pkg/tls/{ecdsa,p256}.blood` | Unit tests; `ctgrind` `tls-ecdsa-sign` capped (`16/16`) & `tls-ec-mul` (`3/3`, frame-mismatch in Phase 0); omitted from `binsec` | Omitted from `binsec`; `ec_scalar_accepted` trap risk; verify zero secret leakage in nonce retry / `SignNonce` |
| **M-04** | **Hardware-accelerated crypto IR & dispatch** (`AES-NI`, `PCLMULQDQ`, `SHA-NI`, `AVX2`) | `compiler/llvm/crypto/{aes_gcm,sha256,sha256_avx2,sha512,probes}.blood` *(P1)* | `ctgrind` runs only whatever runner CPU exposes; `binsec` latches `__blood_cpuid_*` to `1` (software only) | Not exhaustively tested across `x86-64-v3`, hardware ISA paths, and LTO `off`/`thin`/`full` |
| **M-05** | **TLS 1.3 `HelloRetryRequest` & transcript hashing** (RFC 8446 §4.1.4, §4.4.1) | `pkg/tls/handshake/{client,server,wire,server_wire}.blood`, `pkg/tls/handshake.blood` | Unit tests; OpenSSL smoke test suggestion; **13 BoGo HRR tests disabled** (P-384 trigger) | Major protocol conformance gap; need adversarial HRR testing using X25519 ↔ P-256 (double HRR, cipher/version change, cookie, transcript hash) |
| **M-06** | **Blood-specific trap/defer/copy/ownership safety on peer input** | All P0 files, especially parsers & secret holders | Unit tests (`BLOOD_RT_SCRUB=1`); lint flags large `@derive(Copy)` structs | Traps skip `defer` (unwiped secrets + remote DoS); `server.blood:223-232` `sign_seed` copy/wipe order; no public libFuzzer harnesses |
| **M-07** | **Coverage-guided fuzzing of untrusted parsers & state machine** | `pkg/tls/{der,x509,trust,record}.blood`, `pkg/tls/x509/name.blood`, `pkg/tls/handshake/*.blood` | Deterministic PRNG test `server_fuzz_tests.blood` only; 5 libFuzzer harnesses **not public** | Zero coverage-guided fuzzing in repo for DER, X.509, PEM, handshake, or record open |
| **M-08** | **Entropy caller hygiene & failure handling** | `std/rand.blood`, `pkg/http/tls/native_tls/{provider,transport}.blood`, all callers of `TlsHandshake`/`TlsServer` | Unit tests | Need full audit of every caller for fresh 32-byte CSPRNG seed, failure handling, fork/retry reuse, and zeroization |

---

## Priority R2 — High Impact / Moderate Coverage

| ID | Requirement / Standard | Primary File(s) | Existing Test Coverage | Key Gap(s) |
|---|---|---|---|---|
| **M-09** | **TLS 1.3 handshake state machine** (skipped, repeated, reordered msgs, downgrade, alerts) (RFC 8446 §4, §6) | `pkg/tls/handshake/{client,server,wire,server_wire}.blood`, `pkg/tls/handshake.blood` | BoGo (`236` passed, `20` `xfail`, `1,037` unimplemented); unit tests | `HS_MAX_IDLE = 32` (`SendUserCanceledAlerts-TooMany-TLS13`); alert-code mismatches in `XFailTests`; no TLS-Anvil / tlsfuzzer yet |
| **M-10** | **Record layer limits, `KeyUpdate`, fragmentation, truncation** (RFC 8446 §5, §4.6.3, §6.1) | `pkg/tls/record.blood`, `pkg/tls/io/{stream,wire}.blood`, `pkg/tls/handshake/client.blood` | BoGo; `ctgrind` (`tls_record` unpoisoned open); `pkg/tls/io` loopback tests | Verify `KeyUpdate` tail-note retention edge cases, 2^23 rotation / 2^24 `SeqOverflow`, 16,384/16,385/16,640 limits, 1-byte fragmentation |
| **M-11** | **Strict DER & X.509 path validation** (RFC 5280 §4, §6) | `pkg/tls/{der,x509,trust}.blood`, `pkg/tls/x509/{name,verify}.blood` | `x509-limbo` (`9,740/9,762` passed, `22` `xfail`, `48` skipped) | Challenge `xfail.tsv`: leading-dot DNS NC, non-critical `BasicConstraints`, root EKUs, critical `PolicyConstraints` rejection, path-building complexity at depth 8 |
| **M-12** | **Hostname/SAN & wildcard matching** (RFC 6125 / RFC 9525) | `pkg/tls/x509/name.blood` | `x509-limbo`; unit tests | Underscore SANs + wildcard interaction; no PSL (documented); IPv4/IPv6 canonicalization edge cases |
| **M-13** | **Ed25519 canonicality, malleability & key validation** (RFC 8032) | `std/crypto/ed25519.blood` | Wycheproof; `ctgrind` (`ed25519`); `binsec` | Check cofactor/small-order rejection and `EdPoint`/`EdCached` `@derive(Copy)` stack copies |
| **M-14** | **X25519 low-order point & clamping** (RFC 7748) | `std/crypto/x25519.blood` | Wycheproof; `ctgrind`; `binsec` | Confirm zero-shared-secret rejection (`LowOrderPoint`) on all paths including handshake |
| **M-15** | **Key schedule, HKDF, `Finished` MAC** (RFC 8446 §7.1, §4.4.4, RFC 5869) | `pkg/tls/{hkdf,sha2,handshake}.blood`, `std/crypto/{hkdf,hmac,sha256,sha512}.blood` | Wycheproof; RFC 8448 vectors; `ctgrind`; `binsec` | Verify `KeySchedule` wipe on error/trap paths; check `info_len > 128` cold path |
| **M-16** | **RSA/ECDSA verification strictness** (RFC 8017, RFC 6979/FIPS 186-5) | `pkg/tls/{rsa,ecdsa,p256}.blood` | Wycheproof (`rsa_pss_*`, `rsa_signature_*`, `ecdsa_*`); `x509-limbo` | Check `rsa_pss_pss_*` parameter parsing, `DigestInfo` strictness, `p384` edge cases |
| **M-17** | **Server identity loading & X.509 issuance** | `pkg/tls/server_config.blood`, `pkg/tls/x509/write.blood` | Unit tests | Check PEM/DER parsing traps, `ServerIdentity.from_pem` DoS/cap enforcement, CRT validation completeness |
| **M-18** | **Side-channel verification across `LTO=thin/full` & `BINSEC/Rel`** | Whole P0/P1 crypto surface | Phase 0 ran `ctgrind` `x86-64-v3`/`off` only; `binsec` not reproduced | Need `ctgrind` for `generic`/`x86-64-v3` × `off`/`thin`/`full`, `tools/tls-audit-dump.sh` inspection, `dudect`, and `binsec` if Docker added |

---

## Priority R3 — Supporting / Platform Scope

| ID | Requirement / Standard | Primary File(s) | Existing Test Coverage | Key Gap(s) |
|---|---|---|---|---|
| **M-19** | **OS root certificate loaders & `caps: [.Fs]`** | `std/sys/{tls_roots,darwin_tls_roots,pal/win/tls_roots}.blood`, `pkg/tls/package.blood` | Limited to host OS tests | `darwin`/`win` loaders use `extern service` + `rt_slice_ptr` (unexercised on Linux); manifest grants `.Fs` |
| **M-20** | **HTTP TLS adapter (`pkg/http/tls`)** *(P1)* | `pkg/http/tls/native_tls.blood`, `pkg/http/tls/native_tls/{provider,slots,transport}.blood` | 27 unit tests | Review seed handling (`draw_seed`/`zero_seed`), slot reuse, error/alert propagation, TLS config defaults |
| **M-21** | **Non-blocking `pkg/tls/io` socket framing & lifecycle** | `pkg/tls/io/{stream,wire}.blood` | 37 loopback tests | Check partial writes, `Shutdown.Pending`, error-path buffer zeroization, truncation handling |
| **M-22** | **Differential testing vs. OpenSSL 3 / Go / rustls** | All P0 primitives, X.509, handshake | Manual OpenSSL loop in README only | No automated differential harness yet (planned Phase 3) |
| **M-23** | **Constant-time helpers & `volatile_zero` survival** | `std/crypto/{ct,secret}.blood`, `pkg/tls/ct.blood` | `ctgrind`; `binsec` (in CI) | Verify `black_box` asm barriers & `llvm.memset(..., i1 true)` survive final binary via `tools/tls-audit-dump.sh` (Phase 4) |

---

## Complete P0/P1 File Inventory Check
- **`pkg/tls/` (26 non-test files):** `types`, `bytes`, `ct`, `sha2`, `hkdf`, `aes_gcm`, `aead`, `mont`, `p256`, `ecdsa`, `rsa`, `der`, `x509`, `x509/name`, `x509/verify`, `trust`, `record`, `handshake`, `handshake/wire`, `handshake/client`, `sign`, `rsa_sign`, `server_config`, `x509/write`, `handshake/server_wire`, `handshake/server` — all mapped above.
- **`pkg/tls/io/` (2 non-test files):** `stream`, `wire` — M-10, M-21.
- **`std/crypto/` TLS-used (12 files):** `aead`, `aes`, `aes_gcm`, `chacha20_poly1305`, `ct`, `ed25519`, `hkdf`, `hmac`, `secret`, `sha256`, `sha512`, `x25519` — M-01, M-13, M-14, M-15, M-23.
- **Supporting P0:** `std/rand.blood`, `std/sys/{tls_roots,darwin_tls_roots,pal/win/tls_roots}.blood` — M-08, M-19.
- **P1:** `compiler/llvm/crypto/{aes_gcm,probes,sha256,sha256_avx2,sha512}.blood` (plus `sha1.blood`/`crc32.blood` noted as unused by TLS), `pkg/http/tls/native_tls*.blood` — M-04, M-20.
