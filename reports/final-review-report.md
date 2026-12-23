# Security Review Report: Blood TLS 1.3, X.509, and Cryptography

**Target:** `anomalyco/blood` (MIT)  
**Frozen Commit:** `3ccefec60fd0af105fd8d37257fc1477d52e45b1` (`2026-12-23 12:31:41 -0400`)  
**Upstream `HEAD` Comparison:** `cc880bc95b8085fd8150a29a127cb0514c46080f` (`45` commits ahead; `0` lines changed in `pkg/tls/`, `std/crypto/`, `std/rand.blood`, or `pkg/http/tls/`)  
**Review Type:** Independent, AI-assisted security review (not a certified formal audit)  
**Status:** Complete for tested scope  

> **Notice:** This report documents an independent, AI-assisted security review conducted with human phase-gate oversight. It does not constitute a formal security certification, and the reviewed implementation is not represented as audited, secure, or verified. Findings and conclusions apply strictly to the frozen commit and the specific methods executed below.

---

## 1. Executive Summary

This review evaluated Blood's pure-Blood TLS 1.3, X.509 path validation, and core cryptographic primitives (`pkg/tls`, `pkg/tls/io`, TLS-used `std/crypto`, `std/rand`, and selected P1 components) using baseline suite reproduction, manual source inspection, live differential interoperability testing against OpenSSL `3.5.5` and Go `1.26.8`, dynamic Valgrind `ctgrind` raw-log auditing, LLVM IR/disassembly inspection, and relational symbolic execution (`BINSEC/Rel`) over targeted P0 TLS paths.

**Key outcomes:**
- **No `CONFIRMED` Critical, High, or Medium vulnerabilities** were identified within the reviewed scope.
- **3 `PLAUSIBLE` Informational / Defense-in-Depth observations** (`N-01`, `N-02`, `N-03`) were documented; all three remain present at upstream `HEAD` (`cc880bc9`) and require no embargoed advisory.
- **6 baseline known-issue challenges** (`xfail.tsv`, `skips.tsv`, and stitched AEAD handling) were traced in source and **`REJECTED`** as security bypasses.
- **Differential HRR gap addressed:** Although 13 BoringSSL BoGo `HelloRetryRequest` tests were disabled due to P-384 triggering, live `P-384 -> P-256` and `P-384 -> X25519` HRR handshakes passed against both OpenSSL `3.5.5` (`15/15`) and Go `1.26.8` (`9/9`).
- **Targeted P0 `BINSEC/Rel` verification:** `20` P0 TLS targets returned `secure` and `29` negative controls returned `insecure` (`49/49` passed in `--network none` Docker).

---

## 2. Environment & Toolchain

| Component | Version / Details |
|---|---|
| Host / Runtime | WSL2 Ubuntu `26.04.1 LTS` (`x86_64`, kernel `6.18.40.1-microsoft-standard-WSL2`) |
| CPU | AMD Ryzen 5 5600 (12 vCPUs; `aes`, `vaes`, `pclmulqdq`, `vpclmulqdq`, `sha_ni`, `avx2`, `bmi1`, `bmi2`, `adx`, `rdrand`, `rdseed`) |
| Blood Compiler (Seed) | `blood 0.0.19 (#5e13f0cd, store vintage #c0ae8ad1)` (SHA-256 verified) |
| Clang / LLD / LLVM | `21.1.8` |
| Valgrind | `3.26.0` |
| Docker | `29.1.3` |
| BINSEC/Rel | `binsec/binsec@sha256:09b9e4387d108777ded752dbb6ba3887dff2126656563c03db8c464e55bcd819` (`dfe4739`, `bitwuzla:native`) |
| OpenSSL / Go / Python | `OpenSSL 3.5.5`, `go1.26.8`, `Python 3.14.4` |
| Binutils / JSON | `GNU objdump 2.46`, `jq 1.8.1` |

---

## 3. Scope & Assessment Coverage

### In-Scope Components Exercised
- **P0:** `pkg/tls` (26 non-test files), `pkg/tls/io` (2 non-test files), TLS-used `std/crypto` modules (12 files), `std/rand.blood`.
- **P1:** `pkg/http/tls` (seed handling and adapter callers); IR/disassembly verification of emitted cryptographic code via `tools/tls-audit-dump.sh`.
- **Upstream `HEAD` drift check:** Read-only diff from `3ccefec6` to `cc880bc9` showed `0` lines changed in `pkg/tls/`, `std/crypto/`, `std/rand.blood`, and `pkg/http/tls/`; `compiler/llvm/crypto/` had 6 changed lines across `crc32.blood` and `sha256.blood`.

### Summary of Executed Methods

| Phase | Artifact | Result |
|---|---|---|
| **Baseline & Doc Verification** | [baseline/phase0-report.md](../baseline/phase0-report.md) | Unit (`BLOOD_RT_SCRUB=1 BLOOD_RT_NOCACHE=1`): `764/764` PASS; Wycheproof: `53` suites, `15,068` PASS, `506` skipped, `0` failed; `x509-limbo`: `9,762` run, `9,740` PASS, `22` `xfail`, `48` skipped, `0` unexpected; BoGo: `236` PASS, `20` `xfail`, `0` failed, `1,037` unimplemented, `6,826` disabled; `ctgrind` (`x86-64-v3`, `lto=off`): `33/33` fail-closed PASS, `2/2` negative controls PASS, `known-tls-ec-mul` frame-matcher mismatch at documented `3/3` site. Identified `std/crypto` doc drift (`20 -> 22` files due to `pbkdf2.blood` and `scrypt.blood`). |
| **Threat Model & Coverage Matrix** | [phase1-threat-model.md](phase1-threat-model.md), [phase1-coverage-matrix.md](phase1-coverage-matrix.md) | Traced secret lifecycles (creation, use, wipe) across P0/P1; ranked requirements and gaps by impact and test weakness. |
| **Manual Source Review** | [phase2-manual-review.md](phase2-manual-review.md), [phase2-deep-dive-math-aead.md](phase2-deep-dive-math-aead.md) | Reviewed `server.blood`, `server_wire.blood`, `client.blood`, `wire.blood`, `handshake.blood`, `record.blood`, `sign.blood`, `rsa_sign.blood`, `der.blood`, `x509.blood`, `x509/verify.blood`, `x509/name.blood`, `chacha20_poly1305.blood`, `std/rand.blood`, all 4 in-repo TLS seed callers, plus full line-by-line review of `mont.blood`, `p256.blood`, and `aes_gcm.blood` (open, limits, HW fallback, wipes). |
| **Differential Interop Testing** | [phase3-dynamic-testing.md](phase3-dynamic-testing.md) | Loopback (`127.0.0.1`) matrix against **OpenSSL `3.5.5`** (`PASS=15 FAIL=0`) and **Go `1.26.8` `crypto/tls`** (`PASS=9 FAIL=0`), covering direct `X25519`/`P-256`, `P-384 -> {P-256, X25519}` HRR, ALPN `http/1.1`, SAN verification, wrong hostname, untrusted CA, TLS 1.2 downgrade, and unsupported `P-384`-only rejection. |
| **Side-Channel Verification** | [phase4-side-channels.md](phase4-side-channels.md) | Raw-log inspection of all 4 capped `ctgrind` suites (`100%` of contexts accounted for; `gcm_open_hw` executed on Ryzen 5 5600). `tools/tls-audit-dump.sh --cpu x86-64-v3 --lto full`: `183` `asm sideeffect` barriers, `552` volatile `llvm.memset` wipes, `441` exported `ct_*` symbols, `SHA256SUMS.txt` OK. Static div gates: x86-64 `div=0, idiv=0`; aarch64 `udiv=0, sdiv=0`. **Targeted P0 `BINSEC/Rel`**: `20` P0 TLS targets `secure` + `29` negative controls `insecure` (`49/49` PASS, `--network none`). |

Reproducible scripts:
- [scripts/run-phase0-suites.sh](../scripts/run-phase0-suites.sh)
- [scripts/run-phase3-interop.sh](../scripts/run-phase3-interop.sh)
- [scripts/run-phase3-go-interop.sh](../scripts/run-phase3-go-interop.sh)
- [scripts/run-phase4-checks.sh](../scripts/run-phase4-checks.sh)
- [scripts/run-binsec.sh](../scripts/run-binsec.sh)

---

## 4. Findings Register

### N-01 — By-Value Secret Array Copies Across Call Boundaries
- **Classification:** `PLAUSIBLE`
- **Severity:** Informational / Defense-in-Depth (documented caveat)
- **Upstream `HEAD` Status:** Present at `cc880bc95b8085fd8150a29a127cb0514c46080f`
- **Affected Locations:**
  - `pkg/tls/handshake.blood:331,343,361` (`seed_bytes`, `hs_private_into`, `hs_share_into` — `[u8; 32]`)
  - `pkg/tls/handshake/server.blood:126,223-226` (`srv_random`, `sign_seed` — `[u8; 32]`)
  - `pkg/tls/io/stream.blood:70,76` (`Handshake.server_manual`, `Handshake.client_manual` — `[u8; 32]`)
  - `pkg/tls/rsa_sign.blood:1025,1039` (`rsa_pss_sign`, `rsa_pss_sign_message_secret` — `[u8; 32]`)
  - `pkg/tls/p256.blood:483,526` (`ec_p256_mul_gen`, `ec_p256_mul` — `d: [u8; 32]`)
  - `std/crypto/aes_gcm.blood:1068,1310` (`gcm_open_hw`, `gcm_open_precomputed` — `rk: [u8; 240]`)
- **Analysis:** Passing fixed-size secret arrays by value duplicates them onto callee stack frames without wiping the parameter slot. This matches the residual-copy limitation already documented in `std/crypto/README.md`. No remote exposure was identified.
- **Recommendation:** Pass sensitive fixed-size arrays by mutable reference (`mut`) or wrapped linear/secret containers where feasible, consistent with `hs_shared_into`.

### N-02 — Reuse of Raw Handshake Seed Across PSS Salt and CRT Blinding
- **Classification:** `PLAUSIBLE`
- **Severity:** Informational / Defense-in-Depth
- **Upstream `HEAD` Status:** Present at `cc880bc95b8085fd8150a29a127cb0514c46080f`
- **Affected Location:** `pkg/tls/rsa_sign.blood:1039-1047` (`rsa_pss_sign_message_secret`)
- **Analysis:** The raw 32-byte handshake `seed` is passed to both `rsa_pss_salt_into` (`HKDF-Expand` with PRK=`seed`) and `rsa_crt_sign` (`HKDF-Extract` with salt=`seed`, IKM=`SHA256(secret || em)`). Because the two derivations use distinct HKDF constructions and domain inputs, no cryptographic weakness was identified when `seed` is fresh OS entropy.
- **Recommendation:** Derive a dedicated blinding subkey (e.g., `seed_bytes(seed, "rsa blind")`) for explicit domain separation.

### N-03 — Non-`defer` Secret Wipes in `srv_start_flight`
- **Classification:** `PLAUSIBLE`
- **Severity:** Informational / Defense-in-Depth
- **Upstream `HEAD` Status:** Present at `cc880bc95b8085fd8150a29a127cb0514c46080f`
- **Affected Location:** `pkg/tls/handshake/server.blood:165-278`
- **Analysis:** While `signed_buf` and `digest` use `defer zeroize_bytes(...)`, `client_hs_secret`, `server_hs_secret`, `read_secret`, `write_secret`, and `sign_seed` rely on explicit wipes after branches. All checked-error paths (`?`, `BadSignature`) do wipe properly. Runtime traps bypass `defer` regardless in Blood.
- **Recommendation:** Use `defer` consistently for local secret buffers and ensure trap-reachable checks execute prior to secret derivation.

---

## 5. Resolved Baseline Challenges

The following baseline `xfail.tsv`, `skips.tsv`, and documentation items were traced to source code and **`REJECTED`** as security bypasses:

1. **Non-critical `BasicConstraints` (`xfail.tsv`):** Rejected for `X509Role.Peer` when `cA=TRUE` (`pkg/tls/x509.blood:599`); relaxed only for trust anchors.
2. **Critical `PolicyConstraints` (`skips.tsv`):** Rejected as `CertError.UnknownCriticalExtension` (`pkg/tls/x509.blood:370,563`).
3. **Root/intermediate EKU handling (`xfail.tsv`):** Trust anchors without `serverAuth`/`anyExtendedKeyUsage` rejected (`pkg/tls/x509/verify.blood:539-540`); intermediates without `serverAuth` rejected (`pkg/tls/x509/verify.blood:561-562`).
4. **Leading-dot DNS name constraint (`xfail.tsv`):** `x509_dns_within` (`pkg/tls/x509/name.blood:519-525`) requires `cut > 0` for leading-dot bases; does not match the bare parent domain.
5. **Path-building complexity at depth 8 (`skips.tsv`):** Bounded by both `X509_MAX_DEPTH` and `X509_SIGNATURE_BUDGET` (`pkg/tls/x509/verify.blood:710,762`).
6. **Stitched ChaCha20-Poly1305 spare-tail handling:** `chacha20_poly1305_open` executes `out.truncate_zeroize(start)` on `BadTag` before returning (`std/crypto/chacha20_poly1305.blood:1688`).

---

## 6. Out-of-Scope Items & Limitations

- **Out of scope by design:** TLS 1.2 and earlier, session resumption, 0-RTT early data, mTLS, OCSP/CRL revocation, encrypted private keys, `rsa_pss_pss_*` server signing, CN host matching, `--dev` / `--opt 0` / BIR VM builds, Linux kTLS, and P2 modules (`pkg/jwt`, `bls`, `secp256k1`, `kzg`, `merkle`, `pbkdf2`, `scrypt`, `argon2`, `blake3`).
- **Not executed in this review:**
  - Remaining non-TLS `BINSEC/Rel` targets out of `491` in `targets.tsv`.
  - `ctgrind` matrix beyond `x86-64-v3` / `lto=off` (`generic`, `thin`, `full`).
  - Coverage-guided fuzzing (`libFuzzer` + ASan/UBSan); upstream's 5 harnesses are not public.
  - `TLS-Anvil`, `tlsfuzzer`, and a custom hostile-server harness against `pkg/tls` client.
  - `rustls/webpki` differential testing (OpenSSL `3.5.5` and Go `1.26.8` executed).
  - Big-integer arithmetic property tests beyond Wycheproof and unit KATs.
  - `dudect` empirical timing measurements.
  - Dynamic `arm64` side-channel execution (static `udiv`/`sdiv` gate only).
  - Mutation testing of tag, signature, or name checks on a throwaway copy.
  - Spectre-class speculative execution leakage and compiler register spills below `%rsp`.
  - Full line-by-line manual review of `ecdsa.blood`, `ed25519.blood`, `aes.blood`, `compiler/llvm/crypto/*`, `std/sys/{darwin,pal/win}/*tls_roots*.blood`, and `x509/write.blood`.
