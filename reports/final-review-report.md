# Blood TLS 1.3, X.509 & Cryptography — Independent AI-Assisted Security Review Report

> [!IMPORTANT]
> **Disclosure & Disclaimer:** This was an independent, **AI-assisted** security review performed with human direction and phase-gate oversight. I am not a certified auditor. **Do not describe Blood's TLS, X.509, or cryptography as "audited", "secure", or "verified".** This report records only what was tested, how, and what was not.

---

## 1. Scope & Target Freeze
- **Repository:** `https://github.com/anomalyco/blood` (read-only submodule at `upstream/`)
- **Frozen Commit SHA:** `3ccefec60fd0af105fd8d37257fc1477d52e45b1` (`2026-12-23 12:31:41 -0400`)
- **Upstream `HEAD` Check (Phase 5):** `cc880bc95b8085fd8150a29a127cb0514c46080f` (`45` commits ahead of freeze)
  - Diff in `pkg/tls/`, `std/crypto/`, `std/rand.blood`, `pkg/http/tls/`: **0 lines changed**
  - Diff in `compiler/llvm/crypto/`: `crc32.blood` (4 lines), `sha256.blood` (8 lines)
- **Environment:** WSL2 Ubuntu `26.04.1 LTS` (`x86_64`), AMD Ryzen 5 5600 (12 vCPUs; `aes`, `vaes`, `pclmulqdq`, `vpclmulqdq`, `sha_ni`, `avx2`, `bmi1`, `bmi2`, `adx`, `rdrand`, `rdseed`)
- **Toolchain:** Blood seed `0.0.19 (#5e13f0cd, store vintage #c0ae8ad1)`, Clang/LLD/LLVM `21.1.8`, Valgrind `3.26.0`, OpenSSL `3.5.5`, Go `1.26.8`, `jq 1.8.1`, GNU `objdump 2.46`, Python `3.14.4`

---

## 2. Methods & Reproduced Evidence

| Phase | Artifact | Key Result |
|---|---|---|
| **Phase 0 — Baseline** | [baseline/phase0-report.md](../baseline/phase0-report.md) | Unit `764/764` PASS; Wycheproof `15,068/15,068` PASS; `x509-limbo` `9,740/9,762` PASS (`22` `xfail`, `48` skipped); BoGo (not in CI) `236` PASS, `20` `xfail`, `0` failed, `1,037` unimplemented, `6,826` disabled; `ctgrind` 33/33 fail-closed PASS (1 baseline frame-matcher fail on `known-tls-ec-mul`, `3/3` known site). Caught `std/crypto` `20 → 22` doc drift (`pbkdf2.blood`, `scrypt.blood`). |
| **Phase 1 — Threat Model & Coverage** | [phase1-threat-model.md](phase1-threat-model.md), [phase1-coverage-matrix.md](phase1-coverage-matrix.md) | Traced secrets creation → wipe; mapped all 26 `pkg/tls`, 2 `pkg/tls/io`, 12 TLS-used `std/crypto`, `std/rand`, 3 root loaders, and P1 files. |
| **Phase 2 — Manual Review** | [phase2-manual-review.md](phase2-manual-review.md) | Reviewed handshake/HRR/seed lifecycle, `record.blood`, `chacha20_poly1305_open`, `sign.blood`, `rsa_sign.blood`, `der.blood`, `x509.blood`, `verify.blood`, `name.blood`, `std/rand.blood`, and all 4 in-repo TLS seed callers. Resolved 6 Phase 0 known-issue challenges (`REJECTED` as bypasses). |
| **Phase 3 — Dynamic Testing** | [phase3-dynamic-testing.md](phase3-dynamic-testing.md) | Live OpenSSL `3.5.5` (`PASS=15 FAIL=0`) and Go `1.26.8` `crypto/tls` (`PASS=9 FAIL=0`) loopback differential & HRR matrices (direct + `P-384 → {P-256, X25519}` HRR + hostname/CA/downgrade/group rejections). |
| **Phase 4 — Side Channels** | [phase4-side-channels.md](phase4-side-channels.md) | Line-by-line inspection of raw logs for all 4 capped `ctgrind` suites — 100% of contexts accounted for (incl. `gcm_open_hw` executing on Ryzen 5 5600). `tools/tls-audit-dump.sh --cpu x86-64-v3 --lto full`: `183` `asm sideeffect` barriers, `552` volatile `llvm.memset` wipes, `441` exported `ct_*` symbols, `SHA256SUMS.txt` OK, x86-64 `div`/`idiv=0`, aarch64 `udiv`/`sdiv=0`. |

Reproducible scripts:
- [scripts/run-phase0-suites.sh](../scripts/run-phase0-suites.sh)
- [scripts/run-phase3-interop.sh](../scripts/run-phase3-interop.sh)
- [scripts/run-phase4-checks.sh](../scripts/run-phase4-checks.sh)

---

## 3. Adjudicated Findings Summary (Phase 5)

**No `CONFIRMED` High, Critical, or Medium vulnerabilities were identified** in the reviewed surface.

| ID | Status | Severity | Summary | Upstream `HEAD` (`cc880bc9`) |
|---|---|---|---|---|
| **N-01** | `PLAUSIBLE` | Info / Defense-in-Depth (documented caveat) | By-value secret array copies across call boundaries (`[u8; 32]` `seed`/`blind_seed`/`k` in `handshake.blood:331,343,361`, `server.blood:126,223-226`, `io/stream.blood:70,76`, `rsa_sign.blood:1025,1039`, `p256.blood:483,526`, plus `[u8; 240]` `rk` in `aes_gcm.blood:1068,1310`) leave callee stack copies unwiped. Matches `std/crypto/README.md` caveat. | Still present |
| **N-02** | `PLAUSIBLE` | Info / Defense-in-Depth | `rsa_pss_sign_message_secret` (`rsa_sign.blood:1039-1047`) reuses raw handshake `seed` for both PSS salt (`HKDF-Expand`) and CRT blinding (`HKDF-Extract`). Cryptographically separated; deriving a dedicated blinding subkey would be cleaner. | Still present |
| **N-03** | `PLAUSIBLE` | Info / Defense-in-Depth | `srv_start_flight` (`server.blood:165-278`) uses explicit wipes rather than `defer` for `client_hs_secret`, `server_hs_secret`, `read_secret`, `write_secret`, and `sign_seed` (checked error paths do wipe). | Still present |

*(No CVSS ≥ 4.0 findings require a GitHub Security Advisory. N-01..N-03 are optional hardening improvements suitable for regular upstream PRs/issues if desired.)*

---

## 4. Limitations & Untested Areas (Must Disclose Publicly)
- **Out of scope by design:** TLS 1.2 and earlier, session resumption, 0-RTT, mTLS, OCSP/CRL revocation, encrypted private keys, `rsa_pss_pss_*` server signing, CN host matching, `--dev` / `--opt 0` / BIR VM builds, kTLS, and P2 modules (`pkg/jwt`, `bls`, `secp256k1`, `kzg`, `merkle`, `pbkdf2`, `scrypt`, `argon2`, `blake3`).
- **Not executed in this review:**
  - Remaining non-TLS `BINSEC/Rel` targets in `targets.tsv` (targeted 20 P0 TLS targets + 29 negative controls passed `49/49` locally under Docker `29.1.3` + pinned `binsec/binsec:0.11.2`).
  - Coverage-guided fuzzing (`libFuzzer` + ASan/UBSan) — `libclang-rt` fuzzer/ASan runtimes not installed; upstream's 5 harnesses are not public.
  - `TLS-Anvil`, `tlsfuzzer`, and a custom hostile-server harness against `pkg/tls` client.
  - `rustls/webpki` differential suite (OpenSSL `3.5.5` and Go `1.26.8` executed).
  - Big-integer arithmetic property tests (beyond Wycheproof/unit KATs).
  - `ctgrind` matrix beyond `x86-64-v3` / `lto=off` (`generic`, `thin`, `full`).
  - `dudect` empirical timing tests.
  - Dynamic `arm64` side-channel testing (static `udiv`/`sdiv` gate only).
  - Mutation testing of tag/signature/name checks on a throwaway copy.
  - Spectre-class speculative execution leakage and register spills below `%rsp`.
  - Full line-by-line manual review of `ecdsa.blood`, `ed25519.blood`, `aes.blood`, `compiler/llvm/crypto/*`, `std/sys/{darwin,pal/win}/*tls_roots*.blood`, and `x509/write.blood`. (`mont.blood`, `p256.blood`, and `aes_gcm.blood` open/limit/wipe paths completed in [phase2-deep-dive-math-aead.md](phase2-deep-dive-math-aead.md).)

---

## 5. Human Verification Checklist Before Any Public Release
- [ ] Human review of [final-review-report.md](final-review-report.md) and all supporting phase reports.
- [ ] Confirm disclosure note stating AI agents performed the review work and specifying which parts a human verified.
- [ ] Decide whether to submit N-01..N-03 as hardening notes/PRs upstream (no embargo needed for Info/Defense-in-Depth items).
- [ ] Optionally re-run `BINSEC/Rel` (with Docker), `ctgrind` (`generic`/`thin`/`full`), and `libFuzzer` before publishing.
