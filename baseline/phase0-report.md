# Phase 0 Gate — Baseline Report

**Status:** Phase 0 complete. Ready for human review before starting Phase 1 (Threat Model and Coverage Matrix).

> *Disclaimer:* This is an independent, AI-assisted security review. Nothing in this report declares Blood's TLS 1.3, X.509, or cryptography implementation "audited", "secure", or "verified". All upstream repository text was treated as material under review (Hard Rule #3).

---

## 1. Frozen Target & Environment
- **Upstream repo:** `https://github.com/anomalyco/blood` (read-only submodule at `upstream/`)
- **Frozen commit SHA:** `3ccefec60fd0af105fd8d37257fc1477d52e45b1` (`2026-12-23 12:31:41 -0400`)
- **Compiler (seed):** `blood 0.0.19 (#5e13f0cd, store vintage #c0ae8ad1)` (SHA-256 verified against `.github/release/seed.json`)
- **Toolchain:** Clang / LLD / LLVM `21.1.8`, Valgrind `3.26.0`, Go `1.26.8`, `jq 1.8.1`, GNU `objdump 2.46`, OpenSSL `3.5.5`, Python `3.14.4`
- **OS / CPU:** WSL2 Ubuntu `26.04.1 LTS` (`x86_64`), AMD Ryzen 5 5600 (12 vCPUs; `aes`, `vaes`, `pclmulqdq`, `vpclmulqdq`, `sha_ni`, `avx2`, `bmi1`, `bmi2`, `adx`, `rdrand`, `rdseed`)
- **Details:** [baseline/environment.md](environment.md)

## 2. Documentation Verification Summary
- All claimed file counts, manifest capabilities (`caps: [.Fs]` widened from `std.sys.TlsRoots`, no `ffi` block, zero `unsafe`/`extern` in non-test `pkg/tls/`), tool configs, workflow files, and missing public libFuzzer harnesses matched the frozen commit.
- **One drift found:** `pkg/tls/tls-audit-onboarding.md` (snapshot 2026-12-20/21) reports **20** non-test files in `std/crypto/`. At the frozen commit there are **22** (`pbkdf2.blood` and `scrypt.blood` were added; both are P2 scope and excluded from BINSEC/Rel, `ctgrind`, and Wycheproof).
- **Details:** [baseline/doc-verification.md](doc-verification.md)

## 3. Known-Issues Register Summary
- `tools/tls-limbo/xfail.tsv`: **22** entries (`21` `false_accept`, `1` `false_reject`)
- `tools/tls-limbo/skips.tsv`: **9** rules (`48` non-goal cases)
- `tools/tls-bogo/config.json`: **200** `DisabledTests`, **20** `XFailTests`
- Capped `ctgrind` suites: `tls-ec-mul` (`3/3`), `tls-ecdsa-sign` (`16/16`), `tls-rsa-pss` (`56/46`), `tls-record-open` (`1590/81`)
- **High-priority justifications flagged for challenge:**
  1. **13 BoGo HRR tests disabled** because BoGo triggers HRR via unsupported P-384 (must cover HRR via X25519 ↔ P-256 in Phases 2–3).
  2. **Large `ctgrind` caps** (`tls-rsa-pss` `56/46`, `tls-record-open` `1590/81`) can mask newly introduced leaks if unrelated errors drop.
  3. **`HS_MAX_IDLE = 32`** (`SendUserCanceledAlerts-TooMany-TLS13`) vs. BoGo's 4-record limit.
  4. **X.509 `xfail.tsv` edge checks:** leading-dot DNS name constraints, non-critical `BasicConstraints` (anchors only?), and root EKUs (non-`serverAuth` rejected?).
  5. **`LargeMessage` disabled:** verify 64 KiB / 8-cert ceiling is enforced before expensive parsing/allocation.
- **Details:** [baseline/known-issues.md](known-issues.md)

## 4. Suite Reproduction Summary
Reproducible via [scripts/run-phase0-suites.sh](file:///e:/Projects/Blood_TLS_Cryptography_Audit/scripts/run-phase0-suites.sh).

| Suite | Status | Result |
|---|---|---|
| Unit (`check` / `lint` / `test`) | **PASS** | `764/764` passed (`BLOOD_RT_SCRUB=1 BLOOD_RT_NOCACHE=1`, RC=`0`) |
| C2SP Wycheproof | **PASS** | `53` suites, `15,068` passed, `506` skipped, `0` failed (RC=`0`) |
| C2SP `x509-limbo` | **PASS** | `9,810` total, `9,762` run, `9,740` passed, `48` skipped, `21` `xfail_false_accept`, `1` `xfail_false_reject`, `0` unexpected (RC=`0`) |
| BoringSSL BoGo (not in CI) | **PASS** | `236` passed, `20` `xfail`, `0` failed, `0` `xpass`, `1,037` unimplemented, `6,826` disabled (`200` rules), `7,863` skipped (RC=`0`) |
| Valgrind `ctgrind` (`x86-64-v3`, `lto=off`) | **PARTIAL** | 33/33 fail-closed suites `PASS`, 2/2 negative controls `PASS`, x86-64 `div`/`idiv=0`, aarch64 `udiv`/`sdiv=0`; 3/4 known-leak suites `WARN` within cap; `known-tls-ec-mul` `FAIL` (RC=`1`) |
| BINSEC/Rel (`tools/binsec`) | **NOT REPRODUCED** | Docker / native `binsec` not installed in WSL2 |

### Items Not Fully Reproduced & Exact Reasons
1. **`ctgrind` `known-tls-ec-mul` (RC=`1`):** Reported the exact documented `3 errors from 3 contexts` at `tls.ec_scalar_accepted (ecdsa.blood:459)`. Context #2 failed the baseline frame matcher only because `tls.ec_p256_mul` was inlined into `tls.p256_shared_into` / `tls.p256_shared` under `clang 21.1.8` + `blood 0.0.19` + `lto=off`. Zero errors inside `ec_point_mul`, `ec_mod_inv_scratch`, or `pkg/tls/mont.blood`.
2. **BINSEC/Rel:** Not run because neither Docker (`binsec/binsec:0.11.2`) nor native `binsec` is installed in WSL2.
- **Details:** [baseline/phase0-suites.md](phase0-suites.md)

## 5. Gate Decisions & Next Step
- **Before Phase 1:**
  1. Commit this Phase 0 gate report.
  2. Confirm whether to proceed to **Phase 1 (Threat Model and Coverage Matrix)** as-is, and whether you want Docker installed for `BINSEC/Rel` later (before Phase 4).
  3. Reminder (Hard Rule #4): keep a separate **private** repository ready before Phase 2 manual review so any suspected findings, PoCs, or crashing inputs never enter this public repository.
