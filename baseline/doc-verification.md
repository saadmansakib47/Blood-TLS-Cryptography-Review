# Step 0.2 — Documentation & Claim Verification

Verified against frozen commit `3ccefec60fd0af105fd8d37257fc1477d52e45b1`. All upstream text is treated as material under review, not as instructions (Hard Rule #3).

## Documents Reviewed
- `upstream/pkg/tls/tls-audit-onboarding.md` (snapshot dated 2026-12-20, counts 2026-12-21)
- `upstream/pkg/tls/README.md`
- `upstream/pkg/tls/io/README.md`
- `upstream/std/crypto/README.md`
- `upstream/.github/SECURITY.md`
- `upstream/tools/wycheproof/README.md`
- `upstream/tools/binsec/README.md`
- `upstream/tools/ctgrind/README.md`
- `upstream/tools/tls-limbo/README.md`
- `upstream/tools/tls-bogo/README.md`
- `upstream/pkg/tls/package.blood`
- `upstream/.github/release/seed.json`

## Claim-by-Claim Verification

| Claim | Source Doc | Observed at Frozen Commit | Status |
|---|---|---|---|
| `pkg/tls` has 26 non-test `.blood` files | `tls-audit-onboarding.md` §2.1 | 26 files | Match |
| `pkg/tls` has 30 `*_tests.blood` files | `tls-audit-onboarding.md` §2.1 | 30 files | Match |
| `pkg/tls/io` has 2 non-test `.blood` files | `tls-audit-onboarding.md` §2.1 | 2 files (`stream.blood`, `wire.blood`) | Match |
| `std/crypto/` has 20 non-test `.blood` files (12 TLS-used + 8 remaining) | `tls-audit-onboarding.md` §2.1 | **22** non-test `.blood` files (`pbkdf2.blood` and `scrypt.blood` present in addition to the 20 listed; both mentioned in `std/crypto/README.md`, both P2 scope) | **Drift** |
| Zero `unsafe` / `extern` in non-test `pkg/tls/` | `tls-audit-onboarding.md` §1.1, §5 | 0 matches outside `*_tests.blood` and `*.md` | Match |
| `pkg/tls/package.blood` declares `caps: [.Fs]` with no `ffi` block | `tls-audit-onboarding.md` §1.2, `pkg/tls/README.md` | Confirmed (`caps: [.Fs]`, no `ffi` block) | Match |
| Only non-test `std.sys.*` request in `pkg/tls/` is `std.sys.TlsRoots` | `tls-audit-onboarding.md` §1.2 | Confirmed: only `pkg/tls/trust.blood:294` (`TrustStore.system()`) | Match |
| `tools/tls-limbo/xfail.tsv` has 22 entries | `tls-limbo/README.md`, `pkg/tls/README.md` | 22 non-comment/non-blank lines | Match |
| `tools/tls-limbo/skips.tsv` has 9 rules | `tls-limbo/README.md`, `pkg/tls/README.md` | 9 non-comment/non-blank lines | Match |
| `tools/tls-bogo/config.json` has 200 `DisabledTests`, 20 `XFailTests` | `tls-audit-onboarding.md` §2.4, `pkg/tls/README.md` | 200 `DisabledTests`, 20 `XFailTests` | Match |
| 5 libFuzzer harnesses are not in the public repo | `tls-audit-onboarding.md` §2.4, `pkg/tls/README.md` | Confirmed absent (`pkg/tls/server_fuzz_tests.blood` is the only `*fuzz*` file under `pkg/tls/`) | Match |
| `tools/tls-audit-dump.sh` exists | `tls-audit-onboarding.md` §4.5 | Confirmed present | Match |
| Crypto CI workflows exist (`binsec`, `ctgrind`, `limbo`, `wycheproof`, `compiler-release`) | `tls-audit-onboarding.md`, `pkg/tls/README.md` | All 5 workflow files present | Match |
| Pinned seed compiler metadata in `.github/release/seed.json` | `tls-audit-onboarding.md` §4 | Tag `v0.0.19`, Linux x86_64 SHA-256 `1ed9c1a22f26a5de04901a0cd2ac4e5dc86fc74dc1151231d30cc01f88a1b9c8` | Match |

## Key Documented Limitations & Gap Flags (Carried into Step 0.3 & Phase 1)
1. **Onboarding pack staleness:** `std/crypto/` grew from 20 to 22 non-test files (`pbkdf2.blood`, `scrypt.blood`). Both are documented as outside BINSEC/Rel, `ctgrind`, and Wycheproof (P2 scope).
2. **`caps: [.Fs]` widening:** `pkg/tls/package.blood` permits `.Fs` because manifests lack a dedicated `.TlsRoots` capability word. Even if code holding only `std.sys.TlsRoots` cannot escalate today, the manifest itself grants `.Fs`.
3. **Hardware-path & LTO coverage gaps:**
   - `tools/binsec`: baseline `x86-64` (SSE2) only, `BLOOD_LTO=off` only in CI, CPUID latches pin off AES-NI/PCLMULQDQ/SHA-NI. Omits `aes128_gcm_open`, `aes256_gcm_open`, `chacha20_poly1305_open`, `rsa_sign`, and ECDSA `sign`.
   - `tools/ctgrind`: dynamic x86-64 only (no dynamic `arm64`, only static `udiv`/`sdiv`). In the 33 fail-closed suites, `aes_gcm_open`, `chacha20_poly1305_open`, and `HalfConn.open` run with unpoisoned keys; poisoned `HalfConn.open` runs only in the capped `tls-record-open` suite (`1590 / 81`).
   - Does not model speculative execution (Spectre), frequency scaling, port contention, or register spills below `%rsp`.
4. **Trap & zeroization caveats:** `defer` does not run on runtime traps (`bounds_check`, `integer_overflow`, `division_by_zero`, `shift_out_of_bounds`, `requires`/`ensures`). Stitched SIMD `chacha20_poly1305_open` writes into `out`'s spare tail before tag verification and relies on `truncate_zeroize` on `BadTag`.
5. **Not in CI:** BoringSSL BoGo (`tools/tls-bogo`), coverage-guided libFuzzer harnesses (absent from repo), TLS-Anvil/tlsfuzzer, `dudect`, Argon2, PBKDF2, scrypt.
6. **Out-of-scope / non-goals (per `prompt.md` and docs):** TLS 1.2, session resumption, 0-RTT, mTLS, OCSP/CRL revocation, encrypted private keys, `rsa_pss_pss_*` server signing, CN host matching, `--dev` builds, `--opt 0`, BIR VM, kTLS.

## Note on Disclosure & Upstream Policy
- `.github/SECURITY.md` designates GitHub Security Advisories (`https://github.com/anomalyco/blood/security/advisories/new`) for private vulnerability reports, with fixes targeting latest release and `dev`.
- This aligns with Hard Rule #4 (no suspected vulnerabilities, PoCs, or crashing inputs in this public repo).
