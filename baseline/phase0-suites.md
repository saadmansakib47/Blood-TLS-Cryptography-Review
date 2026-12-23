# Step 0.4 — Baseline Suite Reproduction Results

Run against a clean temporary copy of frozen commit `3ccefec60fd0af105fd8d37257fc1477d52e45b1` (`upstream/` untouched) using [scripts/run-phase0-suites.sh](file:///e:/Projects/Blood_TLS_Cryptography_Audit/scripts/run-phase0-suites.sh).

## Toolchain
- **Blood seed compiler:** `blood 0.0.19 (#5e13f0cd, store vintage #c0ae8ad1)` (SHA-256 verified against `.github/release/seed.json`)
- **Clang / LLD / LLVM:** `21.1.8`
- **Valgrind:** `3.26.0`
- **Go:** `1.26.8 linux/amd64`
- **jq:** `1.8.1`
- **GNU objdump:** `2.46`
- **OS:** WSL2 Ubuntu `26.04.1 LTS` (`x86_64`)

## Suite Matrix

| Suite | Command / Config | Result | Exit Code | Raw Log |
|---|---|---|---:|---|
| Unit (`check` / `lint` / `test`) | `pkg/tls/`, `pkg/tls/io/`, `std/crypto/` (`BLOOD_RT_SCRUB=1 BLOOD_RT_NOCACHE=1`) | **PASS** — `764/764` executed and passed, `0` failed, `0` skipped | `0` | [01-unit-tests.log](logs/01-unit-tests.log) |
| C2SP Wycheproof | `tools/wycheproof` (rev `cb2308fa39a7`, 52 files + built-in BLAKE3) | **PASS** — `53` suites, `15,068` passed, `506` skipped, `0` failed | `0` | [02-wycheproof.log](logs/02-wycheproof.log) |
| C2SP `x509-limbo` | `tools/tls-limbo/run.sh` (rev `5a5272720107`) | **PASS** — `9,810` total, `9,762` run, `9,740` passed, `48` skipped non-goal, `21` `xfail_false_accept`, `1` `xfail_false_reject`, `0` unexpected, `0` stale | `0` | [03-tls-limbo.log](logs/03-tls-limbo.log) |
| BoringSSL BoGo (not in CI) | `tools/tls-bogo/run.sh` (rev `f82522929104`, `rfc5280_san_patch=1`) | **PASS** — `236` passed, `20` `xfail`, `0` failed, `0` `xpass`, `1,037` unimplemented, `6,826` disabled (`200` rules), `7,863` skipped | `0` | [04-tls-bogo.log](logs/04-tls-bogo.log) |
| Valgrind `ctgrind` | `x86-64-v3`, `lto=off`, `--include-known-leaks --arm64-div` | **PARTIAL** — 33/33 fail-closed suites `PASS` (`0` errors), 2/2 negative controls `PASS`, x86-64 `div`/`idiv=0`, aarch64 `udiv`/`sdiv=0`; 3/4 known-leak suites `WARN` within cap; `known-tls-ec-mul` `FAIL` (baseline frame mismatch, see below) | `1` | [05-ctgrind.log](logs/05-ctgrind.log), [summary.md](logs/ctgrind-x86-64-v3-off/summary.md) |
| BINSEC/Rel (`tools/binsec`) | `BLOOD_CPU=x86-64`, `BLOOD_LTO=off` | **NOT REPRODUCED** — requires Docker (`binsec/binsec:0.11.2`) or native `binsec`, neither installed in WSL2 | N/A | — |

## Notes on Partial / Failed Reproductions

1. **`ctgrind` `known-tls-ec-mul` (`CTGRIND_RC=1`):**
   - Reported `3 errors from 3 contexts (suppressed: 0 from 0)` — identical count to the documented `3/3` cap.
   - All 3 errors point to the exact documented site: `tls.ec_scalar_accepted (ecdsa.blood:459)`.
   - Context #2 failed the driver's frame-baseline matcher because `tls.ec_p256_mul (p256.blood:530)` was inlined into `tls.p256_shared_into (ecdsa.blood:133)` / `tls.p256_shared (ecdsa.blood:151)` under `clang 21.1.8` + `blood 0.0.19` + `lto=off`.
   - Zero errors occurred inside `ec_point_mul`, `ec_mod_inv_scratch`, or `pkg/tls/mont.blood`.
   - Raw log: [valgrind-known-tls-ec-mul.log](logs/ctgrind-x86-64-v3-off/valgrind-known-tls-ec-mul.log).
2. **`ctgrind` other 3 capped suites:**
   - `tls-ecdsa-sign`: `16 errors from 16 contexts` (cap `16/16`)
   - `tls-rsa-pss`: `44 errors from 44 contexts` (cap `56/46`)
   - `tls-record-open`: `1586 errors from 55 contexts` (cap `1590/81`)
   - Raw logs saved under `baseline/logs/ctgrind-x86-64-v3-off/` for detailed line-by-line review in Phase 4.
3. **`BINSEC/Rel`:**
   - Not run because Docker is not installed in WSL2 Ubuntu (and no native `binsec` binary is installed). Re-attempt if Docker is added, or track as a Phase 0 limitation.
