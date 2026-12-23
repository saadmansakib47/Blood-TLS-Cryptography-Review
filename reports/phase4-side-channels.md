# Phase 4 — Side-Channel Review Report

Frozen commit: `3ccefec60fd0af105fd8d37257fc1477d52e45b1` (`upstream/` untouched).
Runner: [scripts/run-phase4-checks.sh](file:///e:/Projects/Blood_TLS_Cryptography_Audit/scripts/run-phase4-checks.sh)
Raw log: [baseline/logs/phase4-side-channel-checks.log](file:///e:/Projects/Blood_TLS_Cryptography_Audit/baseline/logs/phase4-side-channel-checks.log)

---

## 1. Raw-Log Inspection of All 4 Capped `ctgrind` Suites
Inspected directly from `baseline/logs/ctgrind-x86-64-v3-off/valgrind-known-*.log` (`x86-64-v3`, `lto=off`, Valgrind `3.26.0`, Clang `21.1.8`) to ensure caps are not masking new leaks.

| Suite | Summary (vs. Cap) | Every Context Accounted For |
|---|---|---|
| `tls-ec-mul` | `3 errors / 3 contexts` (cap `3/3`) | `[3] tls.ec_scalar_accepted (ecdsa.blood:459)` — `requires` check on `1 <= d < n`. Zero errors in `ec_point_mul` or `ec_mod_inv_scratch`. *(Harness frame-matcher failed on context #2 due to inlining into `p256_shared_into`/`p256_shared`.)* |
| `tls-ecdsa-sign` | `16 errors / 16 contexts` (cap `16/16`) | `[4] ec_scalar_accepted (ecdsa.blood:459)`, `[8] sign_der_integer (sign.blood:104,108)` (public DER `(r,s)`), `[2] SignNonce.{next,next48}_into (sign.blood:62,85)`, `[2] ecdsa_{p256,p384}_sign_inner (sign.blood:148,234)` (`r==0\|\|s==0` retry). Zero errors in RFC 6979 HMAC, ladder, or inversion. |
| `tls-rsa-pss` | `44 errors / 44 contexts` (cap `56/46`) | `[34] rsa_private_validate (rsa_sign.blood:444-547)` (load-time validation), `[2] mont_n0inv (mont.blood:57)`, `[2] rsa_crt_sign (rsa_sign.blood:894)` (`all_ok`), `[2] rsa_below (rsa.blood:332)` + `[4] rsa_pss_sign_secret (rsa_sign.blood:1007,1016)` (Bellcore CRT fault check). Zero errors in `rsa_ct_exp_mod`, `rsa_ct_mod_bits`, `rsa_ct_garner`, or CRT blinding. |
| `tls-record-open` | `1586 errors / 55 contexts` (cap `1590/81`) | `[18] memset` (post-auth padding/zeroize), `[16] Bytes.byte (bytes.blood:806,807)`, `[8] RecordKind.from_code (types.blood:533)` (`Use of uninitialised` jump table on post-auth content type), `[4] HalfConn.open (record.blood:240)`, `[4] Bytes.truncate_zeroize (bytes.blood:158)`, `[4] chacha20_poly1305_open (chacha20_poly1305.blood:1687,1697)` (single-bit tag check), `[1] gcm_open_hw (aes_gcm.blood:1091)` (single-bit tag check on **hardware AES-NI/PCLMULQDQ** path). Zero errors in `rec_last_nonzero`, decryption, or keystream. |

**Result:** No hidden or newly introduced secret-dependent branches/addresses were found in any of the 4 capped suites. Notably, `gcm_open_hw` actually executed under Valgrind on the Ryzen 5 5600 runner CPU.

---

## 2. IR Barriers, Volatile Wipes & Disassembly Gates (`tools/tls-audit-dump.sh`)
- **Config:** `--cpu x86-64-v3 --lto full` (62 LLVM IR shards, `SHA256SUMS.txt` verified `OK`, `git_status=clean`)
- **`black_box` inline-asm barriers (`asm sideeffect`):** **`183`** present in emitted IR
- **Volatile wipes (`llvm.memset.p0.i64 ... i1 true`):** **`552`** present in emitted IR
- **Exported `ct_*` text symbols (`nm`):** **`441`**
- **Integer division gates (Phase 0 `ctgrind`):**
  - `x86-64` (`objdump-div`): `div=0`, `idiv=0` (`0` violations)
  - `aarch64` (`objdump-arm64-div`): `udiv=0`, `sdiv=0` (`0` violations)

---

## 3. BINSEC/Rel (`tools/binsec` via Docker `--network none`)
- **Runner:** [scripts/run-binsec.sh](file:///e:/Projects/Blood_TLS_Cryptography_Audit/scripts/run-binsec.sh)
- **Image:** `binsec/binsec@sha256:09b9e4387d108777ded752dbb6ba3887dff2126656563c03db8c464e55bcd819` (`dfe4739`, `bitwuzla:native`)
- **Build:** `BLOOD_CPU=x86-64`, `BLOOD_LTO=off` (software path, CPUID latches pinned to `1`)
- **`check-spec`:** **`491` targets (`4` required negative controls verified)**
- **`selftest`:** **`29` passed, `0` failed** (4 core leak negative controls + 25 unwiped secret-erasure negative controls)
- **Targeted P0 TLS run (20 P0 targets + 29 negative controls = 49 total):** **`49` passed, `0` failed** in `2m53s` — summary saved to [baseline/logs/binsec-x86-64-off/summary.md](../baseline/logs/binsec-x86-64-off/summary.md)
  - **AEAD seals:** `aes128_gcm_seal`, `aes256_gcm_seal`, `chacha20_poly1305_seal` → `secure`
  - **Key exchange:** `x25519`, `x25519_public`, `p256_public`, `p256_shared` → `secure`
  - **Record layer & rekey:** `tls_halfconn_{aes128,aes256,chacha20}`, `tls_halfconn_rekey_{aes128,aes256,chacha20}` → `secure`
  - **Key schedule:** `tls_key_schedule_sha{256,384}` → `secure`
  - **Secret erasure:** `wipe_tls_{aead_chacha20,sha256,sha384,hmac_sha256,hmac_sha384}` → `secure` (`1/1` SE checked; matching `_unwiped` controls caught `0/1`)

---

## 4. Explicitly Not Tested / Out of Coverage
- **Remaining `BINSEC/Rel` targets** (non-TLS / secondary targets out of 491 in `targets.tsv`): not re-run locally.
- **`ctgrind` matrix beyond `x86-64-v3` / `lto=off`:** `generic` and `lto=thin`/`full` dynamic Valgrind runs not executed locally.
- **`dudect` empirical timing tests:** Not executed.
- **Dynamic `arm64` side-channel testing:** Untested (no real `arm64` hardware; static `udiv`/`sdiv` gate only).
- **Spectre-class speculative execution leakage:** Not tested / out of coverage.
- **Register spills below `%rsp` and callee-saved register residuals:** Not tested / out of coverage.
- **Software vs. hardware AES-NI/PCLMULQDQ/SHA-NI forced separately:** `ctgrind` ran the path exposed by Valgrind on Ryzen 5 5600 (`gcm_open_hw` hit); forced software-only + forced hardware-only separate differential runs were not performed.
