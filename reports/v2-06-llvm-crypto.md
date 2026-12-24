# v2 Review #6 — `compiler/llvm/crypto/*` (CPUID/HWCAP Dispatch, Probes & Volatile Wipes)

Frozen commit: `3ccefec60fd0af105fd8d37257fc1477d52e45b1` (`upstream/` untouched).

## Scope
Targeted review of TLS-used LLVM crypto IR emitters and feature probes:
- `compiler/llvm/crypto/probes.blood` (full file, 127 lines)
- `compiler/llvm/crypto/aes_gcm.blood` (CPUID `AES-NI` probe, `aes_make_ctr_ir`, `PCLMULQDQ` reuse)
- `compiler/llvm/crypto/sha256_avx2.blood` (stack schedule allocation & volatile wipe on all exits)
- `compiler/llvm/crypto/sha512.blood` (ARMv8.2 `HWCAP_SHA3 | HWCAP_SHA512` probe)
- `compiler/llvm/crypto/sha256.blood` (probe & volatile wipe scan)

## What Was Verified
- **Exact CPUID / XGETBV masks:**
  - `AES-NI`: leaf 1 ECX bit 25 (`33554432 = 1 << 25`)
  - `PCLMULQDQ`: leaf 1 ECX bit 1 (`2`)
  - `SHA-NI`: leaf 0 `maxl >= 7`, leaf 1 ECX `SSSE3 | SSE4.1` (`524800`), leaf 7 EBX bit 29 (`536870912`)
  - `AVX-512`: `xgetbv(0)` `xcr0 & 0xE6 == 0xE6` before probing leaf 7
- **Thread-safe probe caching:** Monotonic atomic `load`/`store` with `0` = unprobed, `1` = absent, `2` = present (`i8` flags); `@__blood_cpuid_features` sets bit 31 once initialized.
- **ARM64 HWCAP probes:** `sha512.blood` requires **both** `HWCAP_SHA3` and `HWCAP_SHA512` (`icmp eq`).
- **Token-boundary parsing (`target_feat_has_token`):** Prevents `-sha` from matching `-sha3`/`-sha512` and `-sse` from matching `-sse4.2`.
- **Volatile stack-schedule wipes (`sha256_avx2.blood:333-335`):** All three 2,048-byte schedule buffers (`%w`, `%wk0`, `%wk1`) are wiped via `llvm.memset.p0.i64(..., i8 0, i64 2048, i1 true)` before branching to `tail_rem4`, `tail_rem1`, or `done`. 4-lane tail wipes its 1,024-byte `%w` with `i1 true`.

## Verdict
**0 bugs found.**
*(Reminder: full instruction-by-instruction verification of the unrolled AES-NI/PCLMULQDQ/PMULL/SHA-256/SHA-512 IR generators themselves was not performed; `sha256.blood` had 8 changed lines between freeze `3ccefec6` and upstream `HEAD` `cc880bc9`.)*
