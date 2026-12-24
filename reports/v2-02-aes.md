# v2 Review #2 — `std/crypto/aes.blood` (Lines 1–366)

Frozen commit: `3ccefec60fd0af105fd8d37257fc1477d52e45b1` (`upstream/` untouched).

## Scope
Full line-by-line review of the bitsliced FIPS 197 AES-128 and AES-256 core backing `std/crypto/aes_gcm.blood`.

## What Was Verified
- **No memory lookups / no S-box tables:** Uses the Boyar-Peralta depth-16 circuit (`aes_sub_core`) with fixed permutations only, including inside `aes_subword` for key expansion.
- **Transpose & ShiftRows:** Verified `aes_transpose` 3-stage bit-matrix swap masks (`0x55`, `0x33`, `0x0f`) and fixed `rows`/`next_rows`/`opp` swizzle permutations.
- **Fused ShiftRows + MixColumns (`aes_shift_mix`):** Manually verified `GF(2^8)` reduction polynomial `x^8 + x^4 + x^3 + x + 1` (`0x1b`): `d7` is XORed into planes `0, 1, 3, 4` (`0b00011011`), with `d_{k-1}` shifted cleanly across planes `1..7`.
- **Affine constant folding (`aes_rk_to_planes`):** `0x6363636363636363` is folded into round keys `1..=rounds` (valid because `0x63` is invariant under `ShiftRows` and `MixColumns`: `0x02·c ^ 0x03·c ^ c ^ c = c`).
- **Key schedule (`aes_expand_rk`):** Verified FIPS 197 §5.2 `nk`/`rounds` calculation, Rcon doubling with `0x1b` reduction, `word.rotate_right(8)`, and AES-256 extra `SubWord` step at `(i & (nk - 1)) == 4`.
- **Wiping:** `aes_wipe_planes` writes `0u8.black_box()` across all 8 SIMD vectors with opaque-index read-backs; `aes_subword`, `aes_rk_to_planes`, and `aes_expand` wipe byte temporaries via `std.mem.volatile_zero`.

## Notes (No Bugs Found)
- **N-01 (existing, Info / Defense-in-Depth):** `aes_rk_to_planes` (`aes.blood:295`) takes `expanded: [u8; 240]` by value, and `aes_encrypt` (`aes.blood:337`) takes `keys: [u8; 3840]` (3,840 B bit-planed round keys) by value without wiping the callee parameter slot. Matches the documented caveat at lines 11–14.

## Verdict
**0 bugs found.**
