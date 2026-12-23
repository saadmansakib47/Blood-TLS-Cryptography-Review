# Phase 2 Addendum — Line-by-Line Review of `mont.blood`, `p256.blood`, and `aes_gcm.blood`

Frozen commit: `3ccefec60fd0af105fd8d37257fc1477d52e45b1` (`upstream/` untouched; also unchanged at upstream `HEAD` `cc880bc95b8085fd8150a29a127cb0514c46080f`).

---

## 1. `pkg/tls/mont.blood` (Lines 1–366 — Full File)
- **Arithmetic & carries:**
  - `mont_adc`, `mont_sbb`, `mont_adc2`, `mont_sbb2`: lower via `carrying_add`/`borrowing_sub` with `carry != 0u64` / `borrow != 0u64` (zero conditional branches).
  - `mont_mac`: max `(2^64 - 1)^2 + 2(2^64 - 1) = 2^128 - 1`; both carries `c1`, `c2` folded cleanly into `prod.hi`.
  - `mont_n0inv`: 5 Newton steps for odd `n0` (`3 -> 6 -> 12 -> 24 -> 48 -> 96 >= 64` bits).
- **CIOS / SOS Montgomery multiplication & squaring:**
  - `mont_addmul4`: reads all 4 `dst` limbs before writing shifted `out < at` (aliasing-safe).
  - `mont_mul_raw`: verified `top_hi + end_hi <= 1` invariant (when `top_hi == 1`, `top_lo == 0`, so `end_hi == 0`).
  - `mont_sqr_raw`: verified off-diagonal indices `2*i + 1..i + k`, carry placement `w[i + k]`, shift-doubling loop, `k = 1` path, and reduction loop.
  - `mont_reduce`, `mont_reduce_one`, `mont_double_mod`: verified branchless conditional subtraction (`keep_t = ct_is_zero_u64(t[k]) & borrow`).
- **Constant-time helpers & serialization:** `mont_copy_if`, `mont_select_into`, `mont_is_zero`, `mont_eq`, `mont_less` all scan full `k` limbs without early exit; `mont_store_be` wipes its 8-byte `tmp` via `volatile_zero`.
- **Verdict:** **0 bugs found.**

---

## 2. `pkg/tls/p256.blood` (Lines 1–860 — Full File)
- **Field arithmetic (`mod p = 2^256 - 2^224 + 2^192 + 2^96 - 1`):**
  - `p256_red1`: exact for `p[0] = -1`, `p[1] = 2^32 - 1`, `p[2] = 0`, `p[3] = 0xffffffff00000001`; max output `< 2^256` (no `p3.hi + c` overflow).
  - `p256_red4_add`: reduces `l0..l3` (4 steps), adds `l4..l7`, finishes with `p256_sub_cond` (`sum < 2p`).
  - `p256_sqr4`: verified all 6 cross terms doubled + 4 diagonal squares (`l0..l7`).
  - `p256_fe_inv_into`: verified fixed addition chain produces `2^256 - 2^224 + 2^192 + 2^96 - 3 = p - 2` and wipes all temporaries.
- **Point & scalar operations:**
  - `p256_pt_madd_neq`: branchlessly handles `p == O` and `p == -q`.
  - `ec_p256_mul_gen`: 4-comb interleaved constant-time scan, wipes all point/scratch/table state and scrubs `k0..k3` via `0u64.black_box()`.
  - `ec_p256_mul`: 5-bit signed Booth recoding (`p256_booth5`), constant-time full-row scan (`p256_select_aff_into` with `digit.black_box()`), batch inversion, wipes `k6`, `inv`, `base`, `q`, `fac`, `tab`, `cur`, `tmp`, `sum`, `acc`, `sc`. (`n mod 32 = 17` guarantees no `acc == ±q` for `1 <= d < n`.)
  - `p256_n_inv`: fixed addition chain for `n - 2` (253 sq, 39 mul), wipes all temporaries.
  - `ec_p256_verify`: public-input-only variable-time Shamir wNAF; checks both `X_raw == r * Z^2` and `X_raw == (r + n) * Z^2` when `r + n < p`.
- **Notes:** `d: [u8; 32]` is passed by value into `ec_p256_mul_gen` / `ec_p256_mul` (same documented caveat as **N-01**).
- **Verdict:** **0 bugs found.**

---

## 3. `std/crypto/aes_gcm.blood` (Public APIs, `gcm_open_hw`, `gcm_open_precomputed`, Limits & Wipes)
- **NIST SP 800-38D §5.2.1.1 limits:** `AES_GCM_MAX_LEN = (1u64 << 36) - 32` and `AES_GCM_MAX_AAD = std.u64.MAX >> 3` enforced on all `seal`/`open` entry points.
- **Nonce enforcement:** Strictly 12 bytes (`AEAD_NONCE_LEN`) on every entry point.
- **Tag check before plaintext release:**
  - `gcm_open_hw` (both `<= 64 B` and `> 64 B` paths): verifies `ct_eq16(tag, want)` **before** touching `out`, wipes `tag`, `ks`, `j0` via `volatile_zero` on ok and `BadTag` paths; if `gcm_hw_ctr_single` returns `false` after tag check, wipes `dst` and truncates back to `mark`.
  - `gcm_open_precomputed` (SW fallback): verifies `ct_eq16(tag, sealed[n..])` **before** calling `out.write_spare(...)`; uses `defer` wipes on `planes` (3,840 B), `batch` (256 B), and `j0` (16 B).
  - `AesGcmKey.open`: fails closed (`BadTag`) on wiped keys (`rounds != 10 && rounds != 14`).
- **Expanded N-01 note (`PLAUSIBLE` — Info / Defense-in-Depth):** `rk: [u8; 240]` (expanded AES round keys) is passed by value into `gcm_open_hw` (`aes_gcm.blood:1068`) and `gcm_open_precomputed` (`aes_gcm.blood:1310`), copying 240 bytes onto the callee stack without wiping the parameter slot.
- **Verdict:** **0 bugs found.** *(Low-level bitsliced `aes.blood` core and hardware IR emitters remain outside this pass.)*
