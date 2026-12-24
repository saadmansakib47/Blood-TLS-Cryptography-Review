# v2 Review #4 — `pkg/tls/ecdsa.blood` (Lines 1–1,239)

Frozen commit: `3ccefec60fd0af105fd8d37257fc1477d52e45b1` (`upstream/` untouched).

## Scope
Full line-by-line review of ECDSA P-256/P-384 verification, ECDHE helpers, point validation, zero-multiply P-384 field reduction, P-384 scalar-order reduction, and constant-time P-384 scalar multiplication.

## What Was Verified
- **DER & point validation:** `ecdsa_verify` caps `sig.len <= 2 * curve.len() + 8`; `ec_sig_read` enforces strict DER `SEQUENCE { r, s }` via `der_uint` with `finish()?`; `ec_verify_raw` enforces `1 <= r, s < n`; `ec_point_read` requires uncompressed `0x04 || X || Y`, `x, y < p`, and `y^2 == x^3 - 3x + b (mod p)` (rejecting compressed, hybrid, and infinity points).
- **Zero-multiply P-384 field reduction (`p384_red1`):** Verified `q = s[0] + (s[0] << 32) = -p^-1 * s[0] (mod 2^64)` and limb placement for `p = 2^384 - 2^128 - 2^96 + 2^32 - 1`.
- **P-384 scalar-order reduction (`p384_n_red1`):** Verified `q * (n_hi << 192) = (q << 384) - (q << 192)` using `P384_N[3..6] == 2^64 - 1`.
- **Constant-time P-384 scalar mul (`ec_p384_mul`):** Verified 4-comb fixed-base and 5-bit Booth variable-base paths, opaque full-row table scans, batch inversion, and wiping of `k`, `bx`, `by`, `qx`, `qy`, `inv`, `cur`, `tmp`, `sum`, `acc`, `fac`, `tx`, `ty`, `sc`.
- **P-384 scalar inversion (`p384_n_inv_into`):** Fixed addition chain for `n - 2` (381 sq, 52 mul), wipes all temporaries.
- **Public P-384 verification (`ec_p384_verify`):** Variable-time Shamir wNAF; checks both `X_raw == r * Z^2` and `X_raw == (r + n) * Z^2` when `r + n < p`.

## Notes (No Bugs Found)
- **N-01 (existing, Info / Defense-in-Depth):** `d` (`[u8; 32]` / `[u8; 48]`) is passed by value into `p256_{public,shared}_into`, `p384_{public,shared}_into`, `ec_p384_mul`, and `p{256,384}_scalar_valid`.

## Verdict
**0 bugs found.**
