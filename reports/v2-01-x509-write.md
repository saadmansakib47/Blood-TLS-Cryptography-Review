# v2 Review #1 — `pkg/tls/x509/write.blood` (Lines 1–401)

Frozen commit: `3ccefec60fd0af105fd8d37257fc1477d52e45b1` (`upstream/` untouched).

## Scope
Full line-by-line review of local X.509 v3 P-256 CA/leaf issuance, strict DER encoding helpers, SKI/AKI handling, RFC 5958/5915 PKCS#8 encoding, and PEM armoring.

## What Was Verified
- **DER encoding:** `xw_len` and `xw_close` emit shortest-form lengths; `xw_serial_start` + `xw_push_serial` enforce positive minimal-encoded integers with `0x00` sign pad when MSB is set; `XW_KU_CA` / `XW_KU_EE` use minimal unused-bit counts.
- **Name & validity validation:** `xw_check_name` rejects empty, `> 64`-byte, invalid UTF-8, and embedded-`NUL` CNs. `xw_push_time` chooses `UTCTime` for `1950 <= year < 2050` and `GeneralizedTime` otherwise.
- **Leaf issuance policy:** Empty subject with critical SAN (`RFC 5280 §4.2.1.6`); `xw_check_ca` enforces strict `Cert.parse`, `x509_issuer_policy(ca, 0)`, and constant-time `ct_eq` matching `ca_key` to the CA's P-256 public key.
- **PKCS#8 byte layout:** Manually verified `p256_pkcs8` fixed 138-byte ASN.1 lengths (`30 81 87` outer → `04 6d` octet string → `30 6b` ECPrivateKey = `3 + 34 + 70 = 107`).
- **Key validation & wiping:** `xw_check_key` validates `1 <= d < n` before `p256_public_into` (prevents `ec_scalar_accepted` trap). `cert_ca_p256` uses `defer authority.wipe()`. `cert_leaf_p256` uses `defer zeroize_bytes(mut ca_pub)`. `p256_pkcs8_pem` wipes `der` with `Wipe.wipe_in_place`.

## Notes (No Bugs Found)
- **N-01 (existing, Info / Defense-in-Depth):** `key`, `ca_key`, and `leaf_key` (`[u8; 32]`) are passed by value into `cert_leaf_p256`, `p256_pkcs8`, `p256_pkcs8_pem`, `xw_check_key`, `xw_check_ca`, and `xw_finish_signed`.
- **Minor local-only edge note:** `xw_push_time` converts `dt.date.year` via `.to_u64()`; a negative (pre-year-0) timestamp would wrap to a huge `u64` and emit truncated digits. Issuance is local-only (no peer input).

## Verdict
**0 bugs found.**
