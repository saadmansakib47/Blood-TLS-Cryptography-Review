# Phase 2 — Manual Review Report

Frozen commit: `3ccefec60fd0af105fd8d37257fc1477d52e45b1` (`upstream/` untouched).
No exploit scripts or PoCs are included. Every item is labeled `CONFIRMED`, `PLAUSIBLE`, or `REJECTED` per Hard Rule #5.

---

## 1. Summary of Areas Reviewed

| Area | Files Inspected | Verdict |
|---|---|---|
| **Server handshake & seed lifecycle** | `pkg/tls/handshake/server.blood`, `pkg/tls/handshake/server_wire.blood` | Clean error-path wipes on `sign_seed`, `client_hs_secret`, `server_hs_secret`, `read_secret`, `write_secret`, `protected`, `digest`, `signed_buf`; by-value `seed` copies noted (N-01) |
| **Client handshake, HRR & seed lifecycle** | `pkg/tls/handshake/client.blood`, `pkg/tls/handshake/wire.blood`, `pkg/tls/handshake.blood` | Clean: `hs_end_sent` wipes `s.plan.seed` before returning copy; `hs_shared_into` uses `defer zeroize_bytes(mut k)`; HRR rejects double-HRR, missing `key_share`+`cookie`, trailing bytes, same-group retry, and cipher change |
| **Record layer & `@overflow(wrap)`** | `pkg/tls/record.blood` | Clean: `HalfConn.open` verifies record header, `RECORD_READ_LIMIT` (`2^24`), `RECORD_MAX_CIPHER`, AEAD tag before releasing plaintext, `RECORD_MAX_INNER`, and `truncate_zeroize` on failure; `rec_last_nonzero` uses branchless SIMD + overlapping tail read + `rec_ct_msb_u64` |
| **ChaCha20-Poly1305 stitched open** | `std/crypto/chacha20_poly1305.blood` | Clean: `chacha20_poly1305_open` compares tag with `ct_eq16` and calls `out.truncate_zeroize(start)` on `BadTag` before returning; `chacha20_poly1305_open_into` wipes full `out` on `BadTag` |
| **ECDSA P-256/P-384 signing (RFC 6979)** | `pkg/tls/sign.blood` | Clean: `SignNonce` uses one-shot `hmac_into` into wiped fixed stack scratch (`defer zeroize_bytes`), wipes `k`, `r`, `s`, `e`, `h1`, `rb`, `sb`, `nonce` on exit |
| **RSA-PSS CRT signing & blinding** | `pkg/tls/rsa_sign.blood` | Clean: full mod-`n` base blinding before mod-`p`/mod-`q` reduction, per-half exponent blinding, Bellcore fault check (`rsa_ct_pub_modpow_into` + `ct_eq_fixed`), candidate signature wiped on failure, `defer rsa_ct_wipe` on 24 limb buffers; minor seed domain-separation note (N-02) |
| **Strict DER & X.509 path validation** | `pkg/tls/der.blood`, `pkg/tls/x509.blood`, `pkg/tls/x509/verify.blood`, `pkg/tls/x509/name.blood` | Clean: non-critical `BasicConstraints` with `cA=TRUE` rejected for `X509Role.Peer` (`x509.blood:599`); unknown critical extensions (incl. `PolicyConstraints`) rejected (`x509.blood:370,563`); root & intermediate EKUs enforced (`verify.blood:509-562`); path-building bounded by `X509_MAX_DEPTH` and `X509_SIGNATURE_BUDGET`; wildcard/SAN matching strict |
| **Entropy & all in-repo TLS seed callers** | `std/rand.blood`, `pkg/http/tls/native_tls/{provider,transport}.blood`, `pkg/http/h1/socket.blood`, `pkg/pg/transport.blood`, `pkg/redis/transport.blood` | Clean: all 4 non-test callers draw fresh 32-byte seeds from `std.sys.Random` (`getentropy`/`BCryptGenRandom`), check length/errors, and wipe caller buffers on ok and error exits |

---

## 2. Observations & Hardening Notes (Not High-Severity Vulnerabilities)

### N-01 — By-value `[u8; 32]` seed and scalar copies across call boundaries (`PLAUSIBLE` — Info / Defense-in-Depth)
- **Status:** Known architectural caveat documented in `std/crypto/README.md` (*"Copies can also remain in registers, spill slots or a caller's stack"*); recorded here with exact call sites.
- **Evidence:**
  - `pkg/tls/handshake.blood:331,343,361` (`seed_bytes`, `hs_private_into`, `hs_share_into`) take `seed: [u8; 32]` or `k: [u8; 32]` by value.
  - `pkg/tls/handshake/server.blood:126,223-226` (`srv_random`, `sign_seed` copied from `hello.seed` and passed by value into `srv_push_certificate_verify_signed`).
  - `pkg/tls/io/stream.blood:70,76` (`Handshake.server_manual`, `Handshake.client_manual`) take `seed: [u8; 32]` by value (explicitly noted at `pkg/pg/transport.blood:510`).
  - `pkg/tls/rsa_sign.blood:1025,1039` (`rsa_pss_sign`, `rsa_pss_sign_message_secret`) pass `blind_seed` / `seed` by value into `rsa_crt_sign`.
- **Impact:** Local memory-disclosure / post-free stack residual risk if an attacker can read freed stack frames. No remote exposure.
- **Suggested minimal fix:** Pass `seed: [u8; 32]` / `k: [u8; 32]` by `mut` reference (or `Secret32`) so the callee can wipe the single canonical slot, consistent with `hs_shared_into`.

### N-02 — `rsa_pss_sign_message_secret` reuses raw handshake `seed` for both PSS salt and CRT blinding (`PLAUSIBLE` — Info / Defense-in-Depth)
- **Evidence:** `pkg/tls/rsa_sign.blood:1039-1047`:
  ```blood
  rsa_pss_salt_into(seed, hash, digest[0..n], mut salt[0..n])
  rsa_pss_sign_secret(secret, hash, digest[0..n], salt[0..n], seed)?
  ```
- **Analysis:** Outputs are cryptographically separated (`rsa_pss_salt_into` uses `HKDF-Expand` with PRK=`seed`, while `rsa_crt_sign:871-876` uses `HKDF-Extract` with salt=`seed` and IKM=`SHA256(secret || em)`). No exploit identified when `seed` is fresh OS entropy.
- **Suggested minimal fix:** Derive a dedicated blinding subkey via `seed_bytes(seed, "rsa blind")` for clearer domain separation.

### N-03 — `defer` wipes absent for `private`, `client_hs_secret`, `server_hs_secret`, `sign_seed` in `srv_start_flight` (`PLAUSIBLE` — Info / Defense-in-Depth)
- **Evidence:** `pkg/tls/handshake/server.blood:165-278`: `signed_buf` and `digest` use `defer zeroize_bytes(...)`, whereas `client_hs_secret`, `server_hs_secret`, `read_secret`, `write_secret`, and `sign_seed` use explicit wipe calls after branches.
- **Analysis:** Checked-error paths (`?`, `BadSignature`) do wipe properly (`sign_ok == false` branch wipes all of them, and `hs_shared_into` uses `defer zeroize_bytes(mut k)`). However, any unexpected runtime trap (`bounds_check`, `integer_overflow`) would skip post-call wipes—and even `defer` is skipped on runtime traps in Blood.
- **Suggested minimal fix:** Keep all trap-reachable checks validated before deriving secrets, and add `defer` wipes consistently for local secret buffers.

---

## 3. Phase 0 Known-Issue Challenges Resolved in Phase 2
1. **Non-critical `BasicConstraints` (`xfail.tsv`):** Confirmed restricted to trust anchors; `X509Role.Peer` rejects it (`x509.blood:599`). → **`REJECTED` as a bypass.**
2. **Critical `PolicyConstraints` (`skips.tsv`):** Confirmed rejected as `CertError.UnknownCriticalExtension` (`x509.blood:370,563`). → **`REJECTED` as a bypass.**
3. **Root EKU (`xfail.tsv`):** Confirmed anchors without `serverAuth`/`anyExtendedKeyUsage` are rejected (`verify.blood:539-540`), and intermediates without `serverAuth` are rejected (`verify.blood:561-562`). → **`REJECTED` as a bypass.**
4. **Leading-dot DNS name constraint (`xfail.tsv`):** Confirmed `x509_dns_within` (`name.blood:519-525`) requires `cut > 0` for leading-dot bases; does not match bare parent. → **`REJECTED` as a widening bypass.**
5. **Path-building DoS at depth 8 (`skips.tsv`):** Confirmed bounded by both `X509_MAX_DEPTH` and `X509_SIGNATURE_BUDGET` (`verify.blood:710,762`). → **`REJECTED` as unbounded DoS.**
6. **Stitched ChaCha20-Poly1305 open spare-tail release:** Confirmed `truncate_zeroize(start)` executes on `BadTag` before returning (`chacha20_poly1305.blood:1688`). → **`REJECTED` as unauthenticated plaintext release.**

---

## 4. Not Yet Manually Reviewed (Carry Forward)
- Full line-by-line review of `pkg/tls/mont.blood`, `pkg/tls/p256.blood`, `pkg/tls/ecdsa.blood`, `std/crypto/ed25519.blood`, `std/crypto/aes_gcm.blood`, `std/crypto/aes.blood`, `compiler/llvm/crypto/*` (P1), `std/sys/{darwin,pal/win}/*tls_roots*.blood`, and `pkg/tls/x509/write.blood`.
- These remain tracked for dynamic/property/differential testing (Phase 3) and side-channel/disassembly verification (Phase 4).
