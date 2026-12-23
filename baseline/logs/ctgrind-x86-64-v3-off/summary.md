## Crypto `ctgrind` — FAIL

- **CPU:** `x86-64-v3` · **LTO:** `off` · **Runtime:** `BLOOD_RT_NOCACHE=1 BLOOD_RT_SCRUB=1`
- **Integer `div`/`idiv` (x86-64):** `div=0`, `idiv=0`, violations `0` (zero allowlisted)
- **Integer `udiv`/`sdiv` (aarch64):** `udiv=0`, `sdiv=0`, violations `0` (zero allowlisted)

| Check | Status | Detail |
|---|---|---|
| `lint-driver` | PASS | exit 0 |
| `test-driver` | PASS | exit 0 |
| `lint-harness` | PASS | exit 0 |
| `build` | PASS | exit 0 |
| `native-guard` | PASS | exit 3 (refused outside Valgrind) |
| `selftest-branch-leak` | PASS | exit 42 (1/1 context, branch taint) |
| `selftest-mem-leak` | PASS | exit 42 (1/1 context, address taint) |
| `crypto-tls-all` | PASS | exit 0 (33 suites, 0 Memcheck errors) |
| `objdump-div` | PASS | std.crypto=296/109405, tls=154/61720, harness=46/45783 (syms/insns); div=0, idiv=0 (0 violations) |
| `objdump-arm64-div` | PASS | std.crypto=662/131637, tls=289/57283, harness=54/52706 (syms/insns); udiv=0, sdiv=0 (0 violations) |

### Tracked Pre-Existing CT Findings (baseline-gated)

| Suite | Status | Valgrind Summary | Location | Root Cause |
|---|---|---|---|---|
| `tls-ec-mul` | FAIL | ERROR SUMMARY: 3 errors from 3 contexts (suppressed: 0 from 0) | `pkg/tls/ecdsa.blood (ec_scalar_accepted in p256.blood ec_p256_mul/ec_p256_mul_gen and ecdsa.blood ec_p384_mul)` | ec_scalar_accepted requires check on 1 <= d < n lacks declassification hook; 0 errors inside ec_point_mul/ec_mod_inv_scratch |
| `tls-ecdsa-sign` | KNOWN_ISSUE | ERROR SUMMARY: 16 errors from 16 contexts (suppressed: 0 from 0) | `pkg/tls/ecdsa.blood, pkg/tls/sign.blood (SignNonce, ecdsa_*_sign_inner, sign_der_integer)` | scalar/nonce range checks, RFC 6979 r/s==0 retry, and public DER (r,s) serialization lack declassification hooks; 0 errors in ladder/inversion |
| `tls-rsa-pss` | KNOWN_ISSUE | ERROR SUMMARY: 44 errors from 44 contexts (suppressed: 0 from 0) | `pkg/tls/rsa_sign.blood (rsa_private_validate incl. inlined rsa_ct_is_zero, rsa_pss_sign_secret, rsa_crt_sign n0inv); mont.blood (mont_n0inv); rsa.blood (rsa_below)` | load-time rsa_private_validate and mont_n0inv requires, plus sign-time n0inv check and Bellcore fault check; 0 errors in rsa_ct_probable_prime, rsa_ct_exp_mod, rsa_ct_mod_bits, or CRT blinding |
| `tls-record-open` | KNOWN_ISSUE | ERROR SUMMARY: 1586 errors from 55 contexts (suppressed: 0 from 0) | `pkg/tls/record.blood (HalfConn.open for AES-128-GCM, AES-256-GCM, ChaCha20-Poly1305); std/crypto/{aes_gcm,chacha20_poly1305}.blood via AeadKey.open; std/bytes.blood via HalfConn.open/copy_open_output` | single-bit AEAD tag checks, post-auth padding-index decode/truncation, and post-audit copy_open_output reads; 0 errors in rec_last_nonzero |

### Failure excerpt: `tls-ec-mul`

```
==14863== Memcheck, a memory error detector
==14863== Copyright (C) 2002-2024, and GNU GPL'd, by Julian Seward et al.
==14863== Using Valgrind-3.26.0 and LibVEX; rerun with -h for copyright info
==14863== Command: /tmp/blood-ctgrind-stage-14636-0/ctgrind_harness --known-tls-ec-mul
==14863== Parent PID: 14636
==14863== 
==14863== Conditional jump or move depends on uninitialised value(s)
==14863==    at 0x405E6D4: tls.ec_scalar_accepted (ecdsa.blood:459)
==14863==    by 0x405E6D4: blood$tls_tls.ec_p256_mul_gen$749ec618606af752d16b2e0097de2ac2 (p256.blood:486)
==14863==    by 0x40A4785: tls.p256_public_into (ecdsa.blood:76)
==14863==    by 0x40A4785: tls.p256_public (ecdsa.blood:91)
==14863==    by 0x40A4785: blood$ctgrind_harness_ctgrind_harness.audit_tls_ec_mul_03ec3134d416b3e$ca1413013a2b7ac664bc6b3b3543f23a (tls.blood:450)
==14863==    by 0x413D4E7: main (in /tmp/blood-ctgrind-stage-14636-0/ctgrind_harness)
==14863==  Uninitialised value was created by a client request
==14863==    at 0x413D558: blood_ctgrind_poison (in /tmp/blood-ctgrind-stage-14636-0/ctgrind_harness)
==14863==    by 0x40A4725: blood$ctgrind_harness_ctgrind_harness.audit_tls_ec_mul_03ec3134d416b3e$ca1413013a2b7ac664bc6b3b3543f23a (tls.blood:448)
==14863==    by 0x413D4E7: main (in /tmp/blood-ctgrind-stage-14636-0/ctgrind_harness)
==14863== 
==14863== Conditional jump or move depends on uninitialised value(s)
==14863==    at 0x40A4E1D: tls.ec_scalar_accepted (ecdsa.blood:459)
==14863==    by 0x40A4E1D: tls.ec_p256_mul (p256.blood:530)
==14863==    by 0x40A4E1D: tls.p256_shared_into (ecdsa.blood:133)
==14863==    by 0x40A4E1D: tls.p256_shared (ecdsa.blood:151)
==14863==    by 0x40A4E1D: blood$ctgrind_harness_ctgrind_harness.audit_tls_ec_mul_03ec3134d416b3e$ca1413013a2b7ac664bc6b3b3543f23a (tls.blood:459)
==14863==    by 0x413D4E7: main (in /tmp/blood-ctgrind-stage-14636-0/ctgrind_harness)
==14863==  Uninitialised value was created by a client request
==14863==    at 0x413D558: blood_ctgrind_poison (in /tmp/blood-ctgrind-stage-14636-0/ctgrind_harness)
==14863==    by 0x40A4BDB: blood$ctgrind_harness_ctgrind_harness.audit_tls_ec_mul_03ec3134d416b3e$ca1413013a2b7ac664bc6b3b3543f23a (tls.blood:458)
==14863==    by 0x413D4E7: main (in /tmp/blood-ctgrind-stage-14636-0/ctgrind_harness)
==14863== 
==14863== Conditional jump or move depends on uninitialised value(s)
==14863==    at 0x40666F1: tls.ec_scalar_accepted (ecdsa.blood:459)
==14863==    by 0x40666F1: blood$tls_tls.ec_p384_mul$6ab57b77d375767783a11d8a7ad59e7e (ecdsa.blood:910)
==14863==    by 0x40A6EF8: tls.p384_public_into (ecdsa.blood:100)
==14863==    by 0x40A6EF8: tls.p384_public (ecdsa.blood:116)
==14863==    by 0x40A6EF8: blood$ctgrind_harness_ctgrind_harness.audit_tls_ec_mul_03ec3134d416b3e$ca1413013a2b7ac664bc6b3b3543f23a (tls.blood:472)
==14863==    by 0x413D4E7: main (in /tmp/blood-ctgrind-stage-14636-0/ctgrind_harness)
==14863==  Uninitialised value was created by a client request
==14863==    at 0x413D558: blood_ctgrind_poison (in /tmp/blood-ctgrind-stage-14636-0/ctgrind_harness)
==14863==    by 0x40A6E61: blood$ctgrind_harness_ctgrind_harness.audit_tls_ec_mul_03ec3134d416b3e$ca1413013a2b7ac664bc6b3b3543f23a (tls.blood:470)
```
