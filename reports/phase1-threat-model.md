# Phase 1 — Threat Model & Secret Lifecycle Trace

Prepared against frozen commit `3ccefec60fd0af105fd8d37257fc1477d52e45b1` (P0 + P1 scope).
All upstream items noted below are **review targets**, not confirmed findings.

---

## 1. Threat Actors & Capabilities

| Actor | Capabilities | Primary Security Goals Violated If Broken |
|---|---|---|
| **Active network attacker (MITM)** | Drops, injects, reorders, replays, truncates, fragments to 1-byte reads, modifies TLS records/handshake messages/cert chains; sends malformed alerts or `KeyUpdate` floods | Confidentiality, integrity, authentication, downgrade protection, availability (remote trap/panic DoS) |
| **Remote timing attacker** | Measures response latency across repeated handshakes, signing operations, or record opens | Private key recovery (RSA/ECDSA/Ed25519), ECDHE secret leakage, tag/padding oracle |
| **Local co-tenant** | Observes cache/branch timing and microarchitectural side channels on shared hardware (within stated non-Spectre limits) | Key extraction via secret-dependent branches, memory indices, or division |
| **Malicious cert / key / PEM input** | Supplies crafted X.509 chains, ASN.1 DER, SANs, name constraints, PKCS#8/PKCS#1/SEC1 PEM keys | Auth bypass, host-impersonation, parser trap/crash, path-building CPU blowup |
| **Resource-exhaustion attacker** | Sends max-size/fragmented records, repeated idle/user-canceled alerts, `KeyUpdate` floods, deep/cyclic cert graphs, huge DER lengths | Memory/CPU exhaustion, unbounded `tx` buffer growth, deadlock/stall |

**Out of scope / non-goals:** TLS 1.2 and earlier, session resumption, 0-RTT, mTLS, OCSP/CRL, `--dev` / `--opt 0` / BIR VM builds, Spectre-class speculative execution, CPU frequency/port contention, hardware fault injection (beyond verifying Bellcore CRT check).

---

## 2. Trust Boundaries & TCB

1. **Untrusted wire / inputs:** All peer TLS records, handshake flights, alerts, X.509 certs, PEM/DER keys, and hostnames.
2. **Caller boundary:** `pkg/tls` is sans-I/O and requires callers to supply:
   - Fresh 32-byte OS-CSPRNG `seed: [u8; 32]` per handshake
   - Accurate `now: std.time.Timestamp`
   - Complete flushing of `tx` alerts on error and abort on EOF before `close_notify`
   - Note: `pkg/tls/package.blood` declares `caps: [.Fs]` (widened from `std.sys.TlsRoots`; only `TrustStore.system()` requests `std.sys.TlsRoots`).
3. **Compiler / hardware TCB:** Release LLVM backend + Clang `21.1.8` + LLD + hand-authored LLVM IR emitters (`compiler/llvm/crypto/{aes_gcm,sha256,sha256_avx2,sha512,probes}.blood`) + CPUID/HWCAP dispatch.
4. **OS TCB:** `std.sys.Random` (`getentropy` / `BCryptGenRandom`), OS root stores (`std/sys/{tls_roots,darwin_tls_roots,pal/win/tls_roots}.blood`), libc, kernel, CPU.

---

## 3. Secret Lifecycle Trace (Creation → Use → Wipe)

| Secret | Creation | In-Flight Use | Wipe Mechanism | Phase 2 Hotspots to Verify |
|---|---|---|---|---|
| **Handshake `seed: [u8; 32]`** (client) | Caller supplies to `TlsHandshake.client` / `Client.handshake` (`pkg/tls/handshake.blood:840,852`) | `HelloPlan.seed` → `seed_bytes` / `hs_private_into` (`handshake.blood:331,343,429,431,488`; `wire.blood:261,290`) | `zeroize_bytes(mut st.plan.seed)` (`wire.blood:272`); `hs_wipe_plan` (`client.blood:358`) | Check `client.blood:332` (`let wiped = s.plan.seed` — bitwise copy?) and verify every error/trap path before `wire.blood:272` wipes `plan.seed` |
| **Handshake `seed: [u8; 32]`** (server) | Caller supplies to `TlsServer.handshake` (`server.blood:62`) | `ServerHello.seed` → `srv_random`, `hs_private_into`, `sign_seed` (`server.blood:126,166,184,223-226`) | `zeroize_bytes(mut h.seed)` / `zeroize_bytes(mut hello.seed)` / `zeroize_bytes(mut sign_seed)` (`server.blood:74,111,232,369,417`) | **High priority:** `server.blood:223-232` copies `hello.seed` to `sign_seed`, passes by value into `srv_push_certificate_verify_signed`, and calls `zeroize_bytes(mut sign_seed)` *after* `?` (not `defer`) — check if error path leaks `sign_seed` or inner copy |
| **Ephemeral ECDHE private scalars (X25519 / P-256)** | `hs_private_into` (`handshake.blood:343`) | `x25519` (`std/crypto/x25519.blood`), `p256_public` / `p256_shared` (`pkg/tls/ecdsa.blood`, `p256.blood`) | `std.mem.volatile_zero` / `p256_wipe4` / `ec_wipe_int` | Check `defer` coverage vs. trapping `requires` (`ec_scalar_accepted`) and `x25519` stack copies |
| **KeySchedule secrets (`early`, `handshake`, `master`, traffic secrets)** | `KeySchedule` (`pkg/tls/handshake.blood:584,621`) | `hkdf_extract` / `hkdf_expand_label` / `derive_secret` | `WipeGuard` + `tls.internal.disarm_wipe_guard` (`ct.blood:23-32`, `handshake.blood:597`) | Confirm no path drops/overwrites secret before wipe; inspect `Secret` copies on move |
| **Record layer keys & IVs (`AeadKey`, `HalfConn`)** | `HalfConn.from_secret` (`record.blood`), `AeadKey` (`aead.blood:25`) | `AesGcmKey` / `chacha20_poly1305_{seal,open}` (`std/crypto/`) | `WipeGuard` + `std.crypto.Wipe` + `Session.mark_failed` (`client.blood:580`, `io/stream.blood:241,491,500`) | Verify stitched `chacha20_poly1305_open` wipes spare tail on *all* error paths including traps; check `AeadKey` copy semantics |
| **Hash / HMAC states (`Sha2`, `Hmac`)** | `pkg/tls/sha2.blood` | Transcript hashing, HKDF, `Finished` | `WipeGuard` + `volatile_zero` (`std/crypto/sha256.blood`, `sha512.blood`) | Confirm AVX2 double-buffered message schedules (`sha256_avx2.blood`) wipe on every exit |
| **Long-term signing keys (`ServerKey`: Ed25519, ECDSA, RSA)** | `ServerIdentity.from_pem` (`pkg/tls/server_config.blood`) | `sign.blood` (RFC 6979), `rsa_sign.blood` (CRT + blinding), `ed25519.blood` | `WipeGuard` + `rsa_ct_wipe` + `volatile_zero_slice` | Check `ServerKey.secret` handling, PEM/DER decode scratch buffers on parse failure, and RSA blinding seed derivation |
| **Decrypted plaintext buffers** | `HalfConn.open` / `client.blood` | `plain` `Bytes` buffer | `truncate_zeroize` (`client.blood:499,519,529,548,552,555`) | Confirm no unauthenticated plaintext escapes on `BadTag` or trap |
| **Caller entropy (`std.sys.Random`)** | `pkg/http/tls/native_tls/transport.blood:149` (`draw_seed`) | Passed into `TlsHandshake.client`, then `zero_seed(mut seed)` (`provider.blood:58,71,92,110`) | `raw_seed.zeroize()` + `zero_seed(mut seed)` | Audit *all* in-repo callers of `TlsHandshake.client`, `TlsServer.handshake`, `Handshake.{client,server}` for freshness, error handling, fork/retry reuse |

## 4. Blood-Specific Risk Surface
1. **Runtime traps skip `defer`:** `bounds_check`, `integer_overflow`, `division_by_zero`, `shift_out_of_bounds`, and `requires`/`ensures` traps bypass `defer` wipes and can act as remote DoS if reachable from peer input.
2. **`@overflow(wrap)` functions:** Must verify every wrapping operation is intentional and never hides length/counter overflow.
3. **Implicit copies of `@derive(Copy)` structs:** Phase 0 `blood lint` flagged large `@derive(Copy)` structs including `std.crypto.{EdPoint,EdCached,EdDecoded,EdNiels,EdP1P1,EdP2}` and `tls.{EcCurve,EcDomain,EcMod,P384Aff,Verified,X509Link}`. Confirm whether any hold secret data left unwiped on stack.
4. **Ownership checker gaps:** Upstream `.github/SECURITY.md` explicitly warns the ownership checker is early pre-alpha and accepts some unsafe programs. Watch specifically for aliasing/double-free/use-after-wipe around key buffers.
