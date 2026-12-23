# Phase 3 — Dynamic Testing Report

Frozen commit: `3ccefec60fd0af105fd8d37257fc1477d52e45b1` (`upstream/` untouched).
All dynamic tests ran strictly against `127.0.0.1` (Hard Rule #2).

---

## 1. OpenSSL 3.5.5 Differential Interop & HRR Matrix

Directly addresses the **M-05 (HRR)** gap identified in Phase 1 (13 BoGo HRR tests disabled because BoGo forces P-384).

- **Harness:** [harnesses/interop_server/main.blood](file:///e:/Projects/Blood_TLS_Cryptography_Audit/harnesses/interop_server/main.blood) (pure-Blood `pkg/tls` + `pkg/tls/io` server, loading an ephemeral ECDSA P-256 leaf/CA generated per run via `tls.ServerIdentity.from_pem`).
- **Runner:** [scripts/run-phase3-interop.sh](file:///e:/Projects/Blood_TLS_Cryptography_Audit/scripts/run-phase3-interop.sh)
- **Raw log:** [baseline/logs/phase3-openssl-interop.log](file:///e:/Projects/Blood_TLS_Cryptography_Audit/baseline/logs/phase3-openssl-interop.log)
- **Result:** **`PASS=15 FAIL=0`** (exit code `0`)

| Case | Result | What Was Verified |
|---|---|---|
| `TLS_AES_128_GCM_SHA256` × `{X25519, P-256, P-384:P-256, P-384:X25519}` | **4/4 PASS** | Direct handshake, HRR to P-256, HRR to X25519, ALPN `http/1.1`, SAN verification, app data (`blood-tls-ok`), `close_notify` |
| `TLS_AES_256_GCM_SHA384` × `{X25519, P-256, P-384:P-256, P-384:X25519}` | **4/4 PASS** | Same matrix under SHA-384 transcript & HRR `message_hash` |
| `TLS_CHACHA20_POLY1305_SHA256` × `{X25519, P-256, P-384:P-256, P-384:X25519}` | **4/4 PASS** | Same matrix under ChaCha20-Poly1305 |
| Wrong hostname (`wrong.test`) | **PASS (rejected)** | Hostname mismatch rejected |
| TLS 1.2 downgrade (`-tls1_2`) | **PASS (rejected)** | Legacy protocol version rejected |
| Unsupported group (`P-384` only) | **PASS (rejected)** | No common group rejected cleanly |

*Note on first run:* Initial run without `-ign_eof` failed 2 `X25519` cases (`unexpected eof while reading` from `s_client` closing stdin before reading `close_notify`). Adding `-ign_eof` (matching `pkg/tls/README.md`) resolved both with `15/15` passing.

*Bonus check:* Blood's linear ownership checker refused compilation of our harness until `tls.TlsServer` was explicitly closed via `defer server.close()` and `Shutdown` was consumed on every match arm.

---

## 2. Go `crypto/tls` (`go1.26.8`) Differential Interop Matrix (`127.0.0.1`)

- **Harness:** [harnesses/go_interop/main.go](file:///e:/Projects/Blood_TLS_Cryptography_Audit/harnesses/go_interop/main.go)
- **Runner:** [scripts/run-phase3-go-interop.sh](file:///e:/Projects/Blood_TLS_Cryptography_Audit/scripts/run-phase3-go-interop.sh)
- **Raw log:** [baseline/logs/phase3-go-interop.log](file:///e:/Projects/Blood_TLS_Cryptography_Audit/baseline/logs/phase3-go-interop.log)
- **Result:** **`PASS=9 FAIL=0`** (exit code `0`)

| Case | Result | Detail |
|---|---|---|
| Default (`X25519`/`P-256`), `X25519` only, `P-256` only | **3/3 PASS** | `TLS_AES_128_GCM_SHA256`, TLS 1.3, ALPN `http/1.1`, `blood-tls-ok` |
| HRR `P-384 → P-256`, HRR `P-384 → X25519` | **2/2 PASS** | `TLS_AES_128_GCM_SHA256`, TLS 1.3, ALPN `http/1.1`, `blood-tls-ok` |
| Wrong hostname (`wrong.test`) | **PASS (rejected)** | `x509: certificate is valid for example.test, not wrong.test` |
| Untrusted CA (empty `RootCAs`) | **PASS (rejected)** | `x509: certificate signed by unknown authority` |
| TLS 1.2 downgrade | **PASS (rejected)** | `remote error: tls: protocol version not supported` |
| Unsupported group (`P-384` only) | **PASS (rejected)** | `remote error: tls: handshake failure` |

---

## 3. Dynamic Suites Already Reproduced in Phase 0
- **Unit tests (`BLOOD_RT_SCRUB=1 BLOOD_RT_NOCACHE=1`):** `764/764` passed
- **C2SP Wycheproof:** `53` suites, `15,068` passed, `506` skipped, `0` failed
- **C2SP `x509-limbo`:** `9,762` run, `9,740` passed, `21` `xfail_false_accept`, `1` `xfail_false_reject`, `0` unexpected
- **BoringSSL BoGo:** `236` passed, `20` `xfail`, `0` failed, `0` `xpass`, `1,037` unimplemented, `6,826` disabled, `7,863` skipped

---

## 4. Not Tested in Phase 3 (Explicit Limitations)
- **Coverage-guided fuzzing (libFuzzer + ASan/UBSan):** Not run (`libclang-rt` fuzzer and ASan runtimes are not installed in WSL2; upstream's 5 harnesses are not public).
- **TLS-Anvil / tlsfuzzer:** Not installed or run.
- **`rustls/webpki` differential suite:** Not run (OpenSSL `3.5.5` and Go `1.26.8` executed).
- **Arithmetic big-integer property tests:** Not run (beyond Wycheproof/unit KATs).
- **Hostile-server harness against `pkg/tls` client:** Not run in this pass.
