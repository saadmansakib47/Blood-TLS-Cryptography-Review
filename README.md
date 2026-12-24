# Blood TLS & Cryptography Security Review

Independent, AI-assisted security review of TLS 1.3, X.509 path validation, and core cryptography in [anomalyco/blood](https://github.com/anomalyco/blood) (MIT).

> **Disclaimer:** This repository documents an independent, AI-assisted review conducted with human phase-gate oversight. It is **not** a certified audit, and the target code is **not** claimed to be "audited", "secure", or "verified".

---

## Frozen Target
- **Upstream Submodule:** `upstream/` (`https://github.com/anomalyco/blood`, read-only)
- **Frozen Commit SHA:** `3ccefec60fd0af105fd8d37257fc1477d52e45b1` (`2026-12-23 12:31:41 -0400`)
- **Upstream `HEAD` Checked:** `cc880bc95b8085fd8150a29a127cb0514c46080f` (`45` commits ahead; `0` lines changed in `pkg/tls/`, `std/crypto/`, `std/rand.blood`, or `pkg/http/tls/`)

---

## Summary of Work Completed

| Phase | Deliverable | Key Outcome |
|---|---|---|
| **Phase 0 — Baseline** | [baseline/phase0-report.md](baseline/phase0-report.md) | Reproducible environment recorded; unit (`764/764`), Wycheproof (`15,068/15,068`), `x509-limbo` (`9,740/9,762`), BoGo (`236` passed, `20` `xfail`, `0` failed), and `ctgrind` (`33/33` fail-closed + 4 capped suites) reproduced. Caught `std/crypto` `20 → 22` doc drift. |
| **Phase 1 — Threat Model & Coverage** | [reports/phase1-threat-model.md](reports/phase1-threat-model.md), [reports/phase1-coverage-matrix.md](reports/phase1-coverage-matrix.md) | Secret lifecycle trace (creation → use → wipe) and ranked `requirement × file × test × gap` matrix across all P0 and P1 files. |
| **Phase 2 — Manual Review** | [reports/phase2-manual-review.md](reports/phase2-manual-review.md), [reports/phase2-deep-dive-math-aead.md](reports/phase2-deep-dive-math-aead.md) | Handshake/HRR/seed lifecycle, record layer, ChaCha20-Poly1305 stitched open, ECDSA/RSA-PSS signing, DER/X.509, entropy callers, plus full line-by-line review of `mont.blood`, `p256.blood`, and `aes_gcm.blood`. **0 High/Critical/Medium bugs found**; **3 Info / Defense-in-Depth notes (`N-01`–`N-03`)**; **6 baseline challenges rejected**. |
| **Phase 3 — Dynamic Testing** | [reports/phase3-dynamic-testing.md](reports/phase3-dynamic-testing.md) | Live loopback (`127.0.0.1`) differential & HRR matrices against **OpenSSL `3.5.5`** (`PASS=15 FAIL=0`) and **Go `1.26.8` `crypto/tls`** (`PASS=9 FAIL=0`), closing the disabled BoGo HRR gap. |
| **Phase 4 — Side Channels** | [reports/phase4-side-channels.md](reports/phase4-side-channels.md) | Raw-log inspection of all 4 capped `ctgrind` suites (`100%` contexts accounted for, incl. `gcm_open_hw`). `tools/tls-audit-dump.sh --cpu x86-64-v3 --lto full` verified `183` `asm sideeffect` barriers, `552` volatile wipes, `441` `ct_*` symbols, and zero integer division (`x86-64`/`aarch64`). **Targeted P0 `BINSEC/Rel`**: `49/49` passed (`20` P0 TLS targets `secure` + `29` negative controls `insecure`). |
| **Phase 5 & 6 — Final Report** | [reports/final-review-report.md](reports/final-review-report.md) | Consolidated professional report, upstream `HEAD` deduplication, findings register, and full scope/limitations. |
| **v2 — Extended Source Reviews** | [x509/write](reports/v2-01-x509-write.md), [aes](reports/v2-02-aes.md), [OS root loaders](reports/v2-03-os-root-loaders.md), [ecdsa](reports/v2-04-ecdsa.md), [ed25519](reports/v2-05-ed25519.md), [llvm/crypto](reports/v2-06-llvm-crypto.md) | Line-by-line/targeted review of `pkg/tls/x509/write.blood`, `std/crypto/aes.blood`, `std/sys/{tls_roots,darwin_tls_roots,pal/win/tls_roots}.blood`, `pkg/tls/ecdsa.blood`, `std/crypto/ed25519.blood`, and `compiler/llvm/crypto/*`. **0 bugs found**; added 1 minor local-store fail-closed note (`N-05`) and extended `N-01` sites. |

---

## Repository Layout

```text
.
├── upstream/          # Read-only git submodule pinned to frozen commit SHA
├── baseline/          # Environment metadata, doc verification, known issues, Phase 0 report
│   └── logs/          # Baseline suite summaries and logs (verbose BINSEC logs gitignored)
├── harnesses/
│   ├── interop_server/ # Standalone Blood TLS 1.3 loopback server harness
│   └── go_interop/     # Standalone Go crypto/tls differential client
├── scripts/           # Reproducible runners for every executed suite
├── reports/           # Phase 1–4 reports, deep-dive addendum, and final review report
├── .gitignore
└── .agentignore
```

---

## Reproducing Checks (WSL2 / Linux x86-64)

All commands run against a temporary copy of `upstream/` or `--network none` / `127.0.0.1` only. `upstream/` is never modified.

```bash
# Phase 0 baseline suites (unit, wycheproof, limbo, bogo, ctgrind)
bash scripts/run-phase0-suites.sh all

# Phase 3 OpenSSL 3.5.5 differential interop & HRR matrix
bash scripts/run-phase3-interop.sh

# Phase 3 Go crypto/tls differential interop & HRR matrix
bash scripts/run-phase3-go-interop.sh

# Phase 4 ctgrind raw-log inspection & tls-audit-dump.sh barrier check
bash scripts/run-phase4-checks.sh

# Phase 4 BINSEC/Rel (requires Docker and pinned binsec/binsec image)
bash scripts/run-binsec.sh selftest
```

---

## Notable Limitations
See [reports/final-review-report.md §6](reports/final-review-report.md#6-out-of-scope-items--limitations) for the complete list, including unexecuted coverage-guided fuzzing (`libFuzzer`/ASan), `TLS-Anvil`/`tlsfuzzer`, `rustls`, `dudect`, dynamic `arm64`, remaining non-TLS `BINSEC/Rel` targets, `ctgrind` matrix beyond `x86-64-v3`/`lto=off`, and Spectre-class leakage.
