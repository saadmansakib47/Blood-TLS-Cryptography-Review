# Baseline Environment

This document records the frozen upstream commit and the review environment per Hard Rule #1.

## Frozen Target
- **Repository:** `https://github.com/anomalyco/blood` (submodule at `upstream/`)
- **Frozen Commit SHA:** `3ccefec60fd0af105fd8d37257fc1477d52e45b1`
- **Commit Date:** `2026-12-23 12:31:41 -0400`
- **Commit Subject:** `ci(release): build and publish Windows archive automatically in compiler-release.yml (#1504)`

## Host & Execution Environment
- **Host OS:** Microsoft Windows 10 Pro (`10.0.19045`, Build 19045)
- **Host Git:** `2.39.2.windows.1`
- **Execution Environment:** WSL2 — Ubuntu `26.04.1 LTS`
- **Kernel:** `6.18.40.1-microsoft-standard-WSL2 #1 SMP PREEMPT_DYNAMIC Fri Jul 31 22:12:15 UTC 2026 x86_64 GNU/Linux`
- **CPU:** AMD Ryzen 5 5600 6-Core Processor (`x86_64`, 12 logical CPUs)
- **Notable CPU Flags:** `aes`, `vaes`, `pclmulqdq`, `vpclmulqdq`, `sha_ni`, `avx2`, `bmi1`, `bmi2`, `adx`, `rdrand`, `rdseed`
- **Memory (WSL2):** `5.8 GiB` RAM, `2.0 GiB` Swap

> **Note (Hard Rule #2):** Work is running in a local WSL2 Ubuntu distribution rather than an isolated disposable VM. Avoid placing personal credentials, SSH keys, or tokens inside this environment; test only against `localhost`.

## Tool Versions (WSL2)
| Tool | Version / Status |
|---|---|
| `git` | `2.53.0` |
| `python3` | `3.14.4` |
| `openssl` | `3.5.5 27 Jan 2026` |
| `clang` | `Ubuntu clang version 21.1.8 (6ubuntu1)` |
| `ld.lld` | `Ubuntu LLD 21.1.8 (compatible with GNU linkers)` |
| `llvm-objdump` | `Ubuntu LLVM version 21.1.8` |
| `gcc` | `gcc (Ubuntu 15.2.0-16ubuntu1) 15.2.0` |
| `objdump` | `GNU objdump (GNU Binutils for Ubuntu) 2.46` |
| `valgrind` | `valgrind-3.26.0` |
| `go` | `go1.26.8 linux/amd64` |
| `jq` | `jq-1.8.1` |
| `blood` (seed) | `blood 0.0.19 (#5e13f0cd, store vintage #c0ae8ad1)` |
| `docker` | `Docker version 29.1.3, build 29.1.3-0ubuntu4.1` |
| `binsec` | `binsec/binsec@sha256:09b9e4387d108777ded752dbb6ba3887dff2126656563c03db8c464e55bcd819` (`dfe4739`, `bitwuzla:native`) |

*(Update this table once toolchains and the Blood compiler seed are installed in Step 0.4.)*

## Repository Layout
- `upstream/` — git submodule pinned to the frozen commit SHA (read-only; never modified)
- `baseline/` — environment metadata, doc verification, known-issues register, Phase 0 report
- `baseline/logs/` — raw baseline suite reproduction logs (sanitized before commit)
- `harnesses/` — review harnesses written outside `upstream/`
- `scripts/` — reproducible scripts for building and running review suites
- `reports/` — non-sensitive coverage matrices and post-fix/public reports

*Note: Suspected vulnerabilities, PoCs, crashing inputs, and draft advisories must never be stored in this public repository (Hard Rule #4).*
