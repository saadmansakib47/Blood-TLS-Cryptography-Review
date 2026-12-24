# v2 Review #3 — OS TLS Root Loaders (Lines 1–1,673 Total)

Frozen commit: `3ccefec60fd0af105fd8d37257fc1477d52e45b1` (`upstream/` untouched).

## Scope
Full line-by-line review of:
- `std/sys/tls_roots.blood` (229 lines)
- `std/sys/darwin_tls_roots.blood` (334 lines)
- `std/sys/pal/win/tls_roots.blood` (1,110 lines)

## What Was Verified
- **`std/sys/tls_roots.blood` (POSIX / Android):** Enforces `MAX_TLS_ROOT_DIR_FILES = 4096` and `MAX_TLS_ROOT_DIR_BYTES = 16 MiB`; rejects entry names containing `/`; fails closed on non-absence directory errors so Android 14+ Conscrypt APEX failures cannot downgrade to `/system/etc/security/cacerts`.
- **`std/sys/darwin_tls_roots.blood` (macOS Keychain):** Serialized via `ROOT_DARWIN_TLS_LOCK`; pinned absolute framework paths with `RTLD_LAZY|RTLD_LOCAL`; avoids `SecTrustCopyAnchorCertificates`; enforces caps (`4096` certs, `1 MiB` DER, `256` trust entries); rejects `TrustAsRoot` (2) as a root grant; scans all entries so `Invalid`/`Deny` override `Trust`; fails closed on unreadable/oversized certs so a `Deny` rule cannot be hidden; returns canonically sorted `denied` list.
- **`std/sys/pal/win/tls_roots.blood` (Windows CryptoAPI):** Loads `crypt32.dll` from `System32`; opens `"ROOT"` read-only first to prove `CERT_STORE_PROV_SYSTEM_W` exists before loading optional `"Disallowed"` (`CURRENT_USER` + `LOCAL_MACHINE`); checks all 7 distrust/restriction properties (`104`, `19`, `122`, `126`, `84`, `127`, `128`) fail-closed; strict DER `SEQUENCE OF OID` + X.690 §8.19.2 check on props `122`/`127`; overflow-safe bounds checks on OS-returned `CERT_ENHKEY_USAGE` pointer table and `strnlen` scan; fails closed on malformed/oversized X.509 entries in `"Disallowed"`.

## Notes
- **N-05 (`PLAUSIBLE` — Info / Defense-in-Depth, `std/sys/pal/win/tls_roots.blood:836-847`):** In `win_query_cert_eku`, an empty/overlong (`>= 128` bytes) or non-UTF-8 EKU OID string triggers `continue` instead of returning `WinEkuProp.Error`. If all OIDs are skipped, it fails closed (`DisabledAll`), but if a malformed OID sits alongside `serverAuth`, the malformed entry is ignored rather than failing closed. Requires a corrupted local OS trust-store entry.
- **Minor non-security note:** `darwin_der_seen` is `O(n^2)` over deduplicated certs (bounded by `DARWIN_MAX_ROOT_CERTS = 4096`).

## Verdict
**0 bugs found** (1 minor local-store fail-closed defense-in-depth note `N-05`).
*(Reminder: macOS and Windows loaders were reviewed statically only; dynamic testing ran on Linux x86-64.)*
