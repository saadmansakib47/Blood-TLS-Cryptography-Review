#!/usr/bin/env bash
set -eu

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SRC="$REPO_ROOT/upstream"
LOGS="$REPO_ROOT/baseline/logs"
CT_LOGS="$LOGS/ctgrind-x86-64-v3-off"
OUT_LOG="$LOGS/phase4-side-channel-checks.log"
DUMP="/tmp/audit-dump-x64v3-full"

export PATH="${BLOOD_SEED_DIR:-$HOME/.cache/blood-seed}:$PATH"
export BLOOD_CC="${BLOOD_CC:-$(command -v clang)}"

mkdir -p "$LOGS"
: > "$OUT_LOG"

{
  echo "=== Phase 4.1: Raw log inspection of 4 capped ctgrind suites ==="
  python3 - "$CT_LOGS" << 'PYEOF'
import pathlib, re, sys
base = pathlib.Path(sys.argv[1])
for name in ["tls-ec-mul", "tls-ecdsa-sign", "tls-rsa-pss", "tls-record-open"]:
    p = base / f"valgrind-known-{name}.log"
    txt = p.read_text(encoding="utf-8", errors="replace")
    summary = [l.strip() for l in txt.splitlines() if "ERROR SUMMARY:" in l]
    blocks = re.split(r"==\d+==\s*\n", txt)
    top_frames = {}
    kinds = {}
    for b in blocks:
        m = re.search(r"==\d+== (Conditional jump|Use of uninitialised|Invalid read|Invalid write|Address[^\n]*)", b)
        if not m:
            continue
        k = m.group(1)
        kinds[k] = kinds.get(k, 0) + 1
        at = re.search(r"==\d+==    at 0x[0-9A-Fa-f]+: ([^\n]+)", b)
        if at:
            frame = at.group(1).strip()
            top_frames[frame] = top_frames.get(frame, 0) + 1
    print(f"\n--- {name} ---")
    print("  " + (summary[-1] if summary else "NO SUMMARY"))
    print("  kinds:", kinds)
    for f, c in sorted(top_frames.items(), key=lambda x: -x[1]):
        print(f"  [{c:2d}] {f}")
PYEOF

  echo ""
  echo "=== Phase 4.2: tools/tls-audit-dump.sh (x86-64-v3, LTO=full) ==="
  rm -rf "$DUMP"
  (cd "$SRC" && GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=safe.directory GIT_CONFIG_VALUE_0='*' ./tools/tls-audit-dump.sh --cpu x86-64-v3 --lto full "$DUMP")

  echo ""
  echo "--- SHA256SUMS verification ---"
  (cd "$DUMP" && sha256sum -c SHA256SUMS.txt | tail -n 10)

  echo ""
  echo "--- IR barrier & volatile memset counts ---"
  echo "asm sideeffect (black_box barriers): $(grep -rnE 'asm sideeffect' "$DUMP/ir/" | wc -l)"
  echo "llvm.memset.p0.i64 ... i1 true (volatile wipes): $(grep -rnE 'llvm\.memset\.p0\.i64.*i1 true' "$DUMP/ir/" | wc -l)"
  echo "exported ct_* text symbols: $(grep -E ' T _?ct_' "$DUMP/asm/binsec_harness.nm.txt" | wc -l)"

  echo ""
  echo "--- Disassembly metadata & crypto-symbol div/idiv check ---"
  cat "$DUMP/metadata.txt"
} 2>&1 | tee "$OUT_LOG"

echo "[phase4] finished -> $OUT_LOG"
