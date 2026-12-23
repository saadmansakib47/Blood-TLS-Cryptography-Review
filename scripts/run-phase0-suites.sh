#!/usr/bin/env bash
set -u

SUITE="${1:-all}"
REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
UPSTREAM="$REPO_ROOT/upstream"
LOGS="$REPO_ROOT/baseline/logs"
SRC="/tmp/blood-upstream-copy"
export PATH="${BLOOD_SEED_DIR:-$HOME/.cache/blood-seed}:$PATH"
export BLOOD_CC="${BLOOD_CC:-$(command -v clang)}"

mkdir -p "$LOGS"

stage_src() {
  if [ ! -d "$SRC/pkg/tls" ]; then
    echo "Staging clean copy of upstream/ into $SRC..."
    rm -rf "$SRC"
    mkdir -p "$SRC"
    cp -a "$UPSTREAM/." "$SRC/"
    rm -rf "$SRC/.git"
  fi
}

run_unit() {
  stage_src
  local log="$LOGS/01-unit-tests.log"
  : > "$log"
  {
    echo "=== blood version ==="
    blood --version
    echo "=== clang version ==="
    "$BLOOD_CC" --version | head -n 1
    echo "=== blood check ==="
    (cd "$SRC" && blood check pkg/tls/ pkg/tls/io/ std/crypto/)
    echo "CHECK_RC=$?"
    echo "=== blood lint ==="
    (cd "$SRC" && blood lint pkg/tls/ pkg/tls/io/ std/crypto/)
    echo "LINT_RC=$?"
    echo "=== blood test BLOOD_RT_SCRUB=1 BLOOD_RT_NOCACHE=1 ==="
    (cd "$SRC" && BLOOD_RT_SCRUB=1 BLOOD_RT_NOCACHE=1 blood test pkg/tls/ pkg/tls/io/ std/crypto/)
    echo "TEST_RC=$?"
  } >> "$log" 2>&1
  echo "[unit] finished -> $log"
  tail -n 25 "$log"
}

run_wycheproof() {
  stage_src
  local log="$LOGS/02-wycheproof.log"
  : > "$log"
  (
    set -eu
    tmp=$(mktemp -d)
    trap 'rm -rf "$tmp"' EXIT INT TERM
    mkdir -p "$tmp/pkg" "$tmp/tools"
    cp -R -P "$SRC/std" "$tmp/std"
    cp -R -P "$SRC/pkg/verify" "$tmp/pkg/verify"
    cp -R -P "$SRC/pkg/tls" "$tmp/pkg/tls"
    cp -R -P "$SRC/tools/wycheproof" "$tmp/tools/wycheproof"
    printf 'Workspace { members: ["std", "pkg/verify", "pkg/tls", "tools/wycheproof"] }\n' > "$tmp/workspace.blood"
    cd "$tmp"
    export BLOOD_STD_STORE=0
    export BLOOD_OBJ_CACHE=0
    blood load --db .db .
    blood check --db .db --all-errors tools/wycheproof/
    blood lint --db .db tools/wycheproof/
    BLOOD_RT_SCRUB=1 blood test --db .db tools/wycheproof/
    blood build --db .db wycheproof.main -o wycheproof
    git init -q "$tmp/wycheproof-vectors"
    git -C "$tmp/wycheproof-vectors" remote add origin https://github.com/C2SP/wycheproof.git
    git -C "$tmp/wycheproof-vectors" fetch --depth 1 --no-tags origin cb2308fa39a7451e03405ef4796d62dc9924d82d
    git -C "$tmp/wycheproof-vectors" checkout -q --detach cb2308fa39a7451e03405ef4796d62dc9924d82d
    "$tmp/wycheproof" --vectors-dir "$tmp/wycheproof-vectors/testvectors_v1"
  ) >> "$log" 2>&1
  echo "WYCHEPROOF_RC=$?" >> "$log"
  echo "[wycheproof] finished -> $log"
  tail -n 25 "$log"
}

run_limbo() {
  stage_src
  local log="$LOGS/03-tls-limbo.log"
  : > "$log"
  (
    set -eu
    cd "$SRC"
    ./tools/tls-limbo/run.sh --blood "$(command -v blood)"
  ) >> "$log" 2>&1
  echo "LIMBO_RC=$?" >> "$log"
  echo "[limbo] finished -> $log"
  tail -n 25 "$log"
}

run_bogo() {
  stage_src
  local log="$LOGS/04-tls-bogo.log"
  : > "$log"
  (
    set -eu
    cd "$SRC"
    BLOOD_BIN="$(command -v blood)" ./tools/tls-bogo/run.sh
  ) >> "$log" 2>&1
  echo "BOGO_RC=$?" >> "$log"
  echo "[bogo] finished -> $log"
  tail -n 25 "$log"
}

run_ctgrind() {
  stage_src
  local log="$LOGS/05-ctgrind.log"
  local out_dir="$LOGS/ctgrind-x86-64-v3-off"
  : > "$log"
  rm -rf "$out_dir"
  mkdir -p "$out_dir"
  (
    set -eu
    tmp=$(mktemp -d)
    trap 'rm -rf "$tmp"' EXIT INT TERM
    (
      cd "$SRC/tools/ctgrind"
      BLOOD_LTO=off BLOOD_OBJ_CACHE=0 blood --db "$tmp/db" build ctgrind.main -o "$tmp/ctgrind"
    )
    "$tmp/ctgrind" --root "$SRC" --out "$out_dir" --cpu x86-64-v3 --lto off --include-known-leaks --arm64-div
    cat "$out_dir/summary.md"
  ) >> "$log" 2>&1
  echo "CTGRIND_RC=$?" >> "$log"
  echo "[ctgrind] finished -> $log"
  tail -n 30 "$log"
}

case "$SUITE" in
  unit) run_unit ;;
  wycheproof) run_wycheproof ;;
  limbo) run_limbo ;;
  bogo) run_bogo ;;
  ctgrind) run_ctgrind ;;
  all)
    run_unit
    run_wycheproof
    run_limbo
    run_bogo
    run_ctgrind
    ;;
  *)
    echo "Usage: $0 {unit|wycheproof|limbo|bogo|ctgrind|all}" >&2
    exit 2
    ;;
esac
