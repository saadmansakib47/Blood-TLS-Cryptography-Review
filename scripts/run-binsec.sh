#!/usr/bin/env bash
set -eu

if [ "$#" -eq 0 ]; then
  TARGETS=("selftest")
else
  TARGETS=("$@")
fi
REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
UPSTREAM="$REPO_ROOT/upstream"
SRC="/tmp/blood-upstream-copy"
OUT="$REPO_ROOT/baseline/logs/binsec-x86-64-off"
IMAGE="binsec/binsec@sha256:09b9e4387d108777ded752dbb6ba3887dff2126656563c03db8c464e55bcd819"
export PATH="${BLOOD_SEED_DIR:-$HOME/.cache/blood-seed}:$PATH"
export BLOOD_CC="${BLOOD_CC:-$(command -v clang)}"

mkdir -p "$OUT"

if ! docker info >/dev/null 2>&1; then
  echo "Docker daemon is not running. Start it with: wsl -d Ubuntu -u root -- service docker start" >&2
  exit 1
fi

if [ ! -d "$SRC/pkg/tls" ]; then
  rm -rf "$SRC"
  mkdir -p "$SRC"
  cp -a "$UPSTREAM/." "$SRC/"
  rm -rf "$SRC/.git"
fi

echo "=== Pulling pinned BINSEC image ==="
docker pull "$IMAGE"

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT INT TERM
mkdir -p "$tmp/bin"

echo "=== Building blood-binsec driver ==="
(
  cd "$SRC/tools/binsec"
  BLOOD_LTO=off blood --db "$tmp/db" build blood_binsec.main -o "$tmp/bin/blood-binsec"
)

echo "=== check-spec ==="
(cd "$SRC" && "$tmp/bin/blood-binsec" check-spec)

echo "=== Building BINSEC harness ELF (x86-64, lto=off) ==="
(
  cd "$SRC"
  BLOOD_CPU=x86-64 BLOOD_LTO=off "$tmp/bin/blood-binsec" build \
    --blood "$(command -v blood)" --bin "$tmp/bin/harness"
)

echo "=== Running BINSEC/Rel targets=${TARGETS[*]} (--network none) ==="
mkdir -p "$tmp/out"
chmod -R a+rX "$tmp/bin"
chmod -R a+rwX "$tmp/out"
docker run --rm --network none --user "$(id -u):$(id -g)" --group-add 1001 \
  -e BLOOD_CPU=x86-64 -e BLOOD_LTO=off \
  -v "$SRC:/src:ro" -v "$tmp/bin:/bin-in:ro" -v "$tmp/out:/out:rw" \
  -w /src --entrypoint /bin-in/blood-binsec \
  "$IMAGE" \
  run --bin /bin-in/harness --out /out --summary-md /out/summary.md "${TARGETS[@]}"

rm -rf "$OUT"
mkdir -p "$OUT"
cp -R "$tmp/out/." "$OUT/"
cat "$OUT/summary.md"
