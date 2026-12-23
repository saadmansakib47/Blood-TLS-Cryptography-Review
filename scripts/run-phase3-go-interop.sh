#!/usr/bin/env bash
set -eu

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
UPSTREAM="$REPO_ROOT/upstream"
HARNESS="$REPO_ROOT/harnesses/interop_server"
GO_HARNESS="$REPO_ROOT/harnesses/go_interop"
LOGS="$REPO_ROOT/baseline/logs"
LOG="$LOGS/phase3-go-interop.log"
export PATH="${BLOOD_SEED_DIR:-$HOME/.cache/blood-seed}:$PATH"
export BLOOD_CC="${BLOOD_CC:-$(command -v clang)}"

mkdir -p "$LOGS"
: > "$LOG"

WORK=$(mktemp -d)
SRV_PID=""
cleanup() {
  if [ -n "$SRV_PID" ]; then kill "$SRV_PID" 2>/dev/null || true; wait "$SRV_PID" 2>/dev/null || true; fi
  rm -rf "$WORK"
}
trap cleanup EXIT INT TERM

echo "=== Phase 3 Go crypto/tls Differential Interop (localhost) ===" | tee -a "$LOG"
go version | tee -a "$LOG"
blood --version | tee -a "$LOG"

mkdir -p "$WORK/pkg" "$WORK/harnesses"
cp -R "$UPSTREAM/std" "$WORK/std"
cp -R "$UPSTREAM/pkg/verify" "$WORK/pkg/verify"
cp -R "$UPSTREAM/pkg/tls" "$WORK/pkg/tls"
cp -R "$HARNESS" "$WORK/harnesses/interop_server"
printf 'Workspace { members: ["std", "pkg/verify", "pkg/tls", "pkg/tls/io", "harnesses/interop_server"] }\n' > "$WORK/workspace.blood"

cd "$WORK"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
  -keyout root.key -out root.pem -days 2 -subj "/CN=Blood Audit Temp Root" \
  -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign" 2>/dev/null
openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
  -keyout key.pem -out leaf.csr -subj "/CN=example.test" 2>/dev/null
cat > leaf.ext << 'EOF'
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
subjectAltName=DNS:example.test
EOF
openssl x509 -req -in leaf.csr -CA root.pem -CAkey root.key -CAcreateserial \
  -out leaf.pem -days 2 -extfile leaf.ext 2>/dev/null

echo "[build] Building interop_server..." | tee -a "$LOG"
BLOOD_STD_STORE=0 BLOOD_OBJ_CACHE=0 blood load --db .db . >> "$LOG" 2>&1
BLOOD_STD_STORE=0 BLOOD_OBJ_CACHE=0 blood build --db .db --release interop_server.main -o "$WORK/interop_server" >> "$LOG" 2>&1

echo "[build] Building Go crypto/tls client..." | tee -a "$LOG"
go build -o "$WORK/go_interop" "$GO_HARNESS/main.go" >> "$LOG" 2>&1

"$WORK/interop_server" > "$WORK/srv.out" 2>&1 &
SRV_PID=$!
PORT=""
for _ in $(seq 1 50); do
  if [ -s "$WORK/srv.out" ]; then
    PORT=$(awk -F= '/^PORT=/{print $2; exit}' "$WORK/srv.out")
    if [ -n "$PORT" ]; then break; fi
  fi
  sleep 0.1
done
if [ -z "$PORT" ]; then
  echo "FAIL: server did not print PORT" | tee -a "$LOG"
  cat "$WORK/srv.out" | tee -a "$LOG"
  exit 1
fi
echo "[server] Listening on 127.0.0.1:$PORT (PID $SRV_PID)" | tee -a "$LOG"

"$WORK/go_interop" "$PORT" "$WORK/root.pem" 2>&1 | tee -a "$LOG"
