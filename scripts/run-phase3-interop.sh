#!/usr/bin/env bash
set -eu

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
UPSTREAM="$REPO_ROOT/upstream"
HARNESS="$REPO_ROOT/harnesses/interop_server"
LOGS="$REPO_ROOT/baseline/logs"
LOG="$LOGS/phase3-openssl-interop.log"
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

echo "=== Phase 3 OpenSSL 3.5.5 Differential Interop (localhost) ===" | tee -a "$LOG"
openssl version | tee -a "$LOG"
blood --version | tee -a "$LOG"

# Stage disposable build workspace (never touches upstream/)
mkdir -p "$WORK/pkg" "$WORK/harnesses"
cp -R "$UPSTREAM/std" "$WORK/std"
cp -R "$UPSTREAM/pkg/verify" "$WORK/pkg/verify"
cp -R "$UPSTREAM/pkg/tls" "$WORK/pkg/tls"
cp -R "$HARNESS" "$WORK/harnesses/interop_server"
printf 'Workspace { members: ["std", "pkg/verify", "pkg/tls", "pkg/tls/io", "harnesses/interop_server"] }\n' > "$WORK/workspace.blood"

# Generate ephemeral test CA + leaf certificate for example.test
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

# Build Blood TLS 1.3 interop serve
echo "[build] Building interop_server..." | tee -a "$LOG"
BLOOD_STD_STORE=0 BLOOD_OBJ_CACHE=0 blood load --db .db . >> "$LOG" 2>&1
BLOOD_STD_STORE=0 BLOOD_OBJ_CACHE=0 blood build --db .db --release interop_server.main -o "$WORK/interop_server" >> "$LOG" 2>&1

# Start server on 127.0.0.1:0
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

PASS=0
FAIL=0
run_case() {
  local name="$1"
  local expect="$2"
  shift 2
  local out
  set +e
  out=$(timeout 5s openssl s_client -connect "127.0.0.1:$PORT" "$@" </dev/null 2>&1)
  local rc=$?
  set -e
  if [ "$expect" = "pass" ] && [ "$rc" -eq 0 ] && echo "$out" | grep -q "blood-tls-ok"; then
    echo "PASS: $name" | tee -a "$LOG"
    PASS=$((PASS + 1))
  elif [ "$expect" = "fail" ] && [ "$rc" -ne 0 ]; then
    echo "PASS (expected reject): $name" | tee -a "$LOG"
    PASS=$((PASS + 1))
  else
    echo "FAIL: $name (expect=$expect rc=$rc)" | tee -a "$LOG"
    echo "$out" | tail -n 15 >> "$LOG"
    FAIL=$((FAIL + 1))
  fi
}

# 3 cipher suites x 4 group/HRR combinations = 12 positive cases
for suite in TLS_AES_128_GCM_SHA256 TLS_AES_256_GCM_SHA384 TLS_CHACHA20_POLY1305_SHA256; do
  for group in X25519 P-256 P-384:P-256 P-384:X25519; do
    run_case "tls13 $suite $group" pass \
      -tls1_3 -ciphersuites "$suite" -groups "$group" -alpn http/1.1 \
      -servername example.test -verify_hostname example.test \
      -CAfile root.pem -verify_return_error -brief -ign_eof
  done
done

# Negative cases
run_case "reject wrong hostname" fail \
  -tls1_3 -ciphersuites TLS_AES_128_GCM_SHA256 -groups X25519 -alpn http/1.1 \
  -servername example.test -verify_hostname wrong.test \
  -CAfile root.pem -verify_return_error -brief

run_case "reject tls1_2 downgrade" fail \
  -tls1_2 -servername example.test -CAfile root.pem -verify_return_error -brief

run_case "reject unsupported group P-384 only" fail \
  -tls1_3 -ciphersuites TLS_AES_128_GCM_SHA256 -groups P-384 -alpn http/1.1 \
  -servername example.test -verify_hostname example.test \
  -CAfile root.pem -verify_return_error -brief

echo "=== SUMMARY: PASS=$PASS FAIL=$FAIL ===" | tee -a "$LOG"
[ "$FAIL" -eq 0 ]
