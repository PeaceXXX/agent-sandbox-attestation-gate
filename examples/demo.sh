#!/usr/bin/env bash
# End-to-end demo of the attestation gate.
# Usage: ./examples/demo.sh   (run from the repo root; requires a built ./bin/gate)
set -euo pipefail
cd "$(dirname "$0")/.."

./examples/make-evidence.sh

KEY=$(openssl rand -hex 32)
export GATE_HMAC_KEY=$KEY
./bin/gate -addr :18080 -data ./data &
GATE_PID=$!
trap 'kill $GATE_PID 2>/dev/null || true' EXIT
sleep 1

echo "== 1. healthy sandbox attests and reads a file =="
TOKEN=$(curl -s -X POST localhost:18080/v1/attest \
  -H 'Content-Type: application/json' \
  -d "{\"policy_id\":\"prod-agents\",\"evidence\":$(cat examples/evidence-good.json)}" \
  | python3 -c 'import sys,json; print(json.load(sys.stdin)["token"])')
curl -s -X POST localhost:18080/v1/tools/files.read \
  -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"args":{"path":"notes.txt"}}'
echo

echo "== 2. debuggable sandbox is DENIED (prod policy) =="
curl -s -X POST localhost:18080/v1/attest \
  -H 'Content-Type: application/json' \
  -d "{\"policy_id\":\"prod-agents\",\"evidence\":$(cat examples/evidence-debug.json)}"
echo

echo "== 3. stale evidence is DENIED (replay protection) =="
curl -s -X POST localhost:18080/v1/attest \
  -H 'Content-Type: application/json' \
  -d "{\"policy_id\":\"prod-agents\",\"evidence\":$(cat examples/evidence-stale.json)}"
echo

echo "== 4. unpinned image is DENIED =="
curl -s -X POST localhost:18080/v1/attest \
  -H 'Content-Type: application/json' \
  -d "{\"policy_id\":\"prod-agents\",\"evidence\":$(cat examples/evidence-wrong-image.json)}"
echo

echo "== 5. same evidence under the dev policy: attests, but can only read time =="
DEV_TOKEN=$(curl -s -X POST localhost:18080/v1/attest \
  -H 'Content-Type: application/json' \
  -d "{\"policy_id\":\"dev-agents\",\"evidence\":$(cat examples/evidence-debug.json)}" \
  | python3 -c 'import sys,json; print(json.load(sys.stdin)["token"])')
curl -s -X POST localhost:18080/v1/tools/files.read \
  -H "Authorization: Bearer $DEV_TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"args":{"path":"notes.txt"}}'
echo

echo "== 6. audit trail =="
curl -s 'localhost:18080/v1/audit?limit=5' | python3 -m json.tool | head -30
echo
echo "demo done (gate stopped)"
