#!/usr/bin/env bash
# Regenerate the example evidence files with a fresh issued_at timestamp,
# because the gate rejects evidence older than the policy's max age.
# Usage: ./examples/make-evidence.sh
set -euo pipefail
cd "$(dirname "$0")"
NOW=$(date -u +%Y-%m-%dT%H:%M:%SZ)
STALE=$(date -u -d '10 minutes ago' +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || date -u -v-10M +%Y-%m-%dT%H:%M:%SZ)

# Good sandbox: pinned image, trusted signer, fresh TCB, VM isolation, no debug.
cat > evidence-good.json <<JSON
{
  "sandbox_id": "agent-run-2026-12-07-0042",
  "image_digest": "sha256:9f2c1a7b4e6d8035a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718",
  "signer": "team-agent-platform",
  "tcb_svn": 9,
  "debug": false,
  "isolation": "vm",
  "workload": "summarize-inbox",
  "issued_at": "$NOW",
  "nonce": "n-9f2c1a7b4e6d"
}
JSON

# Debug sandbox: same image, but debuggable — prod policy must deny it.
cat > evidence-debug.json <<JSON
{
  "sandbox_id": "agent-run-2026-12-07-0043",
  "image_digest": "sha256:9f2c1a7b4e6d8035a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718",
  "signer": "team-agent-platform",
  "tcb_svn": 9,
  "debug": true,
  "isolation": "vm",
  "workload": "summarize-inbox",
  "issued_at": "$NOW",
  "nonce": "n-7b4e6d8035a1"
}
JSON

# Stale evidence: issued 10 minutes ago, past the 5-minute max age — a replay.
cat > evidence-stale.json <<JSON
{
  "sandbox_id": "agent-run-2026-12-07-0044",
  "image_digest": "sha256:9f2c1a7b4e6d8035a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718",
  "signer": "team-agent-platform",
  "tcb_svn": 9,
  "debug": false,
  "isolation": "vm",
  "workload": "summarize-inbox",
  "issued_at": "$STALE",
  "nonce": "n-1a7b4e6d8035"
}
JSON

# Wrong image: an unpinned sandbox image — not the code the operator approved.
cat > evidence-wrong-image.json <<JSON
{
  "sandbox_id": "agent-run-2026-12-07-0045",
  "image_digest": "sha256:0000000000000000000000000000000000000000000000000000000000000000",
  "signer": "team-agent-platform",
  "tcb_svn": 9,
  "debug": false,
  "isolation": "vm",
  "workload": "summarize-inbox",
  "issued_at": "$NOW",
  "nonce": "n-4e6d8035a1b2"
}
JSON

echo "evidence files regenerated with issued_at=$NOW"
