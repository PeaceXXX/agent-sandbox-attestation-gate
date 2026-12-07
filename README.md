# agent-sandbox-attestation-gate

An **attestation gate for AI agent sandboxes**: a sandbox proves what it is
before it is allowed to touch any tool. It presents attestation evidence —
its image measurement, signer, platform firmware version, debug flag,
isolation level, and a fresh nonce — and the gate verifies that evidence
against an operator-defined policy. Only then does it mint a short-lived,
scope-limited credential the sandbox can use to call read-only tools.
A debuggable sandbox, a stale quote, an unpinned image, or an untrusted
signer all get the same answer: no token, with every reason written to
the audit log.

> **Clean-room demo, built from public concepts only.** This project models
> the general shape of attestation-gated credential issuance (evidence →
> claims → policy → verdict → scoped token). It does not parse any vendor's
> quote format, performs no hardware signature verification, and contains
> no Intel-internal code, APIs, or non-public details. See
> [`docs/threat-model.md`](docs/threat-model.md) for exactly what it does
> and does not defend against.

## Why this exists

AI agents are becoming autonomous — they browse, read files, and call
tools on their own. The industry conversation (Confidential Computing
Consortium, IRTF ConfidAI, and recent posts in the Intel confidential
computing sphere, including Ronghua Yu's "an essential policy every agent
sandbox should have") keeps landing on the same question: **how do you
know the sandbox running an agent is the sandbox you approved, and not
a tampered copy?**

The answer the confidential-computing world gives is attestation: the
hardware vouches for what code is running, and the relying party checks
that attestation *before* handing over credentials. This project is that
check, made concrete and runnable:

- **Attestation before access.** No token exists until evidence passes
  policy. Tools never see an unattested caller.
- **Least privilege by construction.** Tokens carry only the scopes
  their policy grants, live for minutes, and are bound to one sandbox
  and one measurement.
- **Deny with reasons.** Every denial lists all failing checks, so an
  operator can fix everything in one pass — and the audit log proves
  what happened.
- **Policy is data, not code.** Operators change what is allowed by
  editing `data/policies.json`, never by redeploying the gate.

## Architecture

```
                    ┌──────────────────────┐
                    │   AI agent sandbox   │
                    │  (confidential VM)   │
                    └──────────┬───────────┘
                               │ 1. POST /v1/attest
                               │    { policy_id, evidence }
                               v
                 ┌─────────────────────────────┐
                 │        Attestation Gate      │
                 │                              │
                 │  ┌──────────┐  ┌───────────┐ │
                 │  │ Policy   │  │ Token     │ │
                 │  │ Engine   │─>│ Issuer    │ │
                 │  │ (deny-by-│  │ HMAC-     │ │
                 │  │ default) │  │ SHA256    │ │
                 │  └────┬─────┘  └─────┬─────┘ │
                 │       │ verdict     │ token │
                 │       v             v       │
                 │  ┌───────────────────────┐  │
                 │  │ Store: policies.json, │  │
                 │  │ revoked.json,         │  │
                 │  │ audit.jsonl (append-  │  │
                 │  │ only, survives        │  │
                 │  │ restarts)             │  │
                 │  └───────────────────────┘  │
                 └──────────────┬───────────────┘
                                │ 2. token (10 min, scoped)
                                v
                    ┌──────────────────────┐
                    │   AI agent sandbox   │
                    └──────────┬───────────┘
                               │ 3. POST /v1/tools/{tool}
                               │    Authorization: Bearer <token>
                               v
                 ┌─────────────────────────────┐
                 │  Tools (read-only, scoped)  │
                 │  files.read · kv.get ·      │
                 │  time.now — each checks     │
                 │  scope + expiry + revocation│
                 └─────────────────────────────┘
```

Request flow: sandbox attests → engine evaluates all checks and reports
every failure → on allow, the issuer mints an HMAC-signed token bound to
`sandbox_id` + `image_digest` with the policy's scopes and TTL → the
sandbox calls tools with the bearer token → each call re-checks scope,
expiry, and revocation → every decision is appended to the audit log.

Components:

- `internal/evidence` — the claim set a sandbox presents, with structural
  validation (required fields, known isolation values, no future
  timestamps, nonce required so evidence cannot be replayed).
- `internal/policy` — pure, deterministic engine: `Evaluate(policy,
  evidence) -> Verdict`. No I/O, no globals.
- `internal/tokens` — minimal JWT-shaped HMAC-SHA256 tokens, stdlib only.
  Mint / verify / scope checks; revocation is the store's job.
- `internal/store` — policies, revocations, issued-token metadata, and
  the append-only audit log, persisted as readable JSON files.
- `internal/server` — REST API on stdlib `net/http`, structured `slog`
  JSON logs, Prometheus counters, graceful shutdown.
- `cmd/agent` — demo client that plays one sandbox: attest, then call a tool.

## Quickstart

```bash
# 1. Build
make build

# 2. Fresh evidence (the gate rejects evidence older than the policy's max age)
./examples/make-evidence.sh

# 3. Start the gate (dev key only — see below)
GATE_HMAC_KEY=$(openssl rand -hex 32) ./bin/gate -addr :8080 -data ./data

# 4. In another terminal: attest a healthy sandbox, then read a file with its token
TOKEN=$(curl -s -X POST localhost:8080/v1/attest \
  -H 'Content-Type: application/json' \
  -d "{\"policy_id\":\"prod-agents\",\"evidence\":$(cat examples/evidence-good.json)}" \
  | python3 -c 'import sys,json; print(json.load(sys.stdin)["token"])')

curl -s -X POST localhost:8080/v1/tools/files.read \
  -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"args":{"path":"notes.txt"}}'

# 5. Or run the whole story at once (allow, 3 denials, dev-policy contrast, audit)
make demo
```

Or use the demo client, which does steps 4 in one command:

```bash
go run ./cmd/agent -gate http://localhost:8080 \
  -evidence examples/evidence-good.json -tool files.read -arg path=notes.txt
```

Docker (distroless, non-root):

```bash
docker build -t agent-sandbox-attestation-gate .
docker run -p 8080:8080 -e GATE_HMAC_KEY=$(openssl rand -hex 32) \
  agent-sandbox-attestation-gate
```

## API reference

| Method | Endpoint | Auth | Description |
|---|---|---|---|
| `GET` | `/healthz` | — | Liveness probe |
| `GET` | `/metrics` | — | Prometheus counters (`gate_attestations_total`, `gate_attestations_allowed/denied_total`, `gate_tool_calls_total/denied_total`) |
| `GET` | `/v1/policies` | — | List policies |
| `GET` | `/v1/policies/{id}` | — | One policy |
| `POST` | `/v1/attest` | — | Verify evidence, mint token (`201`) or deny with reasons (`403`) |
| `POST` | `/v1/tools/{tool}` | Bearer token | Call a tool (`files.read`, `kv.get`, `time.now`) |
| `POST` | `/v1/tokens/revoke` | — | Revoke a token id |
| `GET` | `/v1/tokens/{id}` | — | Introspect a token (scopes, expiry, revoked?) |
| `GET` | `/v1/audit?limit=N` | — | Newest-first decision history (default 50) |

`POST /v1/attest` body:

```json
{
  "policy_id": "prod-agents",
  "evidence": {
    "sandbox_id": "agent-run-2026-12-07-0042",
    "image_digest": "sha256:9f2c…",
    "signer": "team-agent-platform",
    "tcb_svn": 9,
    "debug": false,
    "isolation": "vm",
    "workload": "summarize-inbox",
    "issued_at": "2026-12-07T17:00:00Z",
    "nonce": "n-9f2c1a7b4e6d"
  },
  "scopes": ["files:read"]
}
```

A successful response mints a token bound to that sandbox and measurement:

```json
{
  "token": "eyJhbGciOi…",
  "token_id": "a1b2c3…",
  "sandbox_id": "agent-run-2026-12-07-0042",
  "scopes": ["files:read"],
  "expires_at": "2026-12-07T17:10:00Z"
}
```

A denial names every failing check, so the fix is obvious:

```json
{
  "allowed": false,
  "reasons": [
    "debug mode is enabled; production sandboxes must not be debuggable (credentials would leak)",
    "evidence is 10m0s old, exceeding max age 300s (possible replay of a dead sandbox)"
  ]
}
```

### Policies

Two ship in `data/policies.json`:

- **`prod-agents`** — the strict rule: VM isolation, pinned image digest,
  trusted signer, `tcb_svn ≥ 7`, no debug, evidence ≤ 5 min old, 10-minute
  tokens, read-only scopes (`files:read`, `kv:get`, `time:read`).
- **`dev-agents`** — containers allowed, any image, debug permitted, but
  only the `time:read` scope and a 2-minute token. Same code, different
  policy — the point is that policy, not code, decides what a sandbox can do.

## What this demonstrates (interview talking points)

- **Zero-trust for agents.** Credentials are issued *after* verification,
  never baked into the sandbox image. The gate is the relying party; the
  sandbox is untrusted until it proves itself.
- **Deny-by-default + explainable denials.** Every check runs, every
  failure is reported. In production this is what turns "access denied"
  from a mystery into a fixable ticket.
- **Least privilege, enforced mechanically.** Scopes are intersected with
  the policy at mint time; a token physically cannot carry a scope its
  policy did not grant. Short TTLs and revocation bound the blast radius
  of a stolen token.
- **Freshness is a security property.** The DDrop research (DDR5
  interposer attack on TDX/SEV, widely discussed in the confidential
  computing sphere in late 2026) showed that *stale* attestation is a
  real attack surface: evidence must be fresh, nonces must be fresh, and
  tokens must expire. This gate enforces all three.
- **Clean layering.** The policy engine is pure and deterministic, so it
  is unit-testable without any I/O; the token layer is stdlib-only
  (no JWT dependency to audit); the store is human-readable files.
  In production the same engine sits behind a real quote verifier —
  the decision layer does not change.
- **Honest boundaries.** `docs/threat-model.md` lists what the demo does
  *not* do (no hardware quote verification, env-var HMAC key, no mTLS
  channel binding, no rate limiting) and what production would need.
  Knowing where the demo ends is part of the design.

## Limitations / how I'd productionize it

See [`docs/threat-model.md`](docs/threat-model.md) for the full list.
Headline items: verify real hardware quotes (TDX quote / SEV-SNP report)
against the platform root of trust before the policy engine runs;
KMS/HSM-backed signing keys with rotation; mTLS + token binding to the
sandbox's client certificate; replicated revocation state and signed
audit entries; rate limiting on `/v1/attest`; and a real secret broker
behind the tools instead of the demo key-value store. None of those
change the policy engine or the API shape — they harden the layers
around it.

## Tests

```bash
go test ./...   # policy, token, and full HTTP integration tests
go vet ./...
```

The test suite covers: allow/deny matrix of the policy engine (including
all-failures-reported), token tampering / expiry / wrong-key rejection,
the full attest → tool-call flow, scope enforcement, revocation,
filesystem-escape rejection in `files.read`, and unknown-policy denial.

## License

MIT — see [LICENSE](LICENSE).
