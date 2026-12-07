# Threat model — what this gate defends against, and what it does not

This demo is honest about its boundaries. It models the *decision layer*
of attestation-gated credential issuance; it is not a production
attestation service. Naming the gaps is part of the exercise.

## Threats it addresses

| Threat | Mitigation in this demo |
|---|---|
| A sandbox runs unapproved code and asks for tools | Measurement pin: policy pins exact `image_digest` values |
| A sandbox was built by an untrusted party | Signer allow-list |
| A sandbox runs on unpatched firmware | `min_tcb_svn` floor |
| A debuggable sandbox leaks issued credentials | `deny_debug` (prod policy) |
| A compromised sandbox escapes to the host filesystem | `files.read` is confined to `data/sandbox-fs`; `..` and absolute paths rejected |
| A stolen token is used forever | 10-minute TTL (prod), revocation list, expiry enforced on every call |
| A token is used for tools it was never granted | Per-token scopes; least privilege by construction |
| Captured evidence is replayed later | Nonce required; `max_evidence_age_seconds` (5 min, prod) |
| A denial cannot be explained | Every decision is reasoned and written to the append-only audit log |

## Threats it deliberately does NOT address (production gaps)

1. **No real quote verification.** Evidence here is JSON claims, not a
   hardware-signed TDX quote or SEV-SNP report. A production gate must
   verify the quote signature against the platform root of trust,
   check the TCB against a collateral service, and validate the
   certificate chain — before the policy engine ever sees the claims.
   The policy engine is deliberately written so it can sit *behind*
   that verification step unchanged.
2. **HMAC key handling.** The signing key comes from an environment
   variable. Production: KMS/HSM-backed keys, key rotation, and a
   separate key per environment.
3. **No mTLS / channel binding.** Evidence and tokens travel over plain
   HTTP in the demo. Production: mTLS between sandbox and gate, and
   tokens bound to the sandbox's TLS client certificate (DPoP-style),
   so a stolen bearer token alone is useless.
4. **In-memory + file state.** Revocations and audit logs live in local
   files. Production: replicated store, signed audit entries, and
   alerting on denial spikes (the Prometheus counters exist for this).
5. **No rate limiting or abuse controls** on `/v1/attest`. A production
   gate rate-limits per sandbox and per source IP.
6. **Single-node, no HA.** The gate is a single process; production
   needs replicas behind a load balancer with shared revocation state.

## Clean-room statement

Built from public concepts only: the general shape of attestation
(evidence → claims → policy → verdict), the Confidential Computing
Consortium's published terminology, and standard JWT/HMAC practice.
No Intel-internal code, APIs, or non-public details are used, and no
vendor quote format is parsed.
