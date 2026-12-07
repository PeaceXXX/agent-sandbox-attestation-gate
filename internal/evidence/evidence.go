// Package evidence models the attestation evidence an AI agent sandbox
// presents to the gate. In a production confidential-computing deployment
// this evidence is a hardware-signed quote (e.g. a TDX quote or an
// SEV-SNP attestation report) whose signature is verified against the
// platform's root of trust before any claim is trusted.
//
// This demo models the *shape* of that evidence — the claims a verifier
// actually reasons about — without parsing any vendor quote format or
// performing real signature verification. The claims below are exactly the
// fields a policy engine needs: what code is running (measurement),
// who built it (signer), how fresh the platform firmware is (TCB SVN),
// whether the sandbox is debuggable, how the sandbox is isolated, and
// how old the evidence is. See docs/threat-model.md for what this
// deliberately does not do.
package evidence

import (
	"bytes"
	"encoding/json"
	"fmt"
	"time"
)

// Evidence is the claim set a sandbox presents when it asks the gate for
// tool credentials. Field names are stable: policies and audit logs
// reference them verbatim.
type Evidence struct {
	// SandboxID is the unique identity of the sandbox instance, e.g.
	// "agent-run-2026-12-07-0042". Tokens issued for it are bound to it.
	SandboxID string `json:"sandbox_id"`
	// ImageDigest is the measurement of the sandbox image — the hash of
	// the code and configuration the sandbox booted with. Policies pin
	// exact values; a single changed byte changes the digest.
	ImageDigest string `json:"image_digest"`
	// Signer is who built and signed the sandbox image
	// (e.g. "team-agent-platform").
	Signer string `json:"signer"`
	// TCBSvn is the platform TCB security version number. Higher means a
	// newer, patched firmware/microcode. Policies set a floor.
	TCBSvn int `json:"tcb_svn"`
	// Debug reports whether the sandbox runs with debugging enabled
	// (memory inspection, breakpoints). Production policies deny it:
	// a debuggable sandbox can leak the credentials it is issued.
	Debug bool `json:"debug"`
	// Isolation describes the sandbox boundary: "vm" (hardware-isolated
	// confidential VM), "container", or "process". Strict policies
	// require "vm".
	Isolation string `json:"isolation"`
	// Workload names the agent task the sandbox will run, e.g.
	// "summarize-inbox". It is recorded in the audit log and bound
	// into issued tokens.
	Workload string `json:"workload"`
	// IssuedAt is when the evidence was generated, RFC 3339. The gate
	// rejects evidence older than the policy's max evidence age: an
	// old quote may describe a sandbox that no longer exists.
	IssuedAt time.Time `json:"issued_at"`
	// Nonce is a fresh random value supplied by the gate (or the
	// relying party) so captured evidence cannot be replayed.
	// Empty nonces are rejected.
	Nonce string `json:"nonce"`
}

// Validate checks the structural rules that hold for every policy:
// required fields present, known isolation values, a parseable
// timestamp that is not in the future. Policy-specific checks
// (measurement pins, TCB floor, ...) live in internal/policy.
func (e Evidence) Validate(now time.Time) error {
	switch {
	case e.SandboxID == "":
		return fmt.Errorf("sandbox_id is required")
	case e.ImageDigest == "":
		return fmt.Errorf("image_digest is required")
	case e.Signer == "":
		return fmt.Errorf("signer is required")
	case e.Workload == "":
		return fmt.Errorf("workload is required")
	case e.Nonce == "":
		return fmt.Errorf("nonce is required: evidence without a fresh nonce may be a replay")
	case e.Isolation != "vm" && e.Isolation != "container" && e.Isolation != "process":
		return fmt.Errorf("isolation must be one of vm, container, process (got %q)", e.Isolation)
	case e.IssuedAt.IsZero():
		return fmt.Errorf("issued_at is required")
	case e.IssuedAt.After(now.Add(time.Minute)):
		return fmt.Errorf("issued_at %s is in the future", e.IssuedAt.Format(time.RFC3339))
	}
	return nil
}

// Parse decodes one evidence document, rejecting unknown fields so a
// typo in a claim name fails loudly instead of silently dropping a check.
func Parse(data []byte) (Evidence, error) {
	var e Evidence
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&e); err != nil {
		return Evidence{}, fmt.Errorf("invalid evidence JSON: %w", err)
	}
	return e, nil
}
