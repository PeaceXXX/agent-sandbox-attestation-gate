// Package policy is the pure, deterministic engine that decides whether
// an agent sandbox may receive tool credentials. It has no I/O and no
// globals: given a Policy and Evidence it returns a Verdict with a reason
// for every check, so a denial is always explainable and the engine is
// trivially unit-testable.
//
// Design rules, all deliberate and worth stating in an interview:
//   - Deny by default. Any failing check denies; an unknown policy denies.
//   - All failures are reported, not just the first, so an operator can
//     fix everything in one pass.
//   - Policy is data, not code: operators change what is allowed by
//     editing a JSON document, never by redeploying the gate.
//   - Least privilege: a policy grants a fixed set of tool scopes, and a
//     token can never carry a scope its policy did not grant.
package policy

import (
	"fmt"
	"time"

	"github.com/PeaceXXX/agent-sandbox-attestation-gate/internal/evidence"
)

// Policy is one operator-defined admission rule for agent sandboxes.
type Policy struct {
	// ID is referenced by clients, e.g. "prod-agents".
	ID string `json:"id"`
	// Description is human-readable intent, shown in audit records.
	Description string `json:"description"`
	// RequiredImageDigests pins the exact sandbox images allowed.
	// Empty means "any image" — allowed only for dev policies.
	RequiredImageDigests []string `json:"required_image_digests"`
	// AllowedSigners lists who may have built the sandbox image.
	AllowedSigners []string `json:"allowed_signers"`
	// MinTCBSvn is the platform firmware freshness floor.
	MinTCBSvn int `json:"min_tcb_svn"`
	// DenyDebug refuses sandboxes that run with debugging enabled.
	DenyDebug bool `json:"deny_debug"`
	// RequireIsolation, when set, demands a specific sandbox boundary
	// ("vm" for production: hardware isolation, not a container).
	RequireIsolation string `json:"require_isolation"`
	// MaxEvidenceAgeSeconds bounds how old attestation evidence may be.
	// Stale evidence may describe a sandbox that no longer exists.
	MaxEvidenceAgeSeconds int `json:"max_evidence_age_seconds"`
	// AllowedToolScopes is the complete set of tool scopes a token
	// issued under this policy may carry. Tokens are least-privilege
	// by construction: they cannot exceed this set.
	AllowedToolScopes []string `json:"allowed_tool_scopes"`
	// TokenTTLSeconds is how long issued credentials live. Short by
	// design: a stolen token is only useful inside its window.
	TokenTTLSeconds int `json:"token_ttl_seconds"`
}

// Verdict is the outcome of evaluating one piece of evidence.
type Verdict struct {
	Allowed bool     `json:"allowed"`
	Reasons []string `json:"reasons"`
}

// Evaluate runs every check in a fixed order and returns all failures.
// A verdict with no reasons is an allow.
func Evaluate(p Policy, e evidence.Evidence, now time.Time) Verdict {
	var reasons []string

	if len(p.RequiredImageDigests) > 0 && !contains(p.RequiredImageDigests, e.ImageDigest) {
		reasons = append(reasons, fmt.Sprintf("image_digest %q is not pinned by policy %q", e.ImageDigest, p.ID))
	}
	if len(p.AllowedSigners) > 0 && !contains(p.AllowedSigners, e.Signer) {
		reasons = append(reasons, fmt.Sprintf("signer %q is not in the allow-list of policy %q", e.Signer, p.ID))
	}
	if e.TCBSvn < p.MinTCBSvn {
		reasons = append(reasons, fmt.Sprintf("tcb_svn %d is below policy minimum %d (stale platform firmware)", e.TCBSvn, p.MinTCBSvn))
	}
	if p.DenyDebug && e.Debug {
		reasons = append(reasons, "debug mode is enabled; production sandboxes must not be debuggable (credentials would leak)")
	}
	if p.RequireIsolation != "" && e.Isolation != p.RequireIsolation {
		reasons = append(reasons, fmt.Sprintf("isolation %q does not meet required %q", e.Isolation, p.RequireIsolation))
	}
	if p.MaxEvidenceAgeSeconds > 0 {
		age := now.Sub(e.IssuedAt)
		if age < 0 {
			reasons = append(reasons, fmt.Sprintf("evidence issued_at %s is in the future", e.IssuedAt.Format(time.RFC3339)))
		} else if age > time.Duration(p.MaxEvidenceAgeSeconds)*time.Second {
			reasons = append(reasons, fmt.Sprintf("evidence is %s old, exceeding max age %ds (possible replay of a dead sandbox)", age.Round(time.Second), p.MaxEvidenceAgeSeconds))
		}
	}
	if p.TokenTTLSeconds <= 0 {
		reasons = append(reasons, fmt.Sprintf("policy %q has no positive token_ttl_seconds", p.ID))
	}
	if len(p.AllowedToolScopes) == 0 {
		reasons = append(reasons, fmt.Sprintf("policy %q grants no tool scopes", p.ID))
	}

	return Verdict{Allowed: len(reasons) == 0, Reasons: reasons}
}

// ScopesFor returns the tool scopes a token issued under this policy may
// carry, intersected with what the caller requested. An empty request
// means "all scopes the policy allows".
func ScopesFor(p Policy, requested []string) []string {
	if len(requested) == 0 {
		return append([]string(nil), p.AllowedToolScopes...)
	}
	var out []string
	for _, s := range requested {
		if contains(p.AllowedToolScopes, s) {
			out = append(out, s)
		}
	}
	return out
}

func contains(list []string, v string) bool {
	for _, item := range list {
		if item == v {
			return true
		}
	}
	return false
}
