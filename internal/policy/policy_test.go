package policy_test

import (
	"testing"
	"time"

	"github.com/PeaceXXX/agent-sandbox-attestation-gate/internal/evidence"
	"github.com/PeaceXXX/agent-sandbox-attestation-gate/internal/policy"
)

var now = time.Date(2026, 12, 7, 9, 30, 0, 0, time.UTC)

func goodEvidence() evidence.Evidence {
	return evidence.Evidence{
		SandboxID:   "agent-run-1",
		ImageDigest: "sha256:abc",
		Signer:      "team-agent-platform",
		TCBSvn:      9,
		Debug:       false,
		Isolation:   "vm",
		Workload:    "summarize-inbox",
		IssuedAt:    now.Add(-30 * time.Second),
		Nonce:       "n-1",
	}
}

func prodPolicy() policy.Policy {
	return policy.Policy{
		ID:                    "prod-agents",
		RequiredImageDigests:  []string{"sha256:abc"},
		AllowedSigners:        []string{"team-agent-platform"},
		MinTCBSvn:             7,
		DenyDebug:             true,
		RequireIsolation:      "vm",
		MaxEvidenceAgeSeconds: 300,
		AllowedToolScopes:     []string{"files:read", "kv:get"},
		TokenTTLSeconds:       600,
	}
}

func TestAllowGoodSandbox(t *testing.T) {
	v := policy.Evaluate(prodPolicy(), goodEvidence(), now)
	if !v.Allowed {
		t.Fatalf("expected allow, got reasons %v", v.Reasons)
	}
}

func TestDenyReportsEveryFailure(t *testing.T) {
	e := goodEvidence()
	e.Debug = true
	e.TCBSvn = 3
	e.Isolation = "container"
	e.ImageDigest = "sha256:evil"
	v := policy.Evaluate(prodPolicy(), e, now)
	if v.Allowed {
		t.Fatal("expected deny")
	}
	// Four independent failures: image, TCB, debug, isolation.
	if len(v.Reasons) != 4 {
		t.Fatalf("expected 4 reasons, got %d: %v", len(v.Reasons), v.Reasons)
	}
}

func TestDenyStaleEvidence(t *testing.T) {
	e := goodEvidence()
	e.IssuedAt = now.Add(-10 * time.Minute)
	v := policy.Evaluate(prodPolicy(), e, now)
	if v.Allowed {
		t.Fatal("expected deny for stale evidence")
	}
}

func TestDenyFutureEvidence(t *testing.T) {
	e := goodEvidence()
	e.IssuedAt = now.Add(10 * time.Minute)
	v := policy.Evaluate(prodPolicy(), e, now)
	if v.Allowed {
		t.Fatal("expected deny for future-dated evidence")
	}
}

func TestScopesForIntersectsRequest(t *testing.T) {
	scopes := policy.ScopesFor(prodPolicy(), []string{"files:read", "shell:run"})
	if len(scopes) != 1 || scopes[0] != "files:read" {
		t.Fatalf("expected only files:read, got %v", scopes)
	}
}

func TestScopesForEmptyRequestMeansAllAllowed(t *testing.T) {
	scopes := policy.ScopesFor(prodPolicy(), nil)
	if len(scopes) != 2 {
		t.Fatalf("expected 2 scopes, got %v", scopes)
	}
}

func TestEvidenceValidate(t *testing.T) {
	e := goodEvidence()
	e.Nonce = ""
	if err := e.Validate(now); err == nil {
		t.Fatal("expected error for missing nonce (replay protection)")
	}
	e = goodEvidence()
	e.Isolation = "bare-metal"
	if err := e.Validate(now); err == nil {
		t.Fatal("expected error for unknown isolation")
	}
}
