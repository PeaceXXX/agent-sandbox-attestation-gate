package tokens_test

import (
	"strings"
	"testing"
	"time"

	"github.com/PeaceXXX/agent-sandbox-attestation-gate/internal/tokens"
)

var now = time.Date(2026, 12, 7, 9, 30, 0, 0, time.UTC)

func TestMintAndVerifyRoundTrip(t *testing.T) {
	iss, err := tokens.NewIssuer([]byte("test-secret"))
	if err != nil {
		t.Fatal(err)
	}
	token, claims, err := iss.Mint("sandbox-1", "sha256:abc", "summarize-inbox", []string{"files:read"}, 10*time.Minute, now)
	if err != nil {
		t.Fatal(err)
	}
	got, err := iss.Verify(token, now.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if got.TokenID != claims.TokenID || got.SandboxID != "sandbox-1" || !got.HasScope("files:read") {
		t.Fatalf("claims mismatch: %+v", got)
	}
	if got.HasScope("shell:run") {
		t.Fatal("token must not carry scopes it was not issued with")
	}
}

func TestVerifyRejectsTamperedPayload(t *testing.T) {
	iss, _ := tokens.NewIssuer([]byte("test-secret"))
	token, _, _ := iss.Mint("sandbox-1", "sha256:abc", "w", []string{"files:read"}, 10*time.Minute, now)
	parts := strings.Split(token, ".")
	// Flip one character in the payload: signature must no longer match.
	payload := parts[1]
	flipped := "A" + payload[1:]
	if _, err := iss.Verify(parts[0]+"."+flipped+"."+parts[2], now); err == nil {
		t.Fatal("expected rejection of tampered token")
	}
}

func TestVerifyRejectsExpired(t *testing.T) {
	iss, _ := tokens.NewIssuer([]byte("test-secret"))
	token, _, _ := iss.Mint("sandbox-1", "sha256:abc", "w", []string{"files:read"}, time.Minute, now)
	if _, err := iss.Verify(token, now.Add(2*time.Minute)); err == nil {
		t.Fatal("expected rejection of expired token")
	}
}

func TestVerifyRejectsWrongKey(t *testing.T) {
	iss1, _ := tokens.NewIssuer([]byte("secret-one"))
	iss2, _ := tokens.NewIssuer([]byte("secret-two"))
	token, _, _ := iss1.Mint("sandbox-1", "sha256:abc", "w", []string{"files:read"}, 10*time.Minute, now)
	if _, err := iss2.Verify(token, now); err == nil {
		t.Fatal("expected rejection under a different key")
	}
}

func TestNewIssuerRejectsEmptySecret(t *testing.T) {
	if _, err := tokens.NewIssuer(nil); err == nil {
		t.Fatal("expected error for empty HMAC secret")
	}
}
