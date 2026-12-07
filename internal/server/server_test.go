package server_test

import (
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/PeaceXXX/agent-sandbox-attestation-gate/internal/server"
	"github.com/PeaceXXX/agent-sandbox-attestation-gate/internal/store"
	"github.com/PeaceXXX/agent-sandbox-attestation-gate/internal/tokens"
)

var now = time.Date(2026, 12, 7, 9, 30, 0, 0, time.UTC)

func testHandler(t *testing.T) http.Handler {
	t.Helper()
	dir := t.TempDir()
	policies := `[{"id":"prod-agents","description":"test","required_image_digests":["sha256:abc"],"allowed_signers":["team-agent-platform"],"min_tcb_svn":7,"deny_debug":true,"require_isolation":"vm","max_evidence_age_seconds":300,"allowed_tool_scopes":["files:read","time:read"],"token_ttl_seconds":600}]`
	if err := os.WriteFile(filepath.Join(dir, "policies.json"), []byte(policies), 0o640); err != nil {
		t.Fatal(err)
	}
	filesRoot := filepath.Join(dir, "sandbox-fs")
	if err := os.MkdirAll(filesRoot, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(filesRoot, "notes.txt"), []byte("hello sandbox"), 0o640); err != nil {
		t.Fatal(err)
	}
	st, err := store.New(dir)
	if err != nil {
		t.Fatal(err)
	}
	iss, err := tokens.NewIssuer([]byte("test-secret"))
	if err != nil {
		t.Fatal(err)
	}
	return server.New(server.Config{
		Store: st, Issuer: iss,
		Logger:    slog.New(slog.NewTextHandler(io.Discard, nil)),
		FilesRoot: filesRoot,
		Now:       func() time.Time { return now },
	})
}

func goodEvidence() map[string]any {
	return map[string]any{
		"sandbox_id": "agent-run-1", "image_digest": "sha256:abc",
		"signer": "team-agent-platform", "tcb_svn": 9, "debug": false,
		"isolation": "vm", "workload": "summarize-inbox",
		"issued_at": now.Add(-30 * time.Second).Format(time.RFC3339), "nonce": "n-1",
	}
}

func do(t *testing.T, h http.Handler, method, path string, body any, token string) *httptest.ResponseRecorder {
	t.Helper()
	var r io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		r = bytes.NewReader(b)
	}
	req := httptest.NewRequest(method, path, r)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func attest(t *testing.T, h http.Handler, ev map[string]any) (string, *httptest.ResponseRecorder) {
	t.Helper()
	rec := do(t, h, "POST", "/v1/attest", map[string]any{"policy_id": "prod-agents", "evidence": ev}, "")
	if rec.Code != http.StatusCreated {
		return "", rec
	}
	var out struct {
		Token   string `json:"token"`
		TokenID string `json:"token_id"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	return out.Token, rec
}

func TestAttestHappyPathAndToolCall(t *testing.T) {
	h := testHandler(t)
	token, _ := attest(t, h, goodEvidence())
	if token == "" {
		t.Fatal("expected a token")
	}
	rec := do(t, h, "POST", "/v1/tools/files.read", map[string]any{"args": map[string]string{"path": "notes.txt"}}, token)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "hello sandbox") {
		t.Fatalf("expected file content, got %s", rec.Body.String())
	}
}

func TestAttestDeniesDebugSandbox(t *testing.T) {
	h := testHandler(t)
	ev := goodEvidence()
	ev["debug"] = true
	rec := do(t, h, "POST", "/v1/attest", map[string]any{"policy_id": "prod-agents", "evidence": ev}, "")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403, got %d", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "debug") {
		t.Fatalf("denial should name the debug reason: %s", rec.Body.String())
	}
}

func TestToolCallWithoutTokenIsUnauthorized(t *testing.T) {
	h := testHandler(t)
	rec := do(t, h, "POST", "/v1/tools/time.now", map[string]any{"args": map[string]string{}}, "")
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", rec.Code)
	}
}

func TestToolScopeEnforced(t *testing.T) {
	h := testHandler(t)
	// Mint a token with only time:read by requesting that scope.
	rec := do(t, h, "POST", "/v1/attest", map[string]any{
		"policy_id": "prod-agents", "evidence": goodEvidence(), "scopes": []string{"time:read"},
	}, "")
	if rec.Code != http.StatusCreated {
		t.Fatalf("attest failed: %d %s", rec.Code, rec.Body.String())
	}
	var out struct {
		Token string `json:"token"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	// files.read needs files:read, which this token does not carry.
	rec = do(t, h, "POST", "/v1/tools/files.read", map[string]any{"args": map[string]string{"path": "notes.txt"}}, out.Token)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for missing scope, got %d: %s", rec.Code, rec.Body.String())
	}
}

func TestRevokedTokenCannotCallTools(t *testing.T) {
	h := testHandler(t)
	token, rec := attest(t, h, goodEvidence())
	var issued struct {
		TokenID string `json:"token_id"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &issued); err != nil {
		t.Fatal(err)
	}
	revoke := do(t, h, "POST", "/v1/tokens/revoke", map[string]any{"token_id": issued.TokenID}, "")
	if revoke.Code != http.StatusOK {
		t.Fatalf("revoke failed: %d %s", revoke.Code, revoke.Body.String())
	}
	denied := do(t, h, "POST", "/v1/tools/time.now", map[string]any{"args": map[string]string{}}, token)
	if denied.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for revoked token, got %d: %s", denied.Code, denied.Body.String())
	}
}

func TestFilesReadCannotEscapeSandboxRoot(t *testing.T) {
	h := testHandler(t)
	token, _ := attest(t, h, goodEvidence())
	rec := do(t, h, "POST", "/v1/tools/files.read", map[string]any{"args": map[string]string{"path": "../policies.json"}}, token)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for path escape, got %d: %s", rec.Code, rec.Body.String())
	}
}

func TestUnknownPolicyDenies(t *testing.T) {
	h := testHandler(t)
	rec := do(t, h, "POST", "/v1/attest", map[string]any{"policy_id": "no-such-policy", "evidence": goodEvidence()}, "")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403, got %d", rec.Code)
	}
}
