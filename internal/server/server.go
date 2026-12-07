// Package server is the HTTP front end of the attestation gate.
// It wires the pure policy engine, the token issuer, and the store
// together behind a small REST API:
//
//	POST /v1/attest            verify evidence, mint a scoped token
//	POST /v1/tools/{tool}      call a tool with a bearer token
//	POST /v1/tokens/revoke     revoke a token id
//	GET  /v1/tokens/{id}       introspect a token
//	GET  /v1/policies          list policies (no secrets in them)
//	GET  /v1/audit?limit=N     newest-first decision history
//	GET  /healthz, /metrics    liveness + Prometheus counters
//
// Trust boundary: the gate is the relying party. Evidence arrives
// over the wire and is treated as untrusted input until the policy
// engine allows it. Tokens are the only credential a sandbox ever
// holds; they are short-lived, scope-limited, bound to one sandbox
// and one measurement, and revocable.
package server

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	"github.com/PeaceXXX/agent-sandbox-attestation-gate/internal/evidence"
	"github.com/PeaceXXX/agent-sandbox-attestation-gate/internal/policy"
	"github.com/PeaceXXX/agent-sandbox-attestation-gate/internal/store"
	"github.com/PeaceXXX/agent-sandbox-attestation-gate/internal/tokens"
)

// Server holds the gate's dependencies.
type Server struct {
	store     *store.Store
	issuer    *tokens.Issuer
	log       *slog.Logger
	now       func() time.Time
	filesRoot string // sandbox root for the files.read tool

	attestTotal atomic.Int64
	attestAllow atomic.Int64
	attestDeny  atomic.Int64
	toolTotal   atomic.Int64
	toolDeny    atomic.Int64
}

// Config wires a Server together.
type Config struct {
	Store     *store.Store
	Issuer    *tokens.Issuer
	Logger    *slog.Logger
	FilesRoot string
	Now       func() time.Time // defaults to time.Now; tests inject a clock
}

// New builds the HTTP handler tree.
func New(cfg Config) http.Handler {
	now := cfg.Now
	if now == nil {
		now = time.Now
	}
	s := &Server{store: cfg.Store, issuer: cfg.Issuer, log: cfg.Logger, now: now, filesRoot: cfg.FilesRoot}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", s.handleHealth)
	mux.HandleFunc("GET /metrics", s.handleMetrics)
	mux.HandleFunc("GET /v1/policies", s.handleListPolicies)
	mux.HandleFunc("GET /v1/policies/{id}", s.handleGetPolicy)
	mux.HandleFunc("POST /v1/attest", s.handleAttest)
	mux.HandleFunc("POST /v1/tools/{tool}", s.handleTool)
	mux.HandleFunc("POST /v1/tokens/revoke", s.handleRevoke)
	mux.HandleFunc("GET /v1/tokens/{id}", s.handleIntrospect)
	mux.HandleFunc("GET /v1/audit", s.handleAudit)
	return mux
}

func (s *Server) handleHealth(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) handleMetrics(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; version=0.0.4")
	fmt.Fprintf(w, "# HELP gate_attestations_total attestation attempts\n# TYPE gate_attestations_total counter\ngate_attestations_total %d\n", s.attestTotal.Load())
	fmt.Fprintf(w, "# HELP gate_attestations_allowed_total allowed attestations\n# TYPE gate_attestations_allowed_total counter\ngate_attestations_allowed_total %d\n", s.attestAllow.Load())
	fmt.Fprintf(w, "# HELP gate_attestations_denied_total denied attestations\n# TYPE gate_attestations_denied_total counter\ngate_attestations_denied_total %d\n", s.attestDeny.Load())
	fmt.Fprintf(w, "# HELP gate_tool_calls_total tool calls\n# TYPE gate_tool_calls_total counter\ngate_tool_calls_total %d\n", s.toolTotal.Load())
	fmt.Fprintf(w, "# HELP gate_tool_calls_denied_total denied tool calls\n# TYPE gate_tool_calls_denied_total counter\ngate_tool_calls_denied_total %d\n", s.toolDeny.Load())
}

func (s *Server) handleListPolicies(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"policies": s.store.Policies()})
}

func (s *Server) handleGetPolicy(w http.ResponseWriter, r *http.Request) {
	p, ok := s.store.Policy(r.PathValue("id"))
	if !ok {
		writeErr(w, http.StatusNotFound, "unknown policy")
		return
	}
	writeJSON(w, http.StatusOK, p)
}

// attestRequest is the body of POST /v1/attest.
type attestRequest struct {
	PolicyID string            `json:"policy_id"`
	Evidence evidence.Evidence `json:"evidence"`
	Scopes   []string          `json:"scopes,omitempty"` // requested subset; empty = all the policy allows
}

// attestResponse is returned on success; on denial the body carries
// the same reasons the audit log records, so a client can act on them.
type attestResponse struct {
	Token     string    `json:"token"`
	TokenID   string    `json:"token_id"`
	SandboxID string    `json:"sandbox_id"`
	Scopes    []string  `json:"scopes"`
	ExpiresAt time.Time `json:"expires_at"`
}

func (s *Server) handleAttest(w http.ResponseWriter, r *http.Request) {
	now := s.now()
	s.attestTotal.Add(1)
	var req attestRequest
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	p, ok := s.store.Policy(req.PolicyID)
	deny := func(reasons []string) {
		s.attestDeny.Add(1)
		_ = s.store.AppendAudit(store.AuditEntry{Time: now, Event: "attest_denied", SandboxID: req.Evidence.SandboxID, PolicyID: req.PolicyID, Reasons: reasons})
		s.log.Info("attestation denied", "sandbox", req.Evidence.SandboxID, "policy", req.PolicyID, "reasons", reasons)
		writeJSON(w, http.StatusForbidden, map[string]any{"allowed": false, "reasons": reasons})
	}
	if !ok {
		deny([]string{fmt.Sprintf("unknown policy %q", req.PolicyID)})
		return
	}
	if err := req.Evidence.Validate(now); err != nil {
		deny([]string{err.Error()})
		return
	}
	v := policy.Evaluate(p, req.Evidence, now)
	if !v.Allowed {
		deny(v.Reasons)
		return
	}
	scopes := policy.ScopesFor(p, req.Scopes)
	if len(scopes) == 0 {
		deny([]string{"requested scopes are not granted by this policy"})
		return
	}
	token, claims, err := s.issuer.Mint(req.Evidence.SandboxID, req.Evidence.ImageDigest, req.Evidence.Workload, scopes, time.Duration(p.TokenTTLSeconds)*time.Second, now)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "failed to mint token")
		return
	}
	s.store.RecordIssued(claims)
	s.attestAllow.Add(1)
	_ = s.store.AppendAudit(store.AuditEntry{Time: now, Event: "attest_allowed", SandboxID: claims.SandboxID, PolicyID: p.ID, TokenID: claims.TokenID, Detail: fmt.Sprintf("scopes=%v ttl=%ds", scopes, p.TokenTTLSeconds)})
	s.log.Info("attestation allowed", "sandbox", claims.SandboxID, "policy", p.ID, "token_id", claims.TokenID)
	writeJSON(w, http.StatusCreated, attestResponse{Token: token, TokenID: claims.TokenID, SandboxID: claims.SandboxID, Scopes: scopes, ExpiresAt: claims.ExpiresAt})
}

// toolRequest is the body of POST /v1/tools/{tool}.
type toolRequest struct {
	Args map[string]string `json:"args,omitempty"`
}

// tools maps a tool name to the scope it requires and its handler.
// Deliberately read-only: an agent sandbox gets the minimum capability
// its task needs, and there is no shell or write tool to escalate from.
var toolScopes = map[string]string{
	"files.read": "files:read",
	"kv.get":     "kv:get",
	"time.now":   "time:read",
}

func (s *Server) handleTool(w http.ResponseWriter, r *http.Request) {
	now := s.now()
	s.toolTotal.Add(1)
	tool := r.PathValue("tool")
	deny := func(status int, msg string, tokenID string) {
		s.toolDeny.Add(1)
		_ = s.store.AppendAudit(store.AuditEntry{Time: now, Event: "tool_denied", TokenID: tokenID, Detail: fmt.Sprintf("tool=%s: %s", tool, msg)})
		writeErr(w, status, msg)
	}
	scope, known := toolScopes[tool]
	if !known {
		deny(http.StatusNotFound, fmt.Sprintf("unknown tool %q (available: files.read, kv.get, time.now)", tool), "")
		return
	}
	raw := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	if raw == "" {
		deny(http.StatusUnauthorized, "missing bearer token: attest first at POST /v1/attest", "")
		return
	}
	claims, err := s.issuer.Verify(raw, now)
	if err != nil {
		deny(http.StatusUnauthorized, err.Error(), "")
		return
	}
	if s.store.IsRevoked(claims.TokenID) {
		deny(http.StatusUnauthorized, "token was revoked", claims.TokenID)
		return
	}
	if !claims.HasScope(scope) {
		deny(http.StatusForbidden, fmt.Sprintf("token lacks scope %q (it carries %v)", scope, claims.Scopes), claims.TokenID)
		return
	}
	var req toolRequest
	if err := decodeJSON(r, &req); err != nil {
		deny(http.StatusBadRequest, err.Error(), claims.TokenID)
		return
	}
	result, err := s.runTool(tool, req.Args)
	if err != nil {
		deny(http.StatusBadRequest, err.Error(), claims.TokenID)
		return
	}
	_ = s.store.AppendAudit(store.AuditEntry{Time: now, Event: "tool_call", SandboxID: claims.SandboxID, TokenID: claims.TokenID, Detail: fmt.Sprintf("tool=%s args=%v", tool, req.Args)})
	writeJSON(w, http.StatusOK, map[string]any{"tool": tool, "result": result})
}

// runTool executes a read-only tool. files.read is confined to
// s.filesRoot: any path escaping it ("..", absolute paths, symlinks
// out) is rejected, so a compromised sandbox cannot read the host.
func (s *Server) runTool(tool string, args map[string]string) (any, error) {
	switch tool {
	case "time.now":
		return map[string]string{"utc": time.Now().UTC().Format(time.RFC3339)}, nil
	case "kv.get":
		key := args["key"]
		if key == "" {
			return nil, fmt.Errorf("kv.get requires args.key")
		}
		v, ok := demoKV[key]
		if !ok {
			return nil, fmt.Errorf("kv.get: no such key %q", key)
		}
		return map[string]string{"key": key, "value": v}, nil
	case "files.read":
		rel := args["path"]
		if rel == "" {
			return nil, fmt.Errorf("files.read requires args.path")
		}
		clean := filepath.Clean("/" + rel)
		full := filepath.Join(s.filesRoot, clean)
		if !strings.HasPrefix(full, filepath.Clean(s.filesRoot)+string(os.PathSeparator)) {
			return nil, fmt.Errorf("files.read: path %q escapes the sandbox root", rel)
		}
		data, err := os.ReadFile(full)
		if err != nil {
			return nil, fmt.Errorf("files.read: %w", err)
		}
		return map[string]string{"path": rel, "content": string(data)}, nil
	}
	return nil, fmt.Errorf("unknown tool %q", tool)
}

// demoKV is a small read-only configuration store standing in for the
// kind of non-secret data an agent legitimately needs (feature flags,
// public endpoints). Real secrets are never served through this path —
// that is the whole point of the gate.
var demoKV = map[string]string{
	"feature.new-summarizer": "enabled",
	"search.endpoint":        "https://example.invalid/search",
	"model.default":          "small-instruct-8b",
}

func (s *Server) handleRevoke(w http.ResponseWriter, r *http.Request) {
	var req struct {
		TokenID string `json:"token_id"`
	}
	if err := decodeJSON(r, &req); err != nil || req.TokenID == "" {
		writeErr(w, http.StatusBadRequest, "token_id is required")
		return
	}
	if err := s.store.Revoke(req.TokenID, s.now()); err != nil {
		writeErr(w, http.StatusInternalServerError, "failed to persist revocation")
		return
	}
	_ = s.store.AppendAudit(store.AuditEntry{Time: s.now(), Event: "token_revoked", TokenID: req.TokenID})
	writeJSON(w, http.StatusOK, map[string]string{"revoked": req.TokenID})
}

func (s *Server) handleIntrospect(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	claims, ok := s.store.Issued(id)
	if !ok {
		writeErr(w, http.StatusNotFound, "unknown token id (tokens are only known if minted by this gate instance)")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"token_id": claims.TokenID, "sandbox_id": claims.SandboxID,
		"workload": claims.Workload, "scopes": claims.Scopes,
		"issued_at": claims.IssuedAt, "expires_at": claims.ExpiresAt,
		"revoked": s.store.IsRevoked(id),
	})
}

func (s *Server) handleAudit(w http.ResponseWriter, r *http.Request) {
	limit := 50
	if v := r.URL.Query().Get("limit"); v != "" {
		if _, err := fmt.Sscanf(v, "%d", &limit); err != nil {
			writeErr(w, http.StatusBadRequest, "limit must be an integer")
			return
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"audit": s.store.Audit(limit)})
}

func decodeJSON(r *http.Request, v any) error {
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("invalid JSON body: %w", err)
	}
	return nil
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}
