// Package store holds the gate's durable state: policies, issued-token
// metadata, revocations, and the append-only audit log. Files are the
// persistence layer on purpose — this is a demo, and a human can read
// every record with cat. Policies are written atomically (temp file +
// rename); the audit log is append-only, one JSON object per line, so
// the full decision history survives restarts and is easy to grep.
package store

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/PeaceXXX/agent-sandbox-attestation-gate/internal/policy"
	"github.com/PeaceXXX/agent-sandbox-attestation-gate/internal/tokens"
)

// AuditEntry is one recorded gate decision.
type AuditEntry struct {
	Time      time.Time `json:"time"`
	Event     string    `json:"event"` // "attest_allowed", "attest_denied", "tool_call", "tool_denied", "token_revoked"
	SandboxID string    `json:"sandbox_id,omitempty"`
	PolicyID  string    `json:"policy_id,omitempty"`
	TokenID   string    `json:"token_id,omitempty"`
	Detail    string    `json:"detail,omitempty"`
	Reasons   []string  `json:"reasons,omitempty"`
}

// Store is safe for concurrent use by the HTTP server.
type Store struct {
	mu       sync.Mutex
	dir      string
	policies map[string]policy.Policy
	revoked  map[string]time.Time // token id -> revocation time
	issued   map[string]tokens.Claims
	audit    []AuditEntry
}

// New loads policies from dir/policies.json (creating the file with
// defaults when absent is the caller's job — see data/policies.json),
// restores revoked tokens from dir/revoked.json, and replays the
// audit log from dir/audit.jsonl.
func New(dir string) (*Store, error) {
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return nil, fmt.Errorf("store: create dir: %w", err)
	}
	s := &Store{
		dir:      dir,
		policies: map[string]policy.Policy{},
		revoked:  map[string]time.Time{},
		issued:   map[string]tokens.Claims{},
	}
	policiesPath := filepath.Join(dir, "policies.json")
	data, err := os.ReadFile(policiesPath)
	if err != nil {
		return nil, fmt.Errorf("store: read %s: %w (copy data/policies.json into the data dir first)", policiesPath, err)
	}
	var list []policy.Policy
	if err := json.Unmarshal(data, &list); err != nil {
		return nil, fmt.Errorf("store: parse policies.json: %w", err)
	}
	for _, p := range list {
		s.policies[p.ID] = p
	}
	if data, err := os.ReadFile(filepath.Join(dir, "revoked.json")); err == nil {
		_ = json.Unmarshal(data, &s.revoked)
	}
	if data, err := os.ReadFile(filepath.Join(dir, "audit.jsonl")); err == nil {
		for _, line := range splitLines(data) {
			var e AuditEntry
			if json.Unmarshal(line, &e) == nil {
				s.audit = append(s.audit, e)
			}
		}
	}
	return s, nil
}

// Policy returns a policy by id.
func (s *Store) Policy(id string) (policy.Policy, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, ok := s.policies[id]
	return p, ok
}

// Policies returns all policies, in id order.
func (s *Store) Policies() []policy.Policy {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]policy.Policy, 0, len(s.policies))
	for _, p := range s.policies {
		out = append(out, p)
	}
	return out
}

// RecordIssued remembers a minted token's claims (for introspection).
func (s *Store) RecordIssued(c tokens.Claims) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.issued[c.TokenID] = c
}

// Issued returns the claims recorded at mint time, if any.
func (s *Store) Issued(tokenID string) (tokens.Claims, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.issued[tokenID]
	return c, ok
}

// Revoke marks a token id revoked, persisting the revocation list.
func (s *Store) Revoke(tokenID string, now time.Time) error {
	s.mu.Lock()
	s.revoked[tokenID] = now
	data, err := json.Marshal(s.revoked)
	s.mu.Unlock()
	if err != nil {
		return err
	}
	return writeAtomic(filepath.Join(s.dir, "revoked.json"), data)
}

// IsRevoked reports whether a token id was revoked.
func (s *Store) IsRevoked(tokenID string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.revoked[tokenID]
	return ok
}

// AppendAudit records one decision, durably (append + fsync) and in memory.
func (s *Store) AppendAudit(e AuditEntry) error {
	s.mu.Lock()
	s.audit = append(s.audit, e)
	line, err := json.Marshal(e)
	s.mu.Unlock()
	if err != nil {
		return err
	}
	f, err := os.OpenFile(filepath.Join(s.dir, "audit.jsonl"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o640)
	if err != nil {
		return fmt.Errorf("store: open audit log: %w", err)
	}
	defer f.Close()
	if _, err := f.Write(append(line, '\n')); err != nil {
		return fmt.Errorf("store: write audit log: %w", err)
	}
	return f.Sync()
}

// Audit returns the newest-first audit entries, up to limit.
func (s *Store) Audit(limit int) []AuditEntry {
	s.mu.Lock()
	defer s.mu.Unlock()
	if limit <= 0 || limit > len(s.audit) {
		limit = len(s.audit)
	}
	out := make([]AuditEntry, 0, limit)
	for i := len(s.audit) - 1; i >= 0 && len(out) < limit; i-- {
		out = append(out, s.audit[i])
	}
	return out
}

func writeAtomic(path string, data []byte) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o640); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func splitLines(data []byte) [][]byte {
	var out [][]byte
	start := 0
	for i, b := range data {
		if b == '\n' {
			if i > start {
				out = append(out, data[start:i])
			}
			start = i + 1
		}
	}
	if start < len(data) {
		out = append(out, data[start:])
	}
	return out
}
