// Package tokens mints, verifies, and revokes the short-lived,
// scope-limited credentials the gate issues to attested sandboxes.
//
// A token is a self-contained, HMAC-SHA256-signed bearer credential
// (a minimal JWT-shaped token built on the standard library only, so
// there is no dependency to audit):
//
//	base64url(header) "." base64url(payload) "." base64url(hmac-sha256)
//
// The payload binds the credential to one sandbox and one measurement:
// sandbox_id, image_digest, workload, scopes, issued_at, expires_at.
// A token presented by a different sandbox, or after expiry, is rejected.
// Verification is stateless except for revocation, which the server
// tracks in its store. The HMAC key lives only in the gate process
// (from the GATE_HMAC_KEY environment variable); it is never logged
// and never leaves the process.
package tokens

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Claims is the signed payload of an issued token.
type Claims struct {
	TokenID     string    `json:"jti"`
	SandboxID   string    `json:"sandbox_id"`
	ImageDigest string    `json:"image_digest"`
	Workload    string    `json:"workload"`
	Scopes      []string  `json:"scopes"`
	IssuedAt    time.Time `json:"iat"`
	ExpiresAt   time.Time `json:"exp"`
}

// Issuer mints and verifies tokens with one HMAC key.
type Issuer struct {
	key []byte
}

// NewIssuer derives a 32-byte HMAC key from the operator-supplied secret.
// In production this secret comes from a KMS / secret manager, never
// from a config file checked into git.
func NewIssuer(secret []byte) (*Issuer, error) {
	if len(secret) == 0 {
		return nil, errors.New("tokens: HMAC secret must not be empty (set GATE_HMAC_KEY)")
	}
	sum := sha256.Sum256(secret)
	return &Issuer{key: sum[:]}, nil
}

// Mint creates a token bound to one sandbox, valid for ttl.
func (iss *Issuer) Mint(sandboxID, imageDigest, workload string, scopes []string, ttl time.Duration, now time.Time) (string, Claims, error) {
	id := make([]byte, 12)
	if _, err := rand.Read(id); err != nil {
		return "", Claims{}, fmt.Errorf("tokens: random token id: %w", err)
	}
	claims := Claims{
		TokenID:     hex.EncodeToString(id),
		SandboxID:   sandboxID,
		ImageDigest: imageDigest,
		Workload:    workload,
		Scopes:      append([]string(nil), scopes...),
		IssuedAt:    now.UTC().Truncate(time.Second),
		ExpiresAt:   now.UTC().Add(ttl).Truncate(time.Second),
	}
	header, _ := json.Marshal(map[string]string{"alg": "HS256", "typ": "AGT"})
	payload, err := json.Marshal(claims)
	if err != nil {
		return "", Claims{}, err
	}
	enc := base64.RawURLEncoding.EncodeToString(header) + "." + base64.RawURLEncoding.EncodeToString(payload)
	mac := hmac.New(sha256.New, iss.key)
	mac.Write([]byte(enc))
	sig := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	return enc + "." + sig, claims, nil
}

// Verify checks the signature, the shape, and the expiry of a token.
// It does NOT check revocation — the caller asks the store for that,
// because revocation is the one piece of state verification needs.
func (iss *Issuer) Verify(token string, now time.Time) (Claims, error) {
	var empty Claims
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return empty, errors.New("tokens: malformed token (expected header.payload.signature)")
	}
	mac := hmac.New(sha256.New, iss.key)
	mac.Write([]byte(parts[0] + "." + parts[1]))
	want := mac.Sum(nil)
	got, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || !hmac.Equal(got, want) {
		return empty, errors.New("tokens: signature mismatch (token was forged or the key changed)")
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return empty, fmt.Errorf("tokens: undecodable payload: %w", err)
	}
	var claims Claims
	if err := json.Unmarshal(payload, &claims); err != nil {
		return empty, fmt.Errorf("tokens: invalid claims: %w", err)
	}
	if claims.TokenID == "" || claims.SandboxID == "" {
		return empty, errors.New("tokens: claims missing token id or sandbox id")
	}
	if now.After(claims.ExpiresAt) {
		return empty, fmt.Errorf("tokens: token expired at %s", claims.ExpiresAt.Format(time.RFC3339))
	}
	if claims.IssuedAt.After(now.Add(time.Minute)) {
		return empty, errors.New("tokens: token issued in the future")
	}
	return claims, nil
}

// HasScope reports whether the token's claims permit a tool scope.
func (c Claims) HasScope(scope string) bool {
	for _, s := range c.Scopes {
		if s == scope {
			return true
		}
	}
	return false
}
