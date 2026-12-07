// Command agent is the demo client: it plays one AI agent sandbox.
// It presents attestation evidence to the gate, receives a short-lived
// scoped token, and uses it to call one read-only tool — the exact
// flow a real agent runtime would follow before touching any tool.
//
//	Usage:
//	  go run ./cmd/agent -gate http://localhost:8080 -evidence examples/evidence-good.json -tool files.read -arg path=notes.txt
//
// Evidence files are generated with the current time by
// examples/make-evidence.sh, because evidence older than the policy's
// max age is rejected by design.
package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
)

func main() {
	gate := flag.String("gate", "http://localhost:8080", "gate base URL")
	evidencePath := flag.String("evidence", "examples/evidence-good.json", "evidence JSON file")
	policyID := flag.String("policy", "prod-agents", "policy to attest under")
	tool := flag.String("tool", "files.read", "tool to call after attesting")
	arg := flag.String("arg", "path=notes.txt", "single tool argument as key=value")
	flag.Parse()

	ev, err := os.ReadFile(*evidencePath)
	if err != nil {
		fatal(err)
	}
	attestBody, _ := json.Marshal(map[string]any{
		"policy_id": *policyID,
		"evidence":  json.RawMessage(ev),
	})
	resp, err := post(*gate+"/v1/attest", attestBody, "")
	if err != nil {
		fatal(err)
	}
	if resp.StatusCode != http.StatusCreated {
		fmt.Printf("attestation DENIED (%s):\n%s\n", resp.Status, readAll(resp.Body))
		os.Exit(1)
	}
	var issued struct {
		Token     string   `json:"token"`
		TokenID   string   `json:"token_id"`
		Scopes    []string `json:"scopes"`
		ExpiresAt string   `json:"expires_at"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&issued); err != nil {
		fatal(err)
	}
	resp.Body.Close()
	fmt.Printf("attested: token %s scopes=%v expires=%s\n", issued.TokenID, issued.Scopes, issued.ExpiresAt)

	kv := strings.SplitN(*arg, "=", 2)
	args := map[string]string{}
	if len(kv) == 2 {
		args[kv[0]] = kv[1]
	}
	toolBody, _ := json.Marshal(map[string]any{"args": args})
	resp, err = post(*gate+"/v1/tools/"+*tool, toolBody, issued.Token)
	if err != nil {
		fatal(err)
	}
	defer resp.Body.Close()
	fmt.Printf("tool %s -> %s:\n%s\n", *tool, resp.Status, readAll(resp.Body))
	if resp.StatusCode != http.StatusOK {
		os.Exit(1)
	}
}

func post(url string, body []byte, token string) (*http.Response, error) {
	req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	return http.DefaultClient.Do(req)
}

func readAll(r io.Reader) string {
	b, _ := io.ReadAll(r)
	return strings.TrimSpace(string(b))
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, "agent:", err)
	os.Exit(1)
}
