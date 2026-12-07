// Command gate runs the attestation gate server.
//
//	Usage:
//	  GATE_HMAC_KEY=<secret> go run ./cmd/gate [-addr :8080] [-data ./data]
//
// The HMAC key signs issued tokens. Generate one with e.g.
// `openssl rand -hex 32` and pass it via the environment — never commit
// it. A missing key is a fatal startup error: a gate that cannot sign
// tokens must not start and silently issue unsigned credentials.
package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/PeaceXXX/agent-sandbox-attestation-gate/internal/server"
	"github.com/PeaceXXX/agent-sandbox-attestation-gate/internal/store"
	"github.com/PeaceXXX/agent-sandbox-attestation-gate/internal/tokens"
)

func main() {
	addr := flag.String("addr", ":8080", "listen address")
	dataDir := flag.String("data", "./data", "directory holding policies.json (and where audit.jsonl / revoked.json live)")
	flag.Parse()

	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))

	secret := os.Getenv("GATE_HMAC_KEY")
	issuer, err := tokens.NewIssuer([]byte(secret))
	if err != nil {
		log.Error("cannot start gate", "error", err)
		os.Exit(1)
	}
	st, err := store.New(*dataDir)
	if err != nil {
		log.Error("cannot load store", "error", err)
		os.Exit(1)
	}
	filesRoot := *dataDir + "/sandbox-fs"
	if err := os.MkdirAll(filesRoot, 0o750); err != nil {
		log.Error("cannot create sandbox file root", "error", err)
		os.Exit(1)
	}

	handler := server.New(server.Config{Store: st, Issuer: issuer, Logger: log, FilesRoot: filesRoot})
	srv := &http.Server{Addr: *addr, Handler: handler, ReadHeaderTimeout: 5 * time.Second}

	go func() {
		log.Info("attestation gate listening", "addr", *addr, "policies", len(st.Policies()))
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Error("server failed", "error", err)
			os.Exit(1)
		}
	}()

	// Graceful shutdown: in-flight attestations finish, then exit.
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)
	<-stop
	log.Info("shutting down")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := srv.Shutdown(ctx); err != nil {
		fmt.Fprintln(os.Stderr, "shutdown:", err)
		os.Exit(1)
	}
}
