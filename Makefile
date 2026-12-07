GO ?= go

.PHONY: build test vet run demo clean

build:
	$(GO) build -o bin/gate ./cmd/gate
	$(GO) build -o bin/agent ./cmd/agent

test:
	$(GO) test ./...

vet:
	$(GO) vet ./...

# Run the gate locally (generates a dev HMAC key; do not use in production).
run: build
	GATE_HMAC_KEY=$$(openssl rand -hex 32) ./bin/gate -addr :8080 -data ./data

# Full end-to-end demo: fresh evidence, attest, tool call, denial cases.
demo: build
	./examples/demo.sh

clean:
	rm -rf bin/
