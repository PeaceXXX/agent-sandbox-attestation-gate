# syntax=docker/dockerfile:1
# Multi-stage build: compile with Go, ship a distroless image running
# as a non-root user. No shell, no package manager in the final image —
# the same least-privilege instinct the gate applies to sandboxes.
FROM golang:1.24-alpine AS build
WORKDIR /src
COPY go.mod ./
COPY cmd/ ./cmd/
COPY internal/ ./internal/
RUN CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o /out/gate ./cmd/gate && \
    CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o /out/agent ./cmd/agent

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/gate /usr/local/bin/gate
COPY data/policies.json /data/policies.json
COPY data/sandbox-fs/ /data/sandbox-fs/
ENV GATE_HMAC_KEY=""
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/gate", "-addr", ":8080", "-data", "/data"]
