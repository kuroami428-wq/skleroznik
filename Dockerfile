# Skleroznik: local knowledge-base daemon (web UI + MCP), pure-Go SQLite
# (modernc.org/sqlite) — no CGO, a single static binary.

# --- Stage 1: build ----------------------------------------------------------
# Pinned to the go.mod toolchain (go 1.27.2) so GOTOOLCHAIN never tries to
# download a different one inside the build.
FROM golang:1.27.2-alpine AS build

RUN apk add --no-cache ca-certificates tzdata

WORKDIR /src

# Cache modules and the build cache across image builds (BuildKit mounts).
COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod \
    go mod download

COPY . .
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 GOOS=linux \
    go build -trimpath -ldflags="-s -w" -o /bin/sklr ./cmd/skleroznik

# --- Stage 2: runtime --------------------------------------------------------
FROM alpine:3.21

# ca-certificates: nothing in sklr talks to the internet, but the base image
# keeps TLS verification working if that ever changes. tzdata: local timestamps
# in logs/history snapshots. wget comes from busybox and serves the HEALTHCHECK.
RUN apk add --no-cache ca-certificates tzdata

# Non-root user, UID/GID 1000: notes are plain .md files on the host volume and
# must stay editable by the host user, never root. Override with
# `user: "<uid>:<gid>"` in docker-compose.yml when bind-mounting your own dirs.
RUN addgroup -g 1000 sklr \
 && adduser -D -H -u 1000 -G sklr sklr

# Data layout (all under $HOME, which the default config expands to):
#   ~/.agents/knowledge      — notes, skleroznik.yaml, .history/, .vault/
#   ~/.cache/skleroznik      — SQLite FTS5 index (index.db_path in the config)
#   ~/.local/state/skleroznik — audit.jsonl
# The directories are pre-created and owned by sklr, so named docker volumes
# inherit that ownership on first use.
ENV HOME=/home/sklr
RUN mkdir -p /home/sklr/.agents/knowledge \
             /home/sklr/.cache/skleroznik \
             /home/sklr/.local/state/skleroznik \
 && chown -R sklr:sklr /home/sklr

COPY --from=build /bin/sklr /usr/local/bin/sklr

USER sklr
WORKDIR /home/sklr

# Inside the container the daemon must listen on 0.0.0.0 (otherwise traffic
# from outside the container cannot reach it); docker-compose.yml binds the
# host port to 127.0.0.1 so the knowledge base never leaves the machine.
# The daemon itself normalizes 0.0.0.0 deep links back to http://127.0.0.1:7860.
EXPOSE 7860

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD wget -q -O /dev/null http://127.0.0.1:7860/api/meta || exit 1

# First run with no config anywhere writes the embedded default
# skleroznik.yaml automatically (EnsureDefaultConfig) — zero manual steps.
ENTRYPOINT ["sklr", "daemon", "--addr", "0.0.0.0:7860"]
