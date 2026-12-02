ARG VERSION=dev
ARG COMMIT=none

FROM golang:1.27.4 AS builder
ARG VERSION
ARG COMMIT
WORKDIR /src

# TLS roots for the scratch runtime stage; installing them here makes the COPY
# source explicit instead of relying on the base image's package set.
RUN apt-get update && \
    apt-get install -y --no-install-recommends ca-certificates && \
    rm -rf /var/lib/apt/lists/*

COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -ldflags "-s -w -X github.com/encodeous/nylon/internal/buildinfo.Version=${VERSION} -X github.com/encodeous/nylon/internal/buildinfo.Commit=${COMMIT}" -o /nylon ./cmd/nylon

FROM ubuntu:latest AS debug

ARG DEBIAN_FRONTEND=noninteractive

RUN apt-get update && \
    apt-get install -y --no-install-recommends \
    iputils-ping \
    iperf3 \
    curl \
    iproute2 \
    iptables \
    jq \
    fping \
    mtr-tiny \
    wireguard-tools \
    net-tools \
    tcpdump \
    dnsutils \
    netcat-openbsd \
    tmux \
    # for demo \
    asciinema \
    python3 && \
    rm -rf /var/lib/apt/lists/*

COPY --from=builder /nylon /usr/local/bin/nylon

WORKDIR /app/config

ENTRYPOINT ["/usr/local/bin/nylon", "run", "-v", "-w", "--dbg-trace-tc"]

# Last stage: the default target of a plain `docker build .` is the runtime image.
FROM scratch AS runtime

# Copy binary and TLS roots from builder
COPY --from=builder /nylon /usr/local/bin/nylon
COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt

WORKDIR /app/config

ENTRYPOINT ["/usr/local/bin/nylon", "run"]
