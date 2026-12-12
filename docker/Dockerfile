# Quantum Vault node image for the local Docker testnet.
#
# The binary is built on the host (`cargo build --release -p qv-node`) and copied
# in: building inside Docker would need the full Rust + Wasm toolchain and take
# an hour per change. The base image matches the developer machine (Ubuntu
# 24.04, same glibc). Build from the repository root:
#
#   docker build -f docker/Dockerfile -t quantum-vault-node:local .
#
# (scripts/testnet.sh build does both steps.)
FROM ubuntu:24.04

RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates curl \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --create-home --user-group --shell /usr/sbin/nologin --home-dir /qv qv \
 && mkdir /data && chown qv:qv /data

COPY --chmod=0755 target/release/qv-node /usr/local/bin/qv-node

USER qv
# P2P, JSON-RPC, Prometheus
EXPOSE 30333 9944 9615
VOLUME ["/data"]

HEALTHCHECK --interval=10s --timeout=3s --start-period=30s --retries=3 \
  CMD curl -sf -H 'Content-Type: application/json' \
      -d '{"id":1,"jsonrpc":"2.0","method":"system_health","params":[]}' \
      http://127.0.0.1:9944 > /dev/null || exit 1

ENTRYPOINT ["/usr/local/bin/qv-node"]
