#!/usr/bin/env bash
# Start two Debian e2e nodes (Docker) on 192.168.200.0/24.
set -euo pipefail
E2E_ROOT="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$E2E_ROOT/../.." && pwd)"
mkdir -p "$E2E_ROOT/state"

# Tear down leftover libvirt definitions from earlier attempts.
virsh destroy pk-server >/dev/null 2>&1 || true
virsh destroy pk-client >/dev/null 2>&1 || true
virsh undefine pk-server --remove-all-storage >/dev/null 2>&1 || true
virsh undefine pk-client --remove-all-storage >/dev/null 2>&1 || true
virsh net-destroy portknockd-e2e >/dev/null 2>&1 || true
virsh net-undefine portknockd-e2e >/dev/null 2>&1 || true

cd "$REPO_ROOT"
make build

cd "$E2E_ROOT"
docker compose -f compose.yaml pull
docker compose -f compose.yaml up -d

echo "==> provisioning packages on nodes"
for node in pk-server pk-client; do
  docker exec "$node" bash -c 'apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq nftables iproute2 procps ca-certificates >/dev/null'
done

echo "==> nodes ready"
echo "server: pk-server (192.168.200.10)"
echo "client: pk-client (192.168.200.20)"
echo "shell:  docker exec -it pk-server bash"
