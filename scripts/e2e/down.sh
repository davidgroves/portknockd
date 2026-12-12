#!/usr/bin/env bash
set -euo pipefail
E2E_ROOT="$(cd "$(dirname "$0")" && pwd)"
cd "$E2E_ROOT"
docker compose -f compose.yaml down --remove-orphans >/dev/null 2>&1 || true
docker network rm portknockd-e2e >/dev/null 2>&1 || true
# Also clean any leftover libvirt artifacts from earlier attempts.
virsh destroy pk-server >/dev/null 2>&1 || true
virsh destroy pk-client >/dev/null 2>&1 || true
virsh undefine pk-server --remove-all-storage >/dev/null 2>&1 || true
virsh undefine pk-client --remove-all-storage >/dev/null 2>&1 || true
virsh net-destroy portknockd-e2e >/dev/null 2>&1 || true
virsh net-undefine portknockd-e2e >/dev/null 2>&1 || true
echo "==> e2e nodes removed"
