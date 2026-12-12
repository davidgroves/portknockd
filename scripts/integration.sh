#!/usr/bin/env bash
# Network-namespace integration test for exec + nftables backends.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

if [[ "$(id -u)" -ne 0 ]]; then
  if command -v docker >/dev/null; then
    echo "re-executing inside privileged container..."
    docker run --rm --privileged \
      -e GOTOOLCHAIN=auto \
      -v "$ROOT:/src" -w /src \
      golang:1.27-bookworm \
      bash -c 'apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq nftables iproute2 >/dev/null && ./scripts/integration.sh'
    exit $?
  fi
  echo "need root or docker for integration tests" >&2
  exit 1
fi

make build
BIN="$ROOT/bin"
TMP="$(mktemp -d)"
SERVER_NS=pk-server
CLIENT_NS=pk-client
VETH_S=veth-s
VETH_C=veth-c
DAEMON_PID=""

cleanup() {
  if [[ -n "${DAEMON_PID}" ]]; then
    kill "$DAEMON_PID" 2>/dev/null || true
    wait "$DAEMON_PID" 2>/dev/null || true
  fi
  ip netns del "$SERVER_NS" 2>/dev/null || true
  ip netns del "$CLIENT_NS" 2>/dev/null || true
  rm -rf "$TMP"
}
trap cleanup EXIT

ip netns del "$SERVER_NS" 2>/dev/null || true
ip netns del "$CLIENT_NS" 2>/dev/null || true
ip netns add "$SERVER_NS"
ip netns add "$CLIENT_NS"
ip link add "$VETH_S" type veth peer name "$VETH_C"
ip link set "$VETH_S" netns "$SERVER_NS"
ip link set "$VETH_C" netns "$CLIENT_NS"
ip -n "$SERVER_NS" addr add 10.200.0.1/24 dev "$VETH_S"
ip -n "$CLIENT_NS" addr add 10.200.0.2/24 dev "$VETH_C"
ip -n "$SERVER_NS" link set lo up
ip -n "$CLIENT_NS" link set lo up
ip -n "$SERVER_NS" link set "$VETH_S" up
ip -n "$CLIENT_NS" link set "$VETH_C" up

SECRET="$("$BIN/portknock" keygen | awk '/^[A-Z2-7]+$/{print; exit}')"
printf '%s\n' "$SECRET" > "$TMP/secret"
chmod 600 "$TMP/secret"

cat > "$TMP/open.sh" <<EOS
#!/bin/bash
touch "$TMP/allowed-\$2"
EOS
cat > "$TMP/close.sh" <<EOS
#!/bin/bash
rm -f "$TMP/allowed-\$2"
EOS
chmod +x "$TMP/open.sh" "$TMP/close.sh"

cat > "$TMP/portknockd-exec.toml" <<EOF
[capture]
interfaces = ["$VETH_S"]
address_families = ["ipv4"]

[firewall]
backend = "exec"
[firewall.exec]
open = ["$TMP/open.sh", "{set}", "{ip}", "{ttl}"]
close = ["$TMP/close.sh", "{set}", "{ip}"]

[[sequence]]
name = "ssh"
protocol = "udp"
period = "30s"
skew = 1
length = 4
port_range = "1024-32767"
sequence_timeout = "10s"
allow_ttl = "8s"
set_v4 = "knock4"
  [[sequence.credential]]
  name = "laptop"
  secret_file = "$TMP/secret"
EOF

cat > "$TMP/client.toml" <<EOF
[[profile]]
name = "test"
host = "10.200.0.1"
protocol = "udp"
period = "30s"
length = 4
port_range = "1024-32767"
payload = "none"
secret_file = "$TMP/secret"
delay = "50ms"
EOF

export PORTKNOCKD_DISABLE_HOLDOFF=1
ip netns exec "$SERVER_NS" env PORTKNOCKD_DISABLE_HOLDOFF=1 \
  "$BIN/portknockd" --config "$TMP/portknockd-exec.toml" >"$TMP/daemon.log" 2>&1 &
DAEMON_PID=$!
sleep 0.5

ip netns exec "$CLIENT_NS" "$BIN/portknock" --config "$TMP/client.toml" knock test

for _ in $(seq 1 50); do
  if [[ -f "$TMP/allowed-10.200.0.2" ]]; then
    echo "exec backend: allow OK"
    break
  fi
  sleep 0.1
done
[[ -f "$TMP/allowed-10.200.0.2" ]] || { echo "allow file missing"; cat "$TMP/daemon.log"; exit 1; }

if command -v nft >/dev/null; then
  ip netns exec "$SERVER_NS" nft flush ruleset
  ip netns exec "$SERVER_NS" nft -f - <<'NFT'
table inet filter {
  set knock4 {
    type ipv4_addr
    flags timeout
  }
  chain input {
    type filter hook input priority filter; policy accept;
  }
}
NFT
  cat > "$TMP/portknockd-nft.toml" <<EOF
[capture]
interfaces = ["$VETH_S"]
address_families = ["ipv4"]
[firewall]
backend = "nftables"
[firewall.nftables]
family = "inet"
table = "filter"
[[sequence]]
name = "ssh"
protocol = "udp"
period = "30s"
skew = 1
length = 4
port_range = "1024-32767"
sequence_timeout = "10s"
allow_ttl = "30s"
set_v4 = "knock4"
  [[sequence.credential]]
  name = "laptop"
  secret_file = "$TMP/secret"
EOF
  kill "$DAEMON_PID" 2>/dev/null || true
  wait "$DAEMON_PID" 2>/dev/null || true
  # Wait for next TOTP window so single-use from the exec test does not collide
  # when using the same secret (daemon state is fresh, but same wall-clock step).
  sleep 1
  ip netns exec "$SERVER_NS" env PORTKNOCKD_DISABLE_HOLDOFF=1 \
    "$BIN/portknockd" --config "$TMP/portknockd-nft.toml" >"$TMP/daemon-nft.log" 2>&1 &
  DAEMON_PID=$!
  sleep 0.5
  ip netns exec "$CLIENT_NS" "$BIN/portknock" --config "$TMP/client.toml" knock test
  for _ in $(seq 1 50); do
    if ip netns exec "$SERVER_NS" nft list set inet filter knock4 2>/dev/null | grep -q '10.200.0.2'; then
      echo "nftables backend: allow OK"
      break
    fi
    sleep 0.1
  done
  ip netns exec "$SERVER_NS" nft list set inet filter knock4 | grep -q '10.200.0.2' || {
    echo "nft set missing client IP"
    cat "$TMP/daemon-nft.log"
    exit 1
  }
fi

echo "integration tests passed"
