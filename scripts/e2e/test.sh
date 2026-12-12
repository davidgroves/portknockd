#!/usr/bin/env bash
# End-to-end: lock a TCP port behind an nft set, knock, verify access.
set -euo pipefail
E2E_ROOT="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$E2E_ROOT/../.." && pwd)"
STATE="$E2E_ROOT/state"
SERVER_IP=192.168.200.10
CLIENT_IP=192.168.200.20
mkdir -p "$STATE"

cd "$REPO_ROOT"
make build

if ! docker ps --format '{{.Names}}' | grep -qx pk-server; then
  "$E2E_ROOT/up.sh"
fi

SECRET="$("$REPO_ROOT/bin/portknock" keygen | awk '/^[A-Z2-7]+$/{print; exit}')"
printf '%s\n' "$SECRET" > "$STATE/shared.secret"

echo "==> configuring server"
docker exec -e CLIENT_IP="$CLIENT_IP" pk-server bash -c '
set -euo pipefail
mkdir -p /etc/portknockd/secrets
install -m 0755 /opt/portknockd/bin/portknockd /usr/local/bin/portknockd
install -m 0600 /opt/portknockd/state/shared.secret /etc/portknockd/secrets/laptop

command -v nc >/dev/null || (apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq netcat-openbsd >/dev/null)

cat >/usr/local/bin/fake-ssh.sh <<'"'"'SH'"'"'
#!/bin/bash
while true; do
  echo OK | nc -l -p 22 -q 1 || true
done
SH
chmod +x /usr/local/bin/fake-ssh.sh
if [[ -f /tmp/fake-ssh.pid ]]; then kill "$(cat /tmp/fake-ssh.pid)" 2>/dev/null || true; fi
nohup /usr/local/bin/fake-ssh.sh >/tmp/fake-ssh.log 2>&1 & echo $! >/tmp/fake-ssh.pid

IFACE=$(ip -o -4 route show to default 2>/dev/null | awk "{print \$5; exit}")
if [[ -z "${IFACE}" ]]; then
  IFACE=$(ip -o link show | awk -F": " "\$2!=\"lo\"{print \$2; exit}" | cut -d@ -f1)
fi

nft flush ruleset
nft add table inet filter
nft add set inet filter knock_ssh4 "{ type ipv4_addr; flags timeout; }"
nft add chain inet filter input "{ type filter hook input priority filter; policy drop; }"
nft add rule inet filter input ct state established,related accept
nft add rule inet filter input iif "lo" accept
nft add rule inet filter input ip protocol icmp accept
nft add rule inet filter input tcp dport 22 ip saddr @knock_ssh4 accept

cat >/etc/portknockd/portknockd.toml <<TOML
[capture]
interfaces = ["${IFACE}"]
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
allow_ttl = "120s"
set_v4 = "knock_ssh4"
  [[sequence.credential]]
  name = "laptop"
  secret_file = "/etc/portknockd/secrets/laptop"
TOML

if [[ -f /tmp/portknockd.pid ]]; then kill "$(cat /tmp/portknockd.pid)" 2>/dev/null || true; fi
nohup env PORTKNOCKD_DISABLE_HOLDOFF=1 /usr/local/bin/portknockd --config /etc/portknockd/portknockd.toml >/tmp/portknockd.log 2>&1 & echo $! >/tmp/portknockd.pid
sleep 0.7
kill -0 "$(cat /tmp/portknockd.pid)"
echo "daemon up on ${IFACE}"
'

echo "==> configuring client"
docker exec pk-client bash -c "
set -euo pipefail
install -m 0755 /opt/portknockd/bin/portknock /usr/local/bin/portknock
command -v nc >/dev/null || (apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq netcat-openbsd >/dev/null)
mkdir -p /root/.config/portknock
install -m 0600 /opt/portknockd/state/shared.secret /root/.config/portknock/secret
cat >/root/.config/portknock/config.toml <<TOML
[[profile]]
name = \"server\"
host = \"${SERVER_IP}\"
protocol = \"udp\"
period = \"30s\"
length = 4
port_range = \"1024-32767\"
payload = \"none\"
secret_file = \"/root/.config/portknock/secret\"
delay = \"50ms\"
TOML
"

echo "==> verifying port 22 blocked before knock"
if docker exec pk-client bash -c "nc -z -w 2 ${SERVER_IP} 22"; then
  echo "error: port 22 unexpectedly open before knock" >&2
  docker exec pk-server cat /tmp/portknockd.log || true
  exit 1
fi
echo "blocked before knock: OK"

echo "==> knocking"
docker exec pk-client portknock knock server

echo "==> verifying allow"
sleep 0.5
docker exec pk-server nft list set inet filter knock_ssh4 | grep -q "${CLIENT_IP}"
docker exec pk-client bash -c "nc -z -w 3 ${SERVER_IP} 22"
echo "==> e2e test passed"
