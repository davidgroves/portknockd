# portknockd

TOTP-style port-knock daemon and client for Linux.

The daemon watches traffic with an `AF_PACKET` socket (no listen ports for knocking), derives time-based knock sequences from shared secrets, and adds the knocker's source IP to an admin-declared firewall set. Your own firewall rules decide which services that opens.

## Components

| Binary | Role |
| --- | --- |
| `portknockd` | Linux daemon |
| `portknock` | Cross-platform CLI client (`knock`, `show`, `keygen`, `secret`) |

## Quick start

```bash
make build
./bin/portknock keygen
```

1. Write the printed secret to a file on the server (for example `/etc/portknockd/secrets/laptop`).
2. Copy the matching client profile snippet into your user config (see [`deploy/examples/client.toml`](deploy/examples/client.toml)).
3. Load an nftables ruleset that declares the sets the daemon will fill ([`deploy/nftables/knock.nft`](deploy/nftables/knock.nft)).
4. Point the daemon at a TOML config ([`deploy/examples/portknockd.toml`](deploy/examples/portknockd.toml)).

```bash
sudo ./bin/portknockd --config /etc/portknockd/portknockd.toml
portknock knock myserver
```

`portknock show myserver` prints the current port sequence without sending it. `portknock secret set myserver` stores the secret in the OS keyring when `secret_keyring = true`.

## How the sequence is shared

Client and daemon never exchange the code. They share a long-lived secret once, then each derives the same ports from `HMAC-SHA256(secret, "portknockd/v1" || time_step || counter)`. Default period is 30s with ±1 step skew for clock drift.

## Firewall backends

The daemon only inserts the knocker's **source IP** into a set you own:

| Backend | Notes |
| --- | --- |
| **nftables** (recommended) | Kernel timeouts; see [`deploy/nftables/knock.nft`](deploy/nftables/knock.nft) |
| **ipset** | For iptables/ip6tables; see [`deploy/ipset/setup.sh`](deploy/ipset/setup.sh) |
| **firewalld** | D-Bus ipset entries, daemon-timed expiry; see [`deploy/firewalld/setup.md`](deploy/firewalld/setup.md) |
| **exec** | Templated `open` / `close` commands (`{set}`, `{ip}`, `{ttl}`) |

## Config examples

| File | Use |
| --- | --- |
| [`deploy/examples/portknockd.toml`](deploy/examples/portknockd.toml) | Daemon + nftables (recommended) |
| [`deploy/examples/portknockd-ipset.toml`](deploy/examples/portknockd-ipset.toml) | Daemon + ipset |
| [`deploy/examples/portknockd-firewalld.toml`](deploy/examples/portknockd-firewalld.toml) | Daemon + firewalld |
| [`deploy/examples/portknockd-exec.toml`](deploy/examples/portknockd-exec.toml) | Daemon + exec templates |
| [`deploy/examples/portknockd-advanced.toml`](deploy/examples/portknockd-advanced.toml) | Signed UDP, TCP, CIDR, multi-cred, metrics |
| [`deploy/examples/client.toml`](deploy/examples/client.toml) | Client profiles (`~/.config/portknock/config.toml`) |

## Deploy

- Hardened systemd unit: [`deploy/systemd/portknockd.service`](deploy/systemd/portknockd.service)
- Host-network container example: [`deploy/compose/compose.yaml`](deploy/compose/compose.yaml)

The daemon needs `CAP_NET_RAW` (packet capture) and `CAP_NET_ADMIN` (firewall updates). Optional metrics/health listen on loopback only when `[http] listen` is set in the config.

## Security notes

- Knocking is a concealment layer, not authentication. Keep SSH keys / real auth behind it.
- Sequences are single-use within a time step; after a daemon restart, knocks are refused until earlier windows age out (about 60s with default period and skew).
- Optional `payload = "signed"` attaches a truncated HMAC to UDP knocks so plain port-only tools cannot replay a sniffed sequence without the tag.

## License

MIT

Developer build, test, and release notes live in [`DEVELOPMENT.md`](DEVELOPMENT.md).
