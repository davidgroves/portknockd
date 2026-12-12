# Agent notes

Guidance for agents working in this repo. Prefer this over rediscovering design from chat history.

## What this project is

Linux port-knock **daemon** (`portknockd`) + cross-platform **client** (`portknock`). Knocks are derived from a shared secret with a custom TOTP-style scheme (not RFC 6238 authenticator digits). The daemon does **not** bind ports for knocking; it observes packets via `AF_PACKET` and only adds the knocker's source IP to an admin-owned firewall set.

Settled product decisions (do not reopen without the user asking):

- Module path: `github.com/davidgroves/portknockd`, MIT license
- Two binaries (not one with subcommands)
- Custom HMAC derivation in `internal/knock` (shared by both binaries — keep them in lockstep)
- UDP and TCP SYN knocks, chosen per sequence; optional signed UDP payload
- Firewall backends: nftables, ipset, firewalld, exec
- Daemon **populate-set only** (never invents allow rules for ports)
- Set contents: **source IP only**
- Multi named credentials per sequence
- Single-use steps + CIDR allow/deny + optional signed payload
- Restart hold-off (refuse steps ≤ cur+skew after start); tests may disable via env
- Optional loopback HTTP for metrics/health
- Client: profiles + OS keyring; platforms linux/mac/windows
- Delivery: static binaries + OCI; GoReleaser + GitHub Actions; systemd + compose examples

## Where to change what

| Concern | Package |
| --- | --- |
| Port/payload derivation algorithm | `internal/knock` — change carefully; update golden tests |
| Daemon TOML fields | `internal/config` — validate strictly; keep examples in `deploy/examples/` in sync |
| Packet capture / parse | `internal/capture` — Linux build tag; stub elsewhere |
| Match / single-use / hold-off / CIDR | `internal/tracker` |
| Firewall mutate | `internal/firewall` — implement `Backend` |
| Process lifecycle | `internal/daemon` |
| Client profiles / send | `internal/client`, `cmd/portknock` |

User docs: `README.md`. Dev/build/test/release: `DEVELOPMENT.md`. Do not dump build recipes into the user README.

## Hard constraints

- `CGO_ENABLED=0` everywhere; do not introduce cgo (no libpcap).
- Daemon must not bind ports for the knock path. Optional HTTP is separate and off by default.
- Firewall ownership: only insert/delete set elements; admins declare sets and rules.
- Secrets: prefer `secret_file` / keyring; inline `secret` is for tests.
- Do not weaken single-use or hold-off for production paths. Tests may use `PORTKNOCKD_DISABLE_HOLDOFF=1` or `ClearHoldoffForTest()`.
- Knocking is concealment, not auth — do not market or document it as replacing SSH keys.

## Testing gotchas

- Go toolchain is **1.27.5** (`go 1.27.0` + `toolchain go1.27.5` in `go.mod`). Keep Docker/CI on `golang:1.27-bookworm` / `go-version-file: go.mod`.
- **Versioning is git-tag dynamic** (`scripts/git-version.sh`, uv-dynamic-versioning style). Do not hardcode release versions in source. Inject via `-ldflags` into `internal/version`. Tags must match `v[0-9]*` (e.g. `v1.2.3`). Cobra `--version` and the `version` subcommand both read `internal/version`.
- Integration (`scripts/integration.sh`) needs root or Docker privileged + nftables/iproute2. It re-execs into `golang:1.27-bookworm` when not root; keep `-buildvcs=false` so the container build works.
- E2E (`scripts/e2e/`) uses **Docker privileged Debian containers**, not QEMU. Libvirt/QEMU bridge attach failed here without root (`/etc/qemu/bridge.conf`). Do not "fix" e2e by switching back to libvirt unless the user has bridge ACL/root sorted.
- Never `pkill -f` patterns that appear in the same shell script text (matches the script itself). Use pid files or exact process names.
- After accepting a knock, the same TOTP step is rejected (single-use). Fresh daemon process resets in-memory used-state; hold-off still applies unless disabled.

## Coding conventions

- Match existing style: small packages under `internal/`, JSON `log/slog` in the daemon, cobra CLIs.
- Keep diffs focused; no drive-by refactors or unsolicited markdown.
- Update golden vectors in `internal/knock` if derivation inputs/algorithm change.
- When adding a config field, update `deploy/examples/portknockd.toml` and validation errors.
- New firewall backend: implement `Backend`, wire in `firewall.New`, add deploy notes under `deploy/`.

## Commands agents usually need

```bash
make build test
make integration
make e2e-up && make e2e-test
make e2e-down
make image
```

## Out of scope unless asked

- Rate limiting / lockout (discussed, not selected)
- Binding source IP into the sequence
- Close-knock / open-until-closed
- Kubernetes / Helm / deb-rpm packaging
- Switching capture to NFLOG, libpcap, or eBPF
