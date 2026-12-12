# Development

Module: `github.com/davidgroves/portknockd`  
Go: **1.27** (`toolchain go1.27.5` in `go.mod`), `CGO_ENABLED=0`, `GOTOOLCHAIN=auto`

## Layout

| Path | Purpose |
| --- | --- |
| `cmd/portknockd`, `cmd/portknock` | Cobra entry points |
| `internal/knock` | Shared TOTP-style derivation (must stay identical for both binaries) |
| `internal/config` | Daemon TOML schema and validation |
| `internal/capture` | AF_PACKET + packet parse (Linux); stub on other OS |
| `internal/tracker` | Sequence match, single-use, hold-off, CIDR lists |
| `internal/firewall` | nftables / ipset / firewalld / exec backends |
| `internal/daemon` | Wiring, signals, optional HTTP metrics/health |
| `internal/client` | Profiles, keyring, knock sender |
| `deploy/` | Example configs, systemd, compose, firewall snippets |
| `scripts/integration.sh` | Privileged netns integration test |
| `scripts/e2e/` | Two-node Docker lab |

## Build

```bash
make build          # bin/portknockd and bin/portknock
make test
make vet
make lint           # no-op if golangci-lint is missing
make tidy
make clean
```

## Versioning

Version strings are derived from **git tags**, similar to Python’s `uv-dynamic-versioning`:

| Git state | Example `--version` |
| --- | --- |
| Tag `v1.2.3` at HEAD (clean) | `1.2.3` |
| 4 commits after `v1.2.3` | `1.2.3.dev4+gabcdef0` |
| Dirty working tree on a tag | `1.2.3+dirty` |
| No tags yet | `0.0.0.devN+gabcdef0` |

`scripts/git-version.sh` computes `VERSION` / `COMMIT` / `DATE`. The Makefile and `make image` pass them through `-ldflags` into `internal/version`. Tagged releases use the same fields via GoReleaser (`{{.Version}}` is the tag without a leading `v`).

```bash
make version                 # show resolved triple
./bin/portknock --version    # short
./bin/portknock version      # version + commit + date
```

Use tags named `vMAJOR.MINOR.PATCH` (semver). Untagged local builds still get a deterministic dev version from commit distance.

## Tests

```bash
make test           # unit tests
make integration    # netns test; re-execs in a privileged Docker container if not root
make e2e-up         # start pk-server / pk-client on 192.168.200.0/24
make e2e-test       # configure, knock, assert access
make e2e-down
```

Integration and e2e set `PORTKNOCKD_DISABLE_HOLDOFF=1` so restart hold-off does not force a ~60s wait. Do not use that variable in production.

E2E nodes are privileged Debian containers (not QEMU VMs). On this host, QEMU bridge attach needs root ACL changes in `/etc/qemu/bridge.conf`. Details: [`scripts/e2e/README.md`](scripts/e2e/README.md).

## Containers and release

```bash
make image          # local tag portknockd:local (distroless)
```

CI (`.github/workflows/ci.yaml`) runs vet, race tests, build, and integration on push/PR.  
Tagged releases (`v*`) use GoReleaser (`.goreleaser.yaml` + `.github/workflows/release.yaml`) to publish:

- static binaries as separate archives (`portknockd_*` Linux amd64/arm64; `portknock_*` linux/darwin/windows)
- multi-arch image to `ghcr.io/davidgroves/portknockd` (`{{version}}` and `latest`)

`Dockerfile` is the local multi-stage build. `Dockerfile.goreleaser` is the slim image GoReleaser copies pre-built binaries into (`$TARGETPLATFORM/…` layout for `dockers_v2`).

### Cut a release

1. `main` green (CI + local `make test` / `make integration` as needed).
2. Tag and push (creates the GitHub Release + GHCR image via Actions):

```bash
git tag -a v0.1.0 -m "v0.1.0"
git push origin v0.1.0
```

3. Watch `.github/workflows/release.yaml`; confirm assets and `ghcr.io/davidgroves/portknockd:0.1.0`.

Dry-run without publishing: `go run github.com/goreleaser/goreleaser/v2@latest release --snapshot --clean --skip=publish`.

## Useful config knobs for tests

- `PORTKNOCKD_DISABLE_HOLDOFF=1` — skip restart hold-off (`internal/tracker`)
- Inline `secret = "..."` in daemon TOML — allowed for tests; prefer `secret_file` otherwise
- `tracker.ClearHoldoffForTest()` — unit-test helper
