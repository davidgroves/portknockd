# End-to-end lab

Two small Debian Linux nodes on a private `192.168.200.0/24` Docker bridge:

| Node | Address | Role |
| --- | --- | --- |
| `pk-server` | 192.168.200.10 | runs `portknockd` + nftables |
| `pk-client` | 192.168.200.20 | runs `portknock` |

They are privileged Debian trixie containers (full netns, nftables, AF_PACKET) rather than QEMU VMs, because creating a QEMU bridge on this host requires root ACL changes in `/etc/qemu/bridge.conf`. Behaviour under test is the same.

## Usage

```bash
make e2e-up      # build binaries, start nodes, install nftables
make e2e-test    # configure, knock, assert access opens
make e2e-down    # destroy nodes
```

## Manual shells

```bash
docker exec -it pk-server bash
docker exec -it pk-client bash
```
