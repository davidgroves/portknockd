//go:build linux

package firewall

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"os/exec"
	"time"
)

// ipsetBackend uses the ipset CLI. Prefer CLI over netlink for broader
// compatibility with timeout-capable hash:ip sets managed by the admin.
type ipsetBackend struct {
	setNames map[string]struct{}
}

func newIPSet(setNames []string) (*ipsetBackend, error) {
	if _, err := exec.LookPath("ipset"); err != nil {
		return nil, fmt.Errorf("ipset binary not found in PATH: %w", err)
	}
	b := &ipsetBackend{setNames: make(map[string]struct{}, len(setNames))}
	for _, n := range setNames {
		b.setNames[n] = struct{}{}
	}
	return b, nil
}

func (b *ipsetBackend) Allow(ctx context.Context, set string, ip netip.Addr, ttl time.Duration) error {
	secs := int(ttl.Round(time.Second) / time.Second)
	if secs < 1 {
		secs = 1
	}
	cmd := exec.CommandContext(ctx, "ipset", "add", set, ip.String(), "timeout", fmt.Sprintf("%d", secs), "-exist")
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("ipset add: %w (%s)", err, string(out))
	}
	return nil
}

func (b *ipsetBackend) Revoke(ctx context.Context, set string, ip netip.Addr) error {
	cmd := exec.CommandContext(ctx, "ipset", "del", set, ip.String(), "-exist")
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("ipset del: %w (%s)", err, string(out))
	}
	return nil
}

func (b *ipsetBackend) Check(ctx context.Context) error {
	for name := range b.setNames {
		cmd := exec.CommandContext(ctx, "ipset", "list", name, "-name")
		out, err := cmd.CombinedOutput()
		if err != nil {
			return fmt.Errorf("ipset %q missing: %w (%s)", name, err, string(out))
		}
	}
	return nil
}

func (b *ipsetBackend) Close() error { return nil }

// Ensure net is referenced for possible future netlink path.
var _ = net.IP{}
