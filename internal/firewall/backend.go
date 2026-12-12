package firewall

import (
	"context"
	"fmt"
	"net/netip"
	"time"

	"github.com/davidgroves/portknockd/internal/config"
)

// Backend applies and removes temporary allow entries for knocker source IPs.
type Backend interface {
	Allow(ctx context.Context, set string, ip netip.Addr, ttl time.Duration) error
	Revoke(ctx context.Context, set string, ip netip.Addr) error
	Check(ctx context.Context) error
	Close() error
}

// New creates a backend from config.
func New(cfg config.FirewallConfig, setNames []string) (Backend, error) {
	switch cfg.Backend {
	case "nftables":
		return newNftables(cfg.Nftables, setNames)
	case "ipset":
		return newIPSet(setNames)
	case "firewalld":
		return newFirewalld(setNames)
	case "exec":
		return newExec(cfg.Exec), nil
	default:
		return nil, fmt.Errorf("unknown backend %q", cfg.Backend)
	}
}
