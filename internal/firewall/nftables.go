//go:build linux

package firewall

import (
	"context"
	"fmt"
	"net/netip"
	"time"

	"github.com/davidgroves/portknockd/internal/config"
	"github.com/google/nftables"
)

type nftablesBackend struct {
	family   nftables.TableFamily
	table    string
	setNames map[string]struct{}
}

func newNftables(cfg config.NftablesConfig, setNames []string) (*nftablesBackend, error) {
	family := nftables.TableFamilyINet
	switch cfg.Family {
	case "", "inet":
		family = nftables.TableFamilyINet
	case "ip":
		family = nftables.TableFamilyIPv4
	case "ip6":
		family = nftables.TableFamilyIPv6
	default:
		return nil, fmt.Errorf("unsupported nftables family %q", cfg.Family)
	}
	b := &nftablesBackend{
		family:   family,
		table:    cfg.Table,
		setNames: make(map[string]struct{}, len(setNames)),
	}
	for _, n := range setNames {
		b.setNames[n] = struct{}{}
	}
	return b, nil
}

func (b *nftablesBackend) conn() (*nftables.Conn, error) {
	return nftables.New()
}

func (b *nftablesBackend) findSet(c *nftables.Conn, name string) (*nftables.Set, error) {
	table := &nftables.Table{Name: b.table, Family: b.family}
	sets, err := c.GetSets(table)
	if err != nil {
		return nil, fmt.Errorf("list sets in %s %s: %w", cfgFamily(b.family), b.table, err)
	}
	for _, s := range sets {
		if s.Name == name {
			return s, nil
		}
	}
	return nil, fmt.Errorf("set %q not found in table %s", name, b.table)
}

func (b *nftablesBackend) Allow(ctx context.Context, set string, ip netip.Addr, ttl time.Duration) error {
	_ = ctx
	c, err := b.conn()
	if err != nil {
		return err
	}
	s, err := b.findSet(c, set)
	if err != nil {
		return err
	}
	key, err := ipKey(ip)
	if err != nil {
		return err
	}
	elem := nftables.SetElement{
		Key:     key,
		Timeout: ttl,
	}
	if err := c.SetAddElements(s, []nftables.SetElement{elem}); err != nil {
		return err
	}
	return c.Flush()
}

func (b *nftablesBackend) Revoke(ctx context.Context, set string, ip netip.Addr) error {
	_ = ctx
	c, err := b.conn()
	if err != nil {
		return err
	}
	s, err := b.findSet(c, set)
	if err != nil {
		return err
	}
	key, err := ipKey(ip)
	if err != nil {
		return err
	}
	if err := c.SetDeleteElements(s, []nftables.SetElement{{Key: key}}); err != nil {
		return err
	}
	return c.Flush()
}

func (b *nftablesBackend) Check(ctx context.Context) error {
	_ = ctx
	c, err := b.conn()
	if err != nil {
		return err
	}
	for name := range b.setNames {
		if _, err := b.findSet(c, name); err != nil {
			return err
		}
	}
	return nil
}

func (b *nftablesBackend) Close() error { return nil }

func ipKey(ip netip.Addr) ([]byte, error) {
	if ip.Is4() {
		a := ip.As4()
		return a[:], nil
	}
	if ip.Is6() {
		a := ip.As16()
		return a[:], nil
	}
	return nil, fmt.Errorf("unsupported address %s", ip)
}

func cfgFamily(f nftables.TableFamily) string {
	switch f {
	case nftables.TableFamilyINet:
		return "inet"
	case nftables.TableFamilyIPv4:
		return "ip"
	case nftables.TableFamilyIPv6:
		return "ip6"
	default:
		return fmt.Sprintf("%d", f)
	}
}
