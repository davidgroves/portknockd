//go:build linux

package firewall

import (
	"context"
	"fmt"
	"net/netip"
	"sync"
	"time"

	"github.com/godbus/dbus/v5"
)

const firewalldDest = "org.fedoraproject.FirewallD1"
const firewalldPath = "/org/fedoraproject/FirewallD1"
const firewalldIface = "org.fedoraproject.FirewallD1"
const firewalldIPSetIface = "org.fedoraproject.FirewallD1.ipset"

type firewalldBackend struct {
	setNames map[string]struct{}
	mu       sync.Mutex
	timers   map[string]*time.Timer // key: set|ip
}

func newFirewalld(setNames []string) (*firewalldBackend, error) {
	b := &firewalldBackend{
		setNames: make(map[string]struct{}, len(setNames)),
		timers:   make(map[string]*time.Timer),
	}
	for _, n := range setNames {
		b.setNames[n] = struct{}{}
	}
	return b, nil
}

func (b *firewalldBackend) conn() (*dbus.Conn, error) {
	return dbus.SystemBus()
}

func (b *firewalldBackend) Allow(ctx context.Context, set string, ip netip.Addr, ttl time.Duration) error {
	_ = ctx
	conn, err := b.conn()
	if err != nil {
		return err
	}
	obj := conn.Object(firewalldDest, dbus.ObjectPath(firewalldPath))
	call := obj.Call(firewalldIface+".addEntryFromIPSet", 0, set, ip.String())
	if call.Err != nil {
		// Fallback method name used by some firewalld versions.
		call = obj.Call("org.fedoraproject.FirewallD1.ipset.addEntry", 0, set, ip.String())
		if call.Err != nil {
			return fmt.Errorf("firewalld add entry: %w", call.Err)
		}
	}

	key := set + "|" + ip.String()
	b.mu.Lock()
	if t, ok := b.timers[key]; ok {
		t.Stop()
	}
	b.timers[key] = time.AfterFunc(ttl, func() {
		_ = b.Revoke(context.Background(), set, ip)
	})
	b.mu.Unlock()
	return nil
}

func (b *firewalldBackend) Revoke(ctx context.Context, set string, ip netip.Addr) error {
	_ = ctx
	key := set + "|" + ip.String()
	b.mu.Lock()
	if t, ok := b.timers[key]; ok {
		t.Stop()
		delete(b.timers, key)
	}
	b.mu.Unlock()

	conn, err := b.conn()
	if err != nil {
		return err
	}
	obj := conn.Object(firewalldDest, dbus.ObjectPath(firewalldPath))
	call := obj.Call(firewalldIface+".removeEntryFromIPSet", 0, set, ip.String())
	if call.Err != nil {
		call = obj.Call("org.fedoraproject.FirewallD1.ipset.removeEntry", 0, set, ip.String())
		if call.Err != nil {
			return fmt.Errorf("firewalld remove entry: %w", call.Err)
		}
	}
	return nil
}

func (b *firewalldBackend) Check(ctx context.Context) error {
	_ = ctx
	conn, err := b.conn()
	if err != nil {
		return err
	}
	obj := conn.Object(firewalldDest, dbus.ObjectPath(firewalldPath))
	var names []string
	if err := obj.Call(firewalldIface+".getIPSets", 0).Store(&names); err != nil {
		// Older API
		if err2 := obj.Call(firewalldIPSetIface+".getIPSets", 0).Store(&names); err2 != nil {
			return fmt.Errorf("firewalld getIPSets: %w", err)
		}
	}
	have := make(map[string]struct{}, len(names))
	for _, n := range names {
		have[n] = struct{}{}
	}
	for name := range b.setNames {
		if _, ok := have[name]; !ok {
			return fmt.Errorf("firewalld ipset %q not found", name)
		}
	}
	return nil
}

func (b *firewalldBackend) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	for key, t := range b.timers {
		t.Stop()
		delete(b.timers, key)
	}
	return nil
}
