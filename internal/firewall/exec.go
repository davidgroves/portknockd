package firewall

import (
	"context"
	"fmt"
	"net/netip"
	"os/exec"
	"strings"
	"sync"
	"time"

	"github.com/davidgroves/portknockd/internal/config"
)

type execBackend struct {
	open  []string
	close []string
	mu    sync.Mutex
	timers map[string]*time.Timer
}

func newExec(cfg config.ExecConfig) *execBackend {
	return &execBackend{
		open:   append([]string(nil), cfg.Open...),
		close:  append([]string(nil), cfg.Close...),
		timers: make(map[string]*time.Timer),
	}
}

func (b *execBackend) Allow(ctx context.Context, set string, ip netip.Addr, ttl time.Duration) error {
	if err := b.run(ctx, b.open, set, ip, ttl); err != nil {
		return err
	}
	if len(b.close) == 0 {
		return nil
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

func (b *execBackend) Revoke(ctx context.Context, set string, ip netip.Addr) error {
	key := set + "|" + ip.String()
	b.mu.Lock()
	if t, ok := b.timers[key]; ok {
		t.Stop()
		delete(b.timers, key)
	}
	b.mu.Unlock()
	if len(b.close) == 0 {
		return nil
	}
	return b.run(ctx, b.close, set, ip, 0)
}

func (b *execBackend) Check(ctx context.Context) error {
	_ = ctx
	if len(b.open) == 0 {
		return fmt.Errorf("exec open command empty")
	}
	if _, err := exec.LookPath(b.open[0]); err != nil {
		return fmt.Errorf("exec open binary: %w", err)
	}
	return nil
}

func (b *execBackend) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	for key, t := range b.timers {
		t.Stop()
		delete(b.timers, key)
	}
	return nil
}

func (b *execBackend) run(ctx context.Context, tmpl []string, set string, ip netip.Addr, ttl time.Duration) error {
	if len(tmpl) == 0 {
		return fmt.Errorf("empty command template")
	}
	args := make([]string, len(tmpl))
	replacer := strings.NewReplacer(
		"{set}", set,
		"{ip}", ip.String(),
		"{ttl}", fmt.Sprintf("%d", int(ttl.Round(time.Second)/time.Second)),
	)
	for i, part := range tmpl {
		args[i] = replacer.Replace(part)
	}
	cmd := exec.CommandContext(ctx, args[0], args[1:]...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("exec %v: %w (%s)", args, err, string(out))
	}
	return nil
}
