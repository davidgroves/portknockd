//go:build !linux

package capture

import (
	"context"
	"fmt"
	"log/slog"
)

// Config selects which interfaces and families to observe.
type Config struct {
	Interfaces      []string
	AddressFamilies []string
	Logger          *slog.Logger
}

// Capture is unavailable on non-Linux platforms.
type Capture struct{}

// Open always fails on non-Linux.
func Open(cfg Config) (*Capture, error) {
	return nil, fmt.Errorf("packet capture is only supported on Linux")
}

// Run is a no-op stub.
func (c *Capture) Run(ctx context.Context, handler func(Packet)) error {
	<-ctx.Done()
	return ctx.Err()
}

// Close is a no-op stub.
func (c *Capture) Close() error { return nil }
