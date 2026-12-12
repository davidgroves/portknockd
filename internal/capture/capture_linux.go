//go:build linux

package capture

import (
	"context"
	"encoding/binary"
	"fmt"
	"log/slog"
	"net"
	"sync"
	"syscall"
	"unsafe"

	"golang.org/x/net/bpf"
	"golang.org/x/sys/unix"
)

// Config selects which interfaces and families to observe.
type Config struct {
	Interfaces      []string // empty = all
	AddressFamilies []string // ipv4, ipv6
	Logger          *slog.Logger
}

// Capture reads knock-candidate packets via AF_PACKET.
type Capture struct {
	cfg      Config
	fd       int
	ifIndex  map[int]string
	wantIPv4 bool
	wantIPv6 bool
	mu       sync.Mutex
	closed   bool
}

// Open creates an AF_PACKET SOCK_DGRAM socket with a coarse BPF filter.
func Open(cfg Config) (*Capture, error) {
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	wantIPv4, wantIPv6 := false, false
	for _, af := range cfg.AddressFamilies {
		switch af {
		case "ipv4":
			wantIPv4 = true
		case "ipv6":
			wantIPv6 = true
		}
	}
	if !wantIPv4 && !wantIPv6 {
		wantIPv4, wantIPv6 = true, true
	}

	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_DGRAM, int(htons(unix.ETH_P_ALL)))
	if err != nil {
		return nil, fmt.Errorf("af_packet socket: %w", err)
	}

	c := &Capture{
		cfg:      cfg,
		fd:       fd,
		ifIndex:  map[int]string{},
		wantIPv4: wantIPv4,
		wantIPv6: wantIPv6,
	}

	if err := c.applyBPF(); err != nil {
		_ = unix.Close(fd)
		return nil, err
	}

	// Bind to specific interfaces or to any.
	if len(cfg.Interfaces) == 0 {
		if err := c.bindIndex(0); err != nil {
			_ = unix.Close(fd)
			return nil, err
		}
	} else {
		for _, name := range cfg.Interfaces {
			iface, err := net.InterfaceByName(name)
			if err != nil {
				_ = unix.Close(fd)
				return nil, fmt.Errorf("interface %q: %w", name, err)
			}
			c.ifIndex[iface.Index] = name
			if err := c.bindIndex(iface.Index); err != nil {
				_ = unix.Close(fd)
				return nil, fmt.Errorf("bind %q: %w", name, err)
			}
		}
	}

	// When binding multiple interfaces, AF_PACKET only keeps the last bind.
	// For multiple interfaces, bind to any (0) and filter by ifindex in userspace.
	if len(cfg.Interfaces) > 1 {
		if err := c.bindIndex(0); err != nil {
			_ = unix.Close(fd)
			return nil, err
		}
	} else if len(cfg.Interfaces) == 1 {
		// already bound above
	}

	return c, nil
}

func (c *Capture) bindIndex(index int) error {
	addr := &unix.SockaddrLinklayer{
		Protocol: htons(unix.ETH_P_ALL),
		Ifindex:  index,
	}
	return unix.Bind(c.fd, addr)
}

func (c *Capture) applyBPF() error {
	// Keep the kernel filter intentionally coarse. SOCK_DGRAM already strips the
	// link header; version and TCP SYN checks happen in Go where they are easier
	// to get right across IPv4/IPv6 extension headers.
	filter := []bpf.Instruction{
		bpf.RetConstant{Val: 262144},
	}
	assembled, err := bpf.Assemble(filter)
	if err != nil {
		return fmt.Errorf("assemble bpf: %w", err)
	}
	prog := unix.SockFprog{
		Len:    uint16(len(assembled)),
		Filter: (*unix.SockFilter)(unsafe.Pointer(&assembled[0])),
	}
	return unix.SetsockoptSockFprog(c.fd, unix.SOL_SOCKET, unix.SO_ATTACH_FILTER, &prog)
}

// Run reads packets until ctx is cancelled, calling handler for each candidate.
func (c *Capture) Run(ctx context.Context, handler func(Packet)) error {
	buf := make([]byte, 65536)
	for {
		if err := ctx.Err(); err != nil {
			return nil
		}
		// Set a short read deadline via SO_RCVTIMEO so we can observe cancellation.
		tv := unix.Timeval{Sec: 0, Usec: 200000}
		if err := unix.SetsockoptTimeval(c.fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv); err != nil {
			return err
		}

		n, from, err := unix.Recvfrom(c.fd, buf, 0)
		if err != nil {
			if errno, ok := err.(syscall.Errno); ok && (errno == syscall.EAGAIN || errno == syscall.EWOULDBLOCK || errno == syscall.EINTR) {
				continue
			}
			c.mu.Lock()
			closed := c.closed
			c.mu.Unlock()
			if closed || ctx.Err() != nil {
				return nil
			}
			return err
		}
		if n <= 0 {
			continue
		}

		sll, ok := from.(*unix.SockaddrLinklayer)
		if !ok {
			continue
		}
		if len(c.ifIndex) > 0 {
			if _, allowed := c.ifIndex[sll.Ifindex]; !allowed {
				continue
			}
		}

		c.dispatch(sll.Protocol, buf[:n], sll.Ifindex, handler)
	}
}

// dispatch parses and handles one packet, recovering from any parser
// panic so a malformed packet can never kill the daemon.
func (c *Capture) dispatch(protocol uint16, b []byte, ifIndex int, handler func(Packet)) {
	defer func() {
		if r := recover(); r != nil {
			c.cfg.Logger.Error("capture: recovered panic handling packet", "panic", r)
		}
	}()
	pkt, err := c.parseByProto(protocol, b)
	if err != nil {
		return
	}
	pkt.IfIndex = ifIndex
	handler(pkt)
}

func (c *Capture) parseByProto(protocol uint16, b []byte) (Packet, error) {
	switch protocol {
	case unix.ETH_P_IP:
		if !c.wantIPv4 {
			return Packet{}, errSkip
		}
		return ParseIPv4(b)
	case unix.ETH_P_IPV6:
		if !c.wantIPv6 {
			return Packet{}, errSkip
		}
		return ParseIPv6(b)
	default:
		// Some kernels report host-endian; also try swapping.
		swapped := htons(protocol)
		switch swapped {
		case unix.ETH_P_IP:
			if !c.wantIPv4 {
				return Packet{}, errSkip
			}
			return ParseIPv4(b)
		case unix.ETH_P_IPV6:
			if !c.wantIPv6 {
				return Packet{}, errSkip
			}
			return ParseIPv6(b)
		}
		// Fallback: inspect version nibble.
		if len(b) > 0 {
			v := b[0] >> 4
			if v == 4 && c.wantIPv4 {
				return ParseIPv4(b)
			}
			if v == 6 && c.wantIPv6 {
				return ParseIPv6(b)
			}
		}
		return Packet{}, errSkip
	}
}

// Close releases the socket.
func (c *Capture) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return nil
	}
	c.closed = true
	return unix.Close(c.fd)
}

func htons(v uint16) uint16 {
	b := make([]byte, 2)
	binary.BigEndian.PutUint16(b, v)
	return binary.LittleEndian.Uint16(b)
}
