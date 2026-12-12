package client

import (
	"fmt"
	"net"
	"time"

	"github.com/davidgroves/portknockd/internal/knock"
)

// Send knocks host with the derived sequence.
func Send(host string, seq knock.Sequence, params knock.Params, delay time.Duration) error {
	for i, k := range seq.Knocks {
		addr := net.JoinHostPort(host, fmt.Sprintf("%d", k.Port))
		switch params.Protocol {
		case knock.ProtocolUDP:
			if err := sendUDP(addr, k.Payload); err != nil {
				return fmt.Errorf("knock %d/%d udp %s: %w", i+1, len(seq.Knocks), addr, err)
			}
		case knock.ProtocolTCP:
			if err := sendTCP(addr); err != nil {
				return fmt.Errorf("knock %d/%d tcp %s: %w", i+1, len(seq.Knocks), addr, err)
			}
		default:
			return fmt.Errorf("unsupported protocol %q", params.Protocol)
		}
		if i < len(seq.Knocks)-1 && delay > 0 {
			time.Sleep(delay)
		}
	}
	return nil
}

func sendUDP(addr string, payload []byte) error {
	conn, err := net.DialTimeout("udp", addr, 2*time.Second)
	if err != nil {
		return err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	if payload == nil {
		payload = []byte{}
	}
	_, err = conn.Write(payload)
	return err
}

func sendTCP(addr string) error {
	conn, err := net.DialTimeout("tcp", addr, 500*time.Millisecond)
	if err != nil {
		// Connection refused / timeout still means the SYN was sent, which is enough.
		if ne, ok := err.(net.Error); ok && ne.Timeout() {
			return nil
		}
		if op, ok := err.(*net.OpError); ok {
			if op.Err != nil {
				// ECONNREFUSED etc. — SYN reached the host.
				return nil
			}
		}
		// For most dial failures the SYN was still emitted; treat as success
		// unless it is a resolver error.
		if _, ok := err.(*net.DNSError); ok {
			return err
		}
		return nil
	}
	_ = conn.Close()
	return nil
}
