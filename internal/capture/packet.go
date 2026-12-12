package capture

import (
	"encoding/binary"
	"errors"
	"net/netip"
)

// Protocol matches knock.Protocol values without importing knock.
type Protocol string

const (
	ProtocolUDP Protocol = "udp"
	ProtocolTCP Protocol = "tcp"
)

// Packet is a knock-candidate observed on the wire.
type Packet struct {
	Src      netip.Addr
	DstPort  uint16
	Protocol Protocol
	Payload  []byte
	IfIndex  int
}

var (
	errTooShort = errors.New("packet too short")
	errSkip     = errors.New("not a knock candidate")
)

// ParseIPv4 parses an IPv4 packet starting at the IP header (SOCK_DGRAM AF_PACKET).
func ParseIPv4(b []byte) (Packet, error) {
	if len(b) < 20 {
		return Packet{}, errTooShort
	}
	ihl := int(b[0]&0x0f) * 4
	if ihl < 20 || len(b) < ihl {
		return Packet{}, errTooShort
	}
	proto := b[9]
	src, ok := netip.AddrFromSlice(b[12:16])
	if !ok {
		return Packet{}, errSkip
	}
	return parseL4(src, proto, b[ihl:])
}

// ParseIPv6 parses an IPv6 packet starting at the IP header.
func ParseIPv6(b []byte) (Packet, error) {
	if len(b) < 40 {
		return Packet{}, errTooShort
	}
	next := b[6]
	src, ok := netip.AddrFromSlice(b[8:24])
	if !ok {
		return Packet{}, errSkip
	}
	off := 40
	// Skip a small number of extension headers.
	for i := 0; i < 8; i++ {
		switch next {
		case 6, 17: // TCP, UDP
			return parseL4(src, next, b[off:])
		case 0, 43, 44, 60: // hop-by-hop, routing, fragment, dest opts
			if len(b) < off+2 {
				return Packet{}, errTooShort
			}
			hdrLen := int(b[off+1])*8 + 8
			next = b[off]
			off += hdrLen
		case 51: // AH
			if len(b) < off+2 {
				return Packet{}, errTooShort
			}
			hdrLen := int(b[off+1])*4 + 8
			next = b[off]
			off += hdrLen
		default:
			return Packet{}, errSkip
		}
	}
	return Packet{}, errSkip
}

func parseL4(src netip.Addr, proto byte, b []byte) (Packet, error) {
	switch proto {
	case 17: // UDP
		if len(b) < 8 {
			return Packet{}, errTooShort
		}
		dst := binary.BigEndian.Uint16(b[2:4])
		payload := append([]byte(nil), b[8:]...)
		return Packet{Src: src, DstPort: dst, Protocol: ProtocolUDP, Payload: payload}, nil
	case 6: // TCP
		if len(b) < 20 {
			return Packet{}, errTooShort
		}
		dst := binary.BigEndian.Uint16(b[2:4])
		flags := b[13]
		// SYN without ACK only.
		if flags&0x02 == 0 || flags&0x10 != 0 {
			return Packet{}, errSkip
		}
		return Packet{Src: src, DstPort: dst, Protocol: ProtocolTCP}, nil
	default:
		return Packet{}, errSkip
	}
}
