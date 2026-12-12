package capture

import (
	"encoding/binary"
	"net/netip"
	"testing"
)

func TestParseIPv4UDP(t *testing.T) {
	// Minimal IPv4 + UDP to port 12345 with 2-byte payload.
	b := make([]byte, 20+8+2)
	b[0] = 0x45
	b[9] = 17 // UDP
	copy(b[12:16], netip.MustParseAddr("192.0.2.1").AsSlice())
	copy(b[16:20], netip.MustParseAddr("192.0.2.2").AsSlice())
	binary.BigEndian.PutUint16(b[20:22], 40000) // sport
	binary.BigEndian.PutUint16(b[22:24], 12345) // dport
	binary.BigEndian.PutUint16(b[24:26], 10)    // length
	b[28] = 0xaa
	b[29] = 0xbb

	pkt, err := ParseIPv4(b)
	if err != nil {
		t.Fatal(err)
	}
	if pkt.Src.String() != "192.0.2.1" || pkt.DstPort != 12345 || pkt.Protocol != ProtocolUDP {
		t.Fatalf("unexpected packet: %+v", pkt)
	}
	if len(pkt.Payload) != 2 || pkt.Payload[0] != 0xaa {
		t.Fatalf("payload: %v", pkt.Payload)
	}
}

func TestParseIPv6OversizedExtensionHeader(t *testing.T) {
	// Hop-by-hop header claiming a huge length on a short packet whose
	// next header is UDP must error, not panic slicing b[off:].
	b := make([]byte, 48)
	b[0] = 0x60
	b[6] = 0 // hop-by-hop options
	copy(b[8:24], netip.MustParseAddr("2001:db8::1").AsSlice())
	b[40] = 17   // next header: UDP
	b[41] = 0xff // claimed extension length -> off = 2088
	if _, err := ParseIPv6(b); err == nil {
		t.Fatal("expected error for oversized extension header")
	}
}

func TestParseIPv6FragmentHeader(t *testing.T) {
	// Fragment header is fixed 8 bytes even if the reserved byte is set.
	b := make([]byte, 40+8+8+2)
	b[0] = 0x60
	b[6] = 44 // fragment
	copy(b[8:24], netip.MustParseAddr("2001:db8::2").AsSlice())
	b[40] = 17   // next: UDP
	b[41] = 0xff // reserved; must not be treated as a length
	b[48] = 0x30 // UDP src port high byte (arbitrary)
	binary.BigEndian.PutUint16(b[48+2:48+4], 12345)
	binary.BigEndian.PutUint16(b[48+4:48+6], 10) // UDP length 8+2
	b[48+8] = 0xaa
	b[48+9] = 0xbb
	pkt, err := ParseIPv6(b)
	if err != nil {
		t.Fatal(err)
	}
	if pkt.DstPort != 12345 || len(pkt.Payload) != 2 {
		t.Fatalf("unexpected packet: %+v", pkt)
	}
}

func FuzzParseIPv6(f *testing.F) {
	f.Add(make([]byte, 48))
	seed := make([]byte, 48)
	seed[0] = 0x60
	seed[6] = 0
	seed[40] = 17
	seed[41] = 0xff
	f.Add(seed)
	f.Fuzz(func(t *testing.T, b []byte) {
		_, _ = ParseIPv6(b) // must never panic
	})
}

func FuzzParseIPv4(f *testing.F) {
	f.Add(make([]byte, 28))
	seed := make([]byte, 28)
	seed[0] = 0x45
	seed[9] = 17
	f.Add(seed)
	f.Fuzz(func(t *testing.T, b []byte) {
		_, _ = ParseIPv4(b) // must never panic
	})
}

func TestParseIPv4TCPSYN(t *testing.T) {
	b := make([]byte, 20+20)
	b[0] = 0x45
	b[9] = 6
	copy(b[12:16], netip.MustParseAddr("198.51.100.1").AsSlice())
	binary.BigEndian.PutUint16(b[22:24], 22)
	b[33] = 0x02 // SYN
	pkt, err := ParseIPv4(b)
	if err != nil {
		t.Fatal(err)
	}
	if pkt.Protocol != ProtocolTCP || pkt.DstPort != 22 {
		t.Fatalf("%+v", pkt)
	}
	b[33] = 0x12 // SYN+ACK should skip
	if _, err := ParseIPv4(b); err == nil {
		t.Fatal("expected skip for SYN+ACK")
	}
}
