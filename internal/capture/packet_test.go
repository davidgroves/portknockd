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
