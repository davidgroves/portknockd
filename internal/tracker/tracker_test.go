package tracker

import (
	"net/netip"
	"testing"
	"time"

	"github.com/davidgroves/portknockd/internal/capture"
	"github.com/davidgroves/portknockd/internal/config"
	"github.com/davidgroves/portknockd/internal/knock"
)

type fakeClock struct{ t time.Time }

func (f *fakeClock) Now() time.Time { return f.t }

func testSecret(t *testing.T) []byte {
	t.Helper()
	raw, err := knock.DecodeSecret("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA")
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestTrackerAcceptsSequence(t *testing.T) {
	secret := testSecret(t)
	params := knock.DefaultParams()
	params.Period = 30 * time.Second
	params.Skew = 1
	params.Length = 4

	clk := &fakeClock{t: time.Unix(1_700_000_000, 0)}
	cfg := &config.Loaded{
		Sequences: []config.LoadedSequence{{
			Name:            "ssh",
			Params:          params,
			SequenceTimeout: 10 * time.Second,
			AllowTTL:        60 * time.Second,
			SetV4:           "knock4",
			Credentials:     []config.LoadedCredential{{Name: "laptop", Secret: secret}},
		}},
	}
	trk := New(cfg, clk)
	trk.ClearHoldoffForTest()

	seq, err := knock.DeriveAt(secret, params, clk.Now())
	if err != nil {
		t.Fatal(err)
	}
	src := netip.MustParseAddr("192.0.2.10")
	var match *Match
	for _, k := range seq.Knocks {
		m, _ := trk.Handle(capture.Packet{
			Src: src, DstPort: k.Port, Protocol: capture.ProtocolUDP,
		})
		if m != nil {
			match = m
		}
		clk.t = clk.t.Add(50 * time.Millisecond)
	}
	if match == nil {
		t.Fatal("expected match")
	}
	if match.Credential != "laptop" || match.Source != src {
		t.Fatalf("unexpected match: %+v", match)
	}

	// Single-use: same step rejected.
	clk.t = clk.t.Add(time.Second)
	seq2, _ := knock.DeriveAt(secret, params, clk.Now())
	var rejected bool
	for _, k := range seq2.Knocks {
		_, evs := trk.Handle(capture.Packet{
			Src: src, DstPort: k.Port, Protocol: capture.ProtocolUDP,
		})
		for _, e := range evs {
			if e.Type == "reject" && e.Reason == "single-use" {
				rejected = true
			}
		}
		clk.t = clk.t.Add(50 * time.Millisecond)
	}
	if !rejected {
		t.Fatal("expected single-use reject")
	}
}

func TestTrackerContiguityBreak(t *testing.T) {
	secret := testSecret(t)
	params := knock.DefaultParams()
	clk := &fakeClock{t: time.Unix(1_700_000_030, 0)}
	cfg := &config.Loaded{
		Sequences: []config.LoadedSequence{{
			Name: "ssh", Params: params, SequenceTimeout: 10 * time.Second,
			AllowTTL: 60 * time.Second, SetV4: "knock4",
			Credentials: []config.LoadedCredential{{Name: "laptop", Secret: secret}},
		}},
	}
	trk := New(cfg, clk)
	trk.ClearHoldoffForTest()
	seq, _ := knock.DeriveAt(secret, params, clk.Now())
	src := netip.MustParseAddr("192.0.2.11")

	trk.Handle(capture.Packet{Src: src, DstPort: seq.Knocks[0].Port, Protocol: capture.ProtocolUDP})
	clk.t = clk.t.Add(50 * time.Millisecond)
	// Noise packet breaks the run.
	trk.Handle(capture.Packet{Src: src, DstPort: 9, Protocol: capture.ProtocolUDP})
	clk.t = clk.t.Add(50 * time.Millisecond)
	for i := 1; i < len(seq.Knocks); i++ {
		m, _ := trk.Handle(capture.Packet{Src: src, DstPort: seq.Knocks[i].Port, Protocol: capture.ProtocolUDP})
		if m != nil {
			t.Fatal("should not match after contiguity break")
		}
		clk.t = clk.t.Add(50 * time.Millisecond)
	}
}

func TestTrackerCIDRDeny(t *testing.T) {
	secret := testSecret(t)
	params := knock.DefaultParams()
	clk := &fakeClock{t: time.Unix(1_700_000_060, 0)}
	cfg := &config.Loaded{
		Sequences: []config.LoadedSequence{{
			Name: "ssh", Params: params, SequenceTimeout: 10 * time.Second,
			AllowTTL: 60 * time.Second, SetV4: "knock4",
			DenyFrom:    []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")},
			Credentials: []config.LoadedCredential{{Name: "laptop", Secret: secret}},
		}},
	}
	trk := New(cfg, clk)
	trk.ClearHoldoffForTest()
	seq, _ := knock.DeriveAt(secret, params, clk.Now())
	src := netip.MustParseAddr("192.0.2.50")
	var rejected bool
	for _, k := range seq.Knocks {
		_, evs := trk.Handle(capture.Packet{Src: src, DstPort: k.Port, Protocol: capture.ProtocolUDP})
		for _, e := range evs {
			if e.Reason == "cidr" {
				rejected = true
			}
		}
		clk.t = clk.t.Add(50 * time.Millisecond)
	}
	if !rejected {
		t.Fatal("expected cidr reject")
	}
}

func TestTrackerSignedPayloadExactLength(t *testing.T) {
	secret := testSecret(t)
	params := knock.DefaultParams()
	params.Payload = knock.PayloadSigned
	clk := &fakeClock{t: time.Unix(1_700_000_120, 0)}
	cfg := &config.Loaded{
		Sequences: []config.LoadedSequence{{
			Name: "ssh", Params: params, SequenceTimeout: 10 * time.Second,
			AllowTTL: 60 * time.Second, SetV4: "knock4",
			Credentials: []config.LoadedCredential{{Name: "laptop", Secret: secret}},
		}},
	}
	seq, _ := knock.DeriveAt(secret, params, clk.Now())
	src := netip.MustParseAddr("192.0.2.60")

	// Valid tag with trailing junk must not match.
	trk := New(cfg, clk)
	trk.ClearHoldoffForTest()
	for _, k := range seq.Knocks {
		junk := append(append([]byte(nil), k.Payload...), 0x00)
		m, _ := trk.Handle(capture.Packet{Src: src, DstPort: k.Port, Protocol: capture.ProtocolUDP, Payload: junk})
		if m != nil {
			t.Fatal("tag with trailing junk should not match")
		}
		clk.t = clk.t.Add(50 * time.Millisecond)
	}

	// Exact tags match (also exercises the per-step valid cache).
	trk2 := New(cfg, clk)
	trk2.ClearHoldoffForTest()
	var match *Match
	for _, k := range seq.Knocks {
		m, _ := trk2.Handle(capture.Packet{Src: src, DstPort: k.Port, Protocol: capture.ProtocolUDP, Payload: k.Payload})
		if m != nil {
			match = m
		}
		clk.t = clk.t.Add(50 * time.Millisecond)
	}
	if match == nil {
		t.Fatal("expected signed match")
	}
}

func TestTrackerHoldoff(t *testing.T) {
	secret := testSecret(t)
	params := knock.DefaultParams()
	clk := &fakeClock{t: time.Unix(1_700_000_090, 0)}
	cfg := &config.Loaded{
		Sequences: []config.LoadedSequence{{
			Name: "ssh", Params: params, SequenceTimeout: 10 * time.Second,
			AllowTTL: 60 * time.Second, SetV4: "knock4",
			Credentials: []config.LoadedCredential{{Name: "laptop", Secret: secret}},
		}},
	}
	trk := New(cfg, clk) // holdoff active
	seq, _ := knock.DeriveAt(secret, params, clk.Now())
	src := netip.MustParseAddr("192.0.2.12")
	var rejected bool
	for _, k := range seq.Knocks {
		_, evs := trk.Handle(capture.Packet{Src: src, DstPort: k.Port, Protocol: capture.ProtocolUDP})
		for _, e := range evs {
			if e.Reason == "holdoff" {
				rejected = true
			}
		}
		clk.t = clk.t.Add(50 * time.Millisecond)
	}
	if !rejected {
		t.Fatal("expected holdoff reject")
	}
}
