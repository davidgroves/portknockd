package knock

import (
	"encoding/hex"
	"testing"
	"time"
)

func testSecret(t *testing.T) []byte {
	t.Helper()
	// Fixed 32-byte secret for golden vectors.
	raw, err := DecodeSecret("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA")
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestDeriveGolden(t *testing.T) {
	secret := testSecret(t)
	p := DefaultParams()
	p.Length = 4
	p.PortMin = 1024
	p.PortMax = 32767

	// Fixed step so the vector is stable across machines.
	const step uint64 = 55555555
	seq, err := Derive(secret, p, step)
	if err != nil {
		t.Fatal(err)
	}
	if seq.Step != step {
		t.Fatalf("step: got %d want %d", seq.Step, step)
	}
	want := []uint16{30002, 20261, 23663, 22758}
	if len(seq.Knocks) != len(want) {
		t.Fatalf("len: got %d want %d", len(seq.Knocks), len(want))
	}
	for i, k := range seq.Knocks {
		if k.Port != want[i] {
			t.Errorf("knock[%d]: got %d want %d", i, k.Port, want[i])
		}
		if k.Payload != nil {
			t.Errorf("knock[%d]: unexpected payload", i)
		}
	}
}

func TestDeriveSignedPayload(t *testing.T) {
	secret := testSecret(t)
	p := DefaultParams()
	p.Payload = PayloadSigned
	const step uint64 = 55555555
	seq, err := Derive(secret, p, step)
	if err != nil {
		t.Fatal(err)
	}
	for i, k := range seq.Knocks {
		if len(k.Payload) != PayloadTagLen {
			t.Fatalf("knock[%d]: payload len %d", i, len(k.Payload))
		}
	}
	// Tag must be deterministic.
	seq2, err := Derive(secret, p, step)
	if err != nil {
		t.Fatal(err)
	}
	for i := range seq.Knocks {
		if hex.EncodeToString(seq.Knocks[i].Payload) != hex.EncodeToString(seq2.Knocks[i].Payload) {
			t.Fatalf("payload not deterministic at %d", i)
		}
	}
}

func TestDeriveNoConsecutiveDuplicates(t *testing.T) {
	secret := testSecret(t)
	p := DefaultParams()
	p.Length = 8
	for step := uint64(1); step < 200; step++ {
		seq, err := Derive(secret, p, step)
		if err != nil {
			t.Fatal(err)
		}
		for i := 1; i < len(seq.Knocks); i++ {
			if seq.Knocks[i].Port == seq.Knocks[i-1].Port {
				t.Fatalf("step %d: consecutive duplicate port %d", step, seq.Knocks[i].Port)
			}
		}
	}
}

func TestDeriveExcludesPorts(t *testing.T) {
	secret := testSecret(t)
	p := DefaultParams()
	p.ExcludePorts = []uint16{2000, 2001, 2002}
	for step := uint64(1); step < 50; step++ {
		seq, err := Derive(secret, p, step)
		if err != nil {
			t.Fatal(err)
		}
		for _, k := range seq.Knocks {
			for _, ex := range p.ExcludePorts {
				if k.Port == ex {
					t.Fatalf("excluded port %d appeared", ex)
				}
			}
		}
	}
}

func TestDeriveWindowSkew(t *testing.T) {
	secret := testSecret(t)
	p := DefaultParams()
	p.Skew = 1
	t0 := time.Unix(int64(p.Period.Seconds())*1000, 0)
	seqs, err := DeriveWindow(secret, p, t0)
	if err != nil {
		t.Fatal(err)
	}
	if len(seqs) != 3 {
		t.Fatalf("got %d sequences, want 3", len(seqs))
	}
	cur := Step(t0, p.Period)
	if seqs[0].Step != cur-1 || seqs[1].Step != cur || seqs[2].Step != cur+1 {
		t.Fatalf("unexpected steps: %+v", []uint64{seqs[0].Step, seqs[1].Step, seqs[2].Step})
	}
}

func TestParamsValidate(t *testing.T) {
	p := DefaultParams()
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}
	bad := p
	bad.Payload = PayloadSigned
	bad.Protocol = ProtocolTCP
	if err := bad.Validate(); err == nil {
		t.Fatal("expected signed+tcp to fail")
	}
}

func TestParamsValidateBounds(t *testing.T) {
	p := DefaultParams()
	for name, mutate := range map[string]func(*Params){
		"sub-second period": func(p *Params) { p.Period = 500_000_000 },
		"skew too large":    func(p *Params) { p.Skew = MaxSkew + 1 },
		"length too small":  func(p *Params) { p.Length = MinLength - 1 },
		"span too small":    func(p *Params) { p.PortMin, p.PortMax = 1024, 1100 },
	} {
		bad := p
		mutate(&bad)
		if err := bad.Validate(); err == nil {
			t.Errorf("%s: expected validate error", name)
		}
	}
	// Step must never panic, even called directly with a bad period.
	_ = Step(time.Unix(1_700_000_000, 0), 500_000_000)
	_ = Step(time.Unix(1_700_000_000, 0), 0)
}

func TestSecretRoundTrip(t *testing.T) {
	raw, err := GenerateSecret()
	if err != nil {
		t.Fatal(err)
	}
	enc := EncodeSecret(raw)
	got, err := DecodeSecret(enc)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != len(raw) {
		t.Fatal("length mismatch")
	}
	for i := range raw {
		if raw[i] != got[i] {
			t.Fatal("mismatch")
		}
	}
}
