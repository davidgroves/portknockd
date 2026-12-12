package knock

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"time"
)

const (
	// Domain separates this scheme from other HMAC uses of the same secret.
	Domain = "portknockd/v1"

	// DefaultPeriod is the TOTP step duration.
	DefaultPeriod = 30 * time.Second
	// DefaultSkew is how many adjacent time steps to accept.
	DefaultSkew = 1
	// DefaultLength is the number of knocks in a sequence.
	DefaultLength = 4
	// DefaultPortMin / DefaultPortMax bound derived destination ports.
	DefaultPortMin = 1024
	DefaultPortMax = 32767
	// SecretBytes is the recommended secret length.
	SecretBytes = 32
	// PayloadTagLen is the truncated HMAC tag length for signed UDP knocks.
	PayloadTagLen = 16
)

// Protocol identifies the knock packet type.
type Protocol string

const (
	ProtocolUDP Protocol = "udp"
	ProtocolTCP Protocol = "tcp"
)

// PayloadMode controls whether UDP knocks carry an authenticating tag.
type PayloadMode string

const (
	PayloadNone   PayloadMode = "none"
	PayloadSigned PayloadMode = "signed"
)

// Params are the non-secret inputs shared by client and daemon for a sequence.
type Params struct {
	Period       time.Duration
	Skew         int
	Length       int
	PortMin      uint16
	PortMax      uint16
	ExcludePorts []uint16
	Protocol     Protocol
	Payload      PayloadMode
}

// DefaultParams returns the recommended defaults.
func DefaultParams() Params {
	return Params{
		Period:   DefaultPeriod,
		Skew:     DefaultSkew,
		Length:   DefaultLength,
		PortMin:  DefaultPortMin,
		PortMax:  DefaultPortMax,
		Protocol: ProtocolUDP,
		Payload:  PayloadNone,
	}
}

const (
	// MinPeriod / MaxPeriod bound the TOTP step duration. Sub-second
	// periods previously made Step divide by zero.
	MinPeriod = time.Second
	MaxPeriod = time.Hour
	// MaxSkew bounds the acceptance window (and DeriveWindow cost).
	MaxSkew = 5
	// MinLength / MinPortSpan enforce a minimum sequence entropy.
	MinLength   = 3
	MinPortSpan = 1000
)

// Validate checks Params for consistency.
func (p Params) Validate() error {
	if p.Period < MinPeriod || p.Period > MaxPeriod {
		return fmt.Errorf("period must be between %s and %s", MinPeriod, MaxPeriod)
	}
	if p.Skew < 0 || p.Skew > MaxSkew {
		return fmt.Errorf("skew must be between 0 and %d", MaxSkew)
	}
	if p.Length < MinLength || p.Length > 16 {
		return fmt.Errorf("length must be between %d and 16", MinLength)
	}
	if p.PortMin == 0 || p.PortMax == 0 || p.PortMin > p.PortMax {
		return errors.New("invalid port range")
	}
	if p.Protocol != ProtocolUDP && p.Protocol != ProtocolTCP {
		return fmt.Errorf("unsupported protocol %q", p.Protocol)
	}
	if p.Payload != PayloadNone && p.Payload != PayloadSigned {
		return fmt.Errorf("unsupported payload mode %q", p.Payload)
	}
	if p.Payload == PayloadSigned && p.Protocol != ProtocolUDP {
		return errors.New("signed payload requires udp protocol")
	}
	span := int(p.PortMax) - int(p.PortMin) + 1
	excluded := make(map[uint16]struct{}, len(p.ExcludePorts))
	for _, port := range p.ExcludePorts {
		if port < p.PortMin || port > p.PortMax {
			return fmt.Errorf("exclude port %d outside range", port)
		}
		excluded[port] = struct{}{}
	}
	available := span - len(excluded)
	if available < MinPortSpan {
		return fmt.Errorf("port range must leave at least %d usable ports", MinPortSpan)
	}
	return nil
}

// DecodeSecret parses a base32-encoded secret (with or without padding).
func DecodeSecret(s string) ([]byte, error) {
	s = strings.TrimSpace(strings.ToUpper(s))
	s = strings.ReplaceAll(s, " ", "")
	s = strings.ReplaceAll(s, "-", "")
	enc := base32.StdEncoding.WithPadding(base32.NoPadding)
	raw, err := enc.DecodeString(s)
	if err != nil {
		// Retry with padding for secrets that include it.
		raw, err = base32.StdEncoding.DecodeString(s)
		if err != nil {
			return nil, fmt.Errorf("decode secret: %w", err)
		}
	}
	if len(raw) < 16 {
		return nil, errors.New("secret too short; need at least 16 bytes")
	}
	return raw, nil
}

// EncodeSecret encodes raw secret bytes as unpadded base32.
func EncodeSecret(raw []byte) string {
	return base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(raw)
}

// GenerateSecret returns a cryptographically random secret of SecretBytes length.
func GenerateSecret() ([]byte, error) {
	raw := make([]byte, SecretBytes)
	if _, err := rand.Read(raw); err != nil {
		return nil, err
	}
	return raw, nil
}

// Step returns the TOTP time step for t given period.
func Step(t time.Time, period time.Duration) uint64 {
	if period <= 0 {
		return 0
	}
	if period < time.Second {
		// Defense in depth: Validate rejects sub-second periods, but
		// never divide by zero if Step is called with one directly.
		if t.UnixNano() < 0 {
			return 0
		}
		return uint64(t.UnixNano() / period.Nanoseconds())
	}
	if t.Unix() < 0 {
		return 0
	}
	return uint64(t.Unix()) / uint64(period.Seconds())
}

// Remaining returns how much of the current period remains at t.
func Remaining(t time.Time, period time.Duration) time.Duration {
	if period <= 0 {
		return 0
	}
	secs := period.Seconds()
	elapsed := float64(t.Unix()) - float64(Step(t, period))*secs
	return time.Duration((secs - elapsed) * float64(time.Second))
}

// Knock is one element of a derived sequence.
type Knock struct {
	Port    uint16
	Payload []byte // nil unless PayloadSigned
}

// Sequence is a full derived knock sequence for one time step.
type Sequence struct {
	Step   uint64
	Knocks []Knock
}

// Derive computes the knock sequence for secret at the given time step.
func Derive(secret []byte, p Params, step uint64) (Sequence, error) {
	if err := p.Validate(); err != nil {
		return Sequence{}, err
	}
	if len(secret) < 16 {
		return Sequence{}, errors.New("secret too short")
	}

	excluded := make(map[uint16]struct{}, len(p.ExcludePorts))
	for _, port := range p.ExcludePorts {
		excluded[port] = struct{}{}
	}

	out := Sequence{
		Step:   step,
		Knocks: make([]Knock, 0, p.Length),
	}

	var prev uint16
	var hasPrev bool
	var counter uint32
	stream := make([]byte, 0, 64)
	streamPos := 0

	refill := func() {
		mac := hmac.New(sha256.New, secret)
		mac.Write([]byte(Domain))
		var buf [8]byte
		binary.BigEndian.PutUint64(buf[:], step)
		mac.Write(buf[:])
		binary.BigEndian.PutUint32(buf[:4], counter)
		mac.Write(buf[:4])
		stream = mac.Sum(stream[:0])
		streamPos = 0
		counter++
	}
	refill()

	nextU16 := func() uint16 {
		if streamPos+2 > len(stream) {
			refill()
		}
		v := binary.BigEndian.Uint16(stream[streamPos:])
		streamPos += 2
		return v
	}

	span := uint32(p.PortMax) - uint32(p.PortMin) + 1
	// Rejection sampling threshold: largest multiple of span below 2^16.
	limit := (uint32(1<<16) / span) * span

	for len(out.Knocks) < p.Length {
		var candidate uint16
		for {
			r := uint32(nextU16())
			if r >= limit {
				continue
			}
			candidate = p.PortMin + uint16(r%span)
			if _, skip := excluded[candidate]; skip {
				continue
			}
			if hasPrev && candidate == prev {
				continue
			}
			break
		}
		k := Knock{Port: candidate}
		if p.Payload == PayloadSigned {
			k.Payload = payloadTag(secret, step, uint8(len(out.Knocks)), candidate)
		}
		out.Knocks = append(out.Knocks, k)
		prev = candidate
		hasPrev = true
	}
	return out, nil
}

// DeriveAt derives the sequence for wall-clock time t.
func DeriveAt(secret []byte, p Params, t time.Time) (Sequence, error) {
	return Derive(secret, p, Step(t, p.Period))
}

// DeriveWindow returns sequences for current±skew steps around t.
func DeriveWindow(secret []byte, p Params, t time.Time) ([]Sequence, error) {
	cur := Step(t, p.Period)
	out := make([]Sequence, 0, 2*p.Skew+1)
	for off := -p.Skew; off <= p.Skew; off++ {
		step := int64(cur) + int64(off)
		if step < 0 {
			continue
		}
		seq, err := Derive(secret, p, uint64(step))
		if err != nil {
			return nil, err
		}
		out = append(out, seq)
	}
	return out, nil
}

func payloadTag(secret []byte, step uint64, index uint8, port uint16) []byte {
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(Domain + "/payload"))
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], step)
	mac.Write(buf[:])
	mac.Write([]byte{index})
	binary.BigEndian.PutUint16(buf[:2], port)
	mac.Write(buf[:2])
	sum := mac.Sum(nil)
	tag := make([]byte, PayloadTagLen)
	copy(tag, sum[:PayloadTagLen])
	return tag
}
