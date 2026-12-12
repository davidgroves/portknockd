package config

import (
	"bytes"
	"fmt"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/davidgroves/portknockd/internal/knock"
	"github.com/pelletier/go-toml/v2"
)

const (
	// MaxSequenceTimeout bounds how long a partial knock stays viable.
	MaxSequenceTimeout = 5 * time.Minute
	// MaxAllowTTL bounds how long a knock grants firewall access.
	MaxAllowTTL = 24 * time.Hour
)

// File is the top-level daemon configuration.
type File struct {
	Capture  CaptureConfig    `toml:"capture"`
	Firewall FirewallConfig   `toml:"firewall"`
	HTTP     HTTPConfig       `toml:"http"`
	Sequence []SequenceConfig `toml:"sequence"`
}

// CaptureConfig controls packet observation.
type CaptureConfig struct {
	Interfaces      []string `toml:"interfaces"`
	AddressFamilies []string `toml:"address_families"`
}

// FirewallConfig selects and configures a backend.
type FirewallConfig struct {
	Backend   string          `toml:"backend"`
	Nftables  NftablesConfig  `toml:"nftables"`
	IPSet     IPSetConfig     `toml:"ipset"`
	Firewalld FirewalldConfig `toml:"firewalld"`
	Exec      ExecConfig      `toml:"exec"`
}

// NftablesConfig names the table that holds admin-declared sets.
type NftablesConfig struct {
	Family string `toml:"family"`
	Table  string `toml:"table"`
}

// IPSetConfig is reserved for future ipset-specific options.
type IPSetConfig struct{}

// FirewalldConfig is reserved for future firewalld-specific options.
type FirewalldConfig struct{}

// ExecConfig runs templated commands on allow/revoke.
type ExecConfig struct {
	Open  []string `toml:"open"`
	Close []string `toml:"close"`
}

// HTTPConfig enables the optional metrics/health listener.
type HTTPConfig struct {
	Listen string `toml:"listen"`
}

// SequenceConfig defines one knock sequence and its credentials.
type SequenceConfig struct {
	Name            string             `toml:"name"`
	Protocol        string             `toml:"protocol"`
	Period          string             `toml:"period"`
	Skew            *int               `toml:"skew"`
	Length          int                `toml:"length"`
	PortRange       string             `toml:"port_range"`
	ExcludePorts    []uint16           `toml:"exclude_ports"`
	Payload         string             `toml:"payload"`
	SequenceTimeout string             `toml:"sequence_timeout"`
	AllowTTL        string             `toml:"allow_ttl"`
	AllowFrom       []string           `toml:"allow_from"`
	DenyFrom        []string           `toml:"deny_from"`
	SetV4           string             `toml:"set_v4"`
	SetV6           string             `toml:"set_v6"`
	Credential      []CredentialConfig `toml:"credential"`
}

// CredentialConfig is one named secret for a sequence.
type CredentialConfig struct {
	Name       string `toml:"name"`
	SecretFile string `toml:"secret_file"`
	Secret     string `toml:"secret"` // discouraged; for tests only
}

// Loaded is the validated runtime configuration.
type Loaded struct {
	Capture     CaptureConfig
	Firewall    FirewallConfig
	HTTP        HTTPConfig
	Sequences   []LoadedSequence
	AllSetNames []string
}

// LoadedSequence is a validated sequence with decoded secrets.
type LoadedSequence struct {
	Name            string
	Params          knock.Params
	SequenceTimeout time.Duration
	AllowTTL        time.Duration
	AllowFrom       []netip.Prefix
	DenyFrom        []netip.Prefix
	SetV4           string
	SetV6           string
	Credentials     []LoadedCredential
}

// LoadedCredential holds a decoded secret.
type LoadedCredential struct {
	Name   string
	Secret []byte
}

// Load reads and validates a TOML config file.
func Load(path string) (*Loaded, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var f File
	// Strict: unknown keys (e.g. typos in security controls like
	// allow_from / payload) must fail loudly, not silently default.
	dec := toml.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&f); err != nil {
		return nil, fmt.Errorf("parse config: %w", err)
	}
	return Validate(f)
}

// Validate turns a parsed File into a Loaded config.
func Validate(f File) (*Loaded, error) {
	out := &Loaded{
		Capture:  f.Capture,
		Firewall: f.Firewall,
		HTTP:     f.HTTP,
	}

	if len(f.Capture.AddressFamilies) == 0 {
		out.Capture.AddressFamilies = []string{"ipv4", "ipv6"}
	}
	for _, af := range out.Capture.AddressFamilies {
		switch af {
		case "ipv4", "ipv6":
		default:
			return nil, fmt.Errorf("unknown address family %q", af)
		}
	}

	switch f.Firewall.Backend {
	case "nftables", "ipset", "firewalld", "exec":
	case "":
		return nil, fmt.Errorf("firewall.backend is required")
	default:
		return nil, fmt.Errorf("unknown firewall backend %q", f.Firewall.Backend)
	}
	if f.Firewall.Backend == "nftables" {
		if f.Firewall.Nftables.Family == "" {
			out.Firewall.Nftables.Family = "inet"
		}
		if f.Firewall.Nftables.Table == "" {
			return nil, fmt.Errorf("firewall.nftables.table is required")
		}
	}
	if f.Firewall.Backend == "exec" {
		if len(f.Firewall.Exec.Open) == 0 {
			return nil, fmt.Errorf("firewall.exec.open is required")
		}
	}

	if len(f.Sequence) == 0 {
		return nil, fmt.Errorf("at least one [[sequence]] is required")
	}

	seenSeq := map[string]struct{}{}
	seenCred := map[string]struct{}{}
	setNames := map[string]struct{}{}

	for i, s := range f.Sequence {
		if s.Name == "" {
			return nil, fmt.Errorf("sequence[%d]: name is required", i)
		}
		if _, ok := seenSeq[s.Name]; ok {
			return nil, fmt.Errorf("duplicate sequence name %q", s.Name)
		}
		seenSeq[s.Name] = struct{}{}

		ls := LoadedSequence{
			Name:  s.Name,
			SetV4: s.SetV4,
			SetV6: s.SetV6,
		}

		params := knock.DefaultParams()
		if s.Protocol != "" {
			params.Protocol = knock.Protocol(s.Protocol)
		}
		if s.Payload != "" {
			params.Payload = knock.PayloadMode(s.Payload)
		}
		if s.Period != "" {
			d, err := time.ParseDuration(s.Period)
			if err != nil {
				return nil, fmt.Errorf("sequence %q: period: %w", s.Name, err)
			}
			params.Period = d
		}
		if s.Skew != nil {
			if *s.Skew < 0 {
				return nil, fmt.Errorf("sequence %q: skew must be non-negative", s.Name)
			}
			params.Skew = *s.Skew
		}
		if s.Length != 0 {
			params.Length = s.Length
		}
		if s.PortRange != "" {
			min, max, err := parsePortRange(s.PortRange)
			if err != nil {
				return nil, fmt.Errorf("sequence %q: port_range: %w", s.Name, err)
			}
			params.PortMin, params.PortMax = min, max
		}
		params.ExcludePorts = append([]uint16(nil), s.ExcludePorts...)
		if err := params.Validate(); err != nil {
			return nil, fmt.Errorf("sequence %q: %w", s.Name, err)
		}
		ls.Params = params

		seqTimeout := 10 * time.Second
		if s.SequenceTimeout != "" {
			d, err := time.ParseDuration(s.SequenceTimeout)
			if err != nil {
				return nil, fmt.Errorf("sequence %q: sequence_timeout: %w", s.Name, err)
			}
			seqTimeout = d
		}
		if seqTimeout <= 0 || seqTimeout > MaxSequenceTimeout {
			return nil, fmt.Errorf("sequence %q: sequence_timeout must be > 0 and <= %s", s.Name, MaxSequenceTimeout)
		}
		ls.SequenceTimeout = seqTimeout

		allowTTL := 60 * time.Second
		if s.AllowTTL != "" {
			d, err := time.ParseDuration(s.AllowTTL)
			if err != nil {
				return nil, fmt.Errorf("sequence %q: allow_ttl: %w", s.Name, err)
			}
			allowTTL = d
		}
		// allow_ttl <= 0 is dangerous: nftables elements with no timeout
		// never expire on the recommended backend (permanent allow).
		if allowTTL <= 0 || allowTTL > MaxAllowTTL {
			return nil, fmt.Errorf("sequence %q: allow_ttl must be > 0 and <= %s", s.Name, MaxAllowTTL)
		}
		ls.AllowTTL = allowTTL

		allowFrom, err := parsePrefixes(s.AllowFrom)
		if err != nil {
			return nil, fmt.Errorf("sequence %q: allow_from: %w", s.Name, err)
		}
		ls.AllowFrom = allowFrom
		denyFrom, err := parsePrefixes(s.DenyFrom)
		if err != nil {
			return nil, fmt.Errorf("sequence %q: deny_from: %w", s.Name, err)
		}
		ls.DenyFrom = denyFrom

		if s.SetV4 == "" && s.SetV6 == "" {
			return nil, fmt.Errorf("sequence %q: set_v4 or set_v6 required", s.Name)
		}
		if s.SetV4 != "" {
			setNames[s.SetV4] = struct{}{}
		}
		if s.SetV6 != "" {
			setNames[s.SetV6] = struct{}{}
		}

		if len(s.Credential) == 0 {
			return nil, fmt.Errorf("sequence %q: at least one credential required", s.Name)
		}
		for j, c := range s.Credential {
			if c.Name == "" {
				return nil, fmt.Errorf("sequence %q credential[%d]: name required", s.Name, j)
			}
			key := s.Name + "/" + c.Name
			if _, ok := seenCred[key]; ok {
				return nil, fmt.Errorf("duplicate credential %q in sequence %q", c.Name, s.Name)
			}
			seenCred[key] = struct{}{}

			var secret []byte
			switch {
			case c.SecretFile != "":
				b, err := os.ReadFile(c.SecretFile)
				if err != nil {
					return nil, fmt.Errorf("sequence %q credential %q: read secret_file: %w", s.Name, c.Name, err)
				}
				secret, err = knock.DecodeSecret(string(b))
				if err != nil {
					return nil, fmt.Errorf("sequence %q credential %q: %w", s.Name, c.Name, err)
				}
			case c.Secret != "":
				secret, err = knock.DecodeSecret(c.Secret)
				if err != nil {
					return nil, fmt.Errorf("sequence %q credential %q: %w", s.Name, c.Name, err)
				}
			default:
				return nil, fmt.Errorf("sequence %q credential %q: secret_file or secret required", s.Name, c.Name)
			}
			ls.Credentials = append(ls.Credentials, LoadedCredential{Name: c.Name, Secret: secret})
		}
		out.Sequences = append(out.Sequences, ls)
	}

	for name := range setNames {
		out.AllSetNames = append(out.AllSetNames, name)
	}
	return out, nil
}

func parsePortRange(s string) (uint16, uint16, error) {
	parts := strings.Split(s, "-")
	if len(parts) != 2 {
		return 0, 0, fmt.Errorf("want min-max, got %q", s)
	}
	min64, err := strconv.ParseUint(strings.TrimSpace(parts[0]), 10, 16)
	if err != nil {
		return 0, 0, err
	}
	max64, err := strconv.ParseUint(strings.TrimSpace(parts[1]), 10, 16)
	if err != nil {
		return 0, 0, err
	}
	return uint16(min64), uint16(max64), nil
}

func parsePrefixes(ss []string) ([]netip.Prefix, error) {
	out := make([]netip.Prefix, 0, len(ss))
	for _, s := range ss {
		if strings.Contains(s, "/") {
			p, err := netip.ParsePrefix(s)
			if err != nil {
				return nil, err
			}
			out = append(out, p)
			continue
		}
		addr, err := netip.ParseAddr(s)
		if err != nil {
			return nil, err
		}
		bits := 32
		if addr.Is6() {
			bits = 128
		}
		out = append(out, netip.PrefixFrom(addr, bits))
	}
	return out, nil
}
