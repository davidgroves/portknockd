package client

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/davidgroves/portknockd/internal/knock"
	"github.com/pelletier/go-toml/v2"
	"github.com/zalando/go-keyring"
)

const keyringService = "portknockd"

// ProfileFile is the on-disk client config.
type ProfileFile struct {
	Profile []Profile `toml:"profile"`
}

// Profile describes how to knock a remote host.
type Profile struct {
	Name          string   `toml:"name"`
	Host          string   `toml:"host"`
	Protocol      string   `toml:"protocol"`
	Period        string   `toml:"period"`
	Skew          int      `toml:"skew"`
	Length        int      `toml:"length"`
	PortRange     string   `toml:"port_range"`
	ExcludePorts  []uint16 `toml:"exclude_ports"`
	Payload       string   `toml:"payload"`
	SecretFile    string   `toml:"secret_file"`
	SecretKeyring bool     `toml:"secret_keyring"`
	Secret        string   `toml:"secret"` // discouraged
	Delay         string   `toml:"delay"`  // inter-knock delay
}

// ConfigPath returns the default client config path.
func ConfigPath() (string, error) {
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "portknock", "config.toml"), nil
}

// LoadProfiles reads the client profile file.
func LoadProfiles(path string) (*ProfileFile, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var f ProfileFile
	// Strict: reject unknown keys so typos don't silently drop settings.
	dec := toml.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&f); err != nil {
		return nil, err
	}
	return &f, nil
}

// Find returns a named profile.
func (f *ProfileFile) Find(name string) (*Profile, error) {
	for i := range f.Profile {
		if f.Profile[i].Name == name {
			return &f.Profile[i], nil
		}
	}
	return nil, fmt.Errorf("profile %q not found", name)
}

// ResolveSecret loads the secret for a profile.
func (p *Profile) ResolveSecret() ([]byte, error) {
	switch {
	case p.SecretKeyring:
		s, err := keyring.Get(keyringService, p.Name)
		if err != nil {
			return nil, fmt.Errorf("keyring: %w", err)
		}
		return knock.DecodeSecret(s)
	case p.SecretFile != "":
		b, err := os.ReadFile(p.SecretFile)
		if err != nil {
			return nil, err
		}
		return knock.DecodeSecret(string(b))
	case p.Secret != "":
		return knock.DecodeSecret(p.Secret)
	default:
		return nil, fmt.Errorf("profile %q: no secret configured", p.Name)
	}
}

// StoreSecret saves a secret into the OS keyring for this profile name.
func StoreSecret(profileName, secret string) error {
	if _, err := knock.DecodeSecret(secret); err != nil {
		return err
	}
	return keyring.Set(keyringService, profileName, secret)
}

// Params converts a profile into knock.Params.
func (p *Profile) Params() (knock.Params, error) {
	params := knock.DefaultParams()
	if p.Protocol != "" {
		params.Protocol = knock.Protocol(p.Protocol)
	}
	if p.Payload != "" {
		params.Payload = knock.PayloadMode(p.Payload)
	}
	if p.Period != "" {
		d, err := time.ParseDuration(p.Period)
		if err != nil {
			return params, err
		}
		params.Period = d
	}
	if p.Length != 0 {
		params.Length = p.Length
	}
	if p.PortRange != "" {
		var min, max uint16
		_, err := fmt.Sscanf(p.PortRange, "%d-%d", &min, &max)
		if err != nil {
			return params, fmt.Errorf("port_range: %w", err)
		}
		params.PortMin, params.PortMax = min, max
	}
	params.ExcludePorts = append([]uint16(nil), p.ExcludePorts...)
	if p.Skew != 0 {
		params.Skew = p.Skew
	}
	return params, params.Validate()
}

// InterKnockDelay returns the pause between knocks.
func (p *Profile) InterKnockDelay() time.Duration {
	if p.Delay == "" {
		return 100 * time.Millisecond
	}
	d, err := time.ParseDuration(p.Delay)
	if err != nil {
		return 100 * time.Millisecond
	}
	return d
}
