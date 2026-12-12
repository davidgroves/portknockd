package config

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/davidgroves/portknockd/internal/knock"
)

func TestLoadMinimal(t *testing.T) {
	dir := t.TempDir()
	secret := knock.EncodeSecret(mustSecret(t))
	secPath := filepath.Join(dir, "secret")
	if err := os.WriteFile(secPath, []byte(secret+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(dir, "portknockd.toml")
	content := `
[firewall]
backend = "exec"
[firewall.exec]
open = ["/bin/true", "{set}", "{ip}"]

[[sequence]]
name = "ssh"
set_v4 = "knock4"
  [[sequence.credential]]
  name = "laptop"
  secret_file = "` + secPath + `"
`
	if err := os.WriteFile(cfgPath, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if len(loaded.Sequences) != 1 {
		t.Fatal("expected 1 sequence")
	}
	if loaded.Sequences[0].Params.Skew != knock.DefaultSkew {
		t.Fatalf("skew default: got %d", loaded.Sequences[0].Params.Skew)
	}
}

func TestExplicitZeroSkew(t *testing.T) {
	dir := t.TempDir()
	secret := knock.EncodeSecret(mustSecret(t))
	secPath := filepath.Join(dir, "secret")
	_ = os.WriteFile(secPath, []byte(secret), 0o600)
	cfgPath := filepath.Join(dir, "c.toml")
	content := `
[firewall]
backend = "exec"
[firewall.exec]
open = ["/bin/true"]

[[sequence]]
name = "ssh"
skew = 0
set_v4 = "knock4"
  [[sequence.credential]]
  name = "laptop"
  secret_file = "` + secPath + `"
`
	_ = os.WriteFile(cfgPath, []byte(content), 0o644)
	loaded, err := Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Sequences[0].Params.Skew != 0 {
		t.Fatalf("want skew 0, got %d", loaded.Sequences[0].Params.Skew)
	}
}

func mustSecret(t *testing.T) []byte {
	t.Helper()
	raw, err := knock.GenerateSecret()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}
