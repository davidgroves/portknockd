package client

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadProfilesStrict(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(dir, "good.toml")
	if err := os.WriteFile(good, []byte("[[profile]]\nname = \"a\"\nhost = \"example.com\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadProfiles(good); err != nil {
		t.Fatal(err)
	}

	bad := filepath.Join(dir, "bad.toml")
	// Typo'd key must be rejected, not silently ignored.
	if err := os.WriteFile(bad, []byte("[[profile]]\nname = \"a\"\nhost = \"example.com\"\nprotcol = \"udp\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadProfiles(bad); err == nil {
		t.Fatal("expected strict decode error for unknown key")
	}
}
