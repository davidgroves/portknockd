package version

import "testing"

func TestNormalize(t *testing.T) {
	if got := Normalize("v1.2.3"); got != "1.2.3" {
		t.Fatalf("got %q", got)
	}
	if got := Normalize("1.2.3.dev4+gabcdef"); got != "1.2.3.dev4+gabcdef" {
		t.Fatalf("got %q", got)
	}
}

func TestCurrentUsesLdflags(t *testing.T) {
	origV, origC, origD := Version, Commit, Date
	t.Cleanup(func() {
		Version, Commit, Date = origV, origC, origD
	})
	Version = "v1.2.3"
	Commit = "abcdef0"
	Date = "2026-01-02T03:04:05Z"
	info := Current()
	if info.Version != "1.2.3" {
		t.Fatalf("version: %q", info.Version)
	}
	if info.Commit != "abcdef0" || info.Date != "2026-01-02T03:04:05Z" {
		t.Fatalf("%+v", info)
	}
	if String() != "1.2.3" {
		t.Fatalf("String: %q", String())
	}
}
