package version

import (
	"fmt"
	"runtime/debug"
	"strings"
	"time"
)

// Build-time metadata. Prefer injecting these via -ldflags from
// scripts/git-version.sh (Makefile, Dockerfile, GoReleaser). When left empty,
// String/Info fall back to Go's embedded VCS build info, then to a placeholder.
var (
	Version = "" // e.g. 1.2.3 or 1.2.3.dev4+gabcdef0
	Commit  = ""
	Date    = ""
)

// Info is the resolved version triple shown to users.
type Info struct {
	Version string
	Commit  string
	Date    string
}

// Current resolves Version/Commit/Date with VCS fallbacks.
func Current() Info {
	info := Info{
		Version: strings.TrimSpace(Version),
		Commit:  strings.TrimSpace(Commit),
		Date:    strings.TrimSpace(Date),
	}

	if bi, ok := debug.ReadBuildInfo(); ok {
		vcsRev, vcsTime, vcsModified := vcsSettings(bi)
		if info.Commit == "" || info.Commit == "none" {
			if vcsRev != "" {
				info.Commit = shortCommit(vcsRev)
			}
		}
		if info.Date == "" || info.Date == "unknown" {
			if vcsTime != "" {
				info.Date = normalizeTime(vcsTime)
			}
		}
		if info.Version == "" || info.Version == "dev" {
			info.Version = fromBuildInfo(bi, vcsRev, vcsModified)
		}
	}

	if info.Version == "" || info.Version == "dev" {
		info.Version = "0.0.0+unknown"
	}
	info.Version = Normalize(info.Version)
	if info.Commit == "" {
		info.Commit = "unknown"
	}
	if info.Date == "" {
		info.Date = "unknown"
	}
	return info
}

// String returns the version identifier alone (for --version).
func String() string {
	return Current().Version
}

// Summary returns "name version (commit date)" style text.
func Summary(name string) string {
	i := Current()
	return fmt.Sprintf("%s %s (commit %s, built %s)", name, i.Version, i.Commit, i.Date)
}

// Normalize strips a leading v and trims space.
func Normalize(v string) string {
	v = strings.TrimSpace(v)
	return strings.TrimPrefix(v, "v")
}

func fromBuildInfo(bi *debug.BuildInfo, rev string, modified bool) string {
	// Module version is useful for installs via `go install module@vX.Y.Z`.
	if mv := bi.Main.Version; mv != "" && mv != "(devel)" {
		return Normalize(mv)
	}
	if rev == "" {
		return ""
	}
	short := shortCommit(rev)
	v := "0.0.0+g" + short
	if modified {
		v += ".dirty"
	}
	return v
}

func vcsSettings(bi *debug.BuildInfo) (rev, vcsTime string, modified bool) {
	for _, s := range bi.Settings {
		switch s.Key {
		case "vcs.revision":
			rev = s.Value
		case "vcs.time":
			vcsTime = s.Value
		case "vcs.modified":
			modified = s.Value == "true"
		}
	}
	return rev, vcsTime, modified
}

func shortCommit(rev string) string {
	if len(rev) > 7 {
		return rev[:7]
	}
	return rev
}

func normalizeTime(s string) string {
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t.UTC().Format("2006-01-02T15:04:05Z")
	}
	return s
}
