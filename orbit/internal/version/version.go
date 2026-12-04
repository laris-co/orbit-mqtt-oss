// Package version says which Orbit is running: the CalVer version (v{yy}.{m}.{d}[-alpha.{HMM}],
// Bangkok time, written to the VERSION file next to this one by `just calver --apply`), the git
// commit, the build time, and the Go and PocketBase versions.
//
// The commit and build time come from the Go build stamp when built inside the git checkout, or
// from -ldflags "-X .../version.Commit=... -X .../version.Built=..." (the Docker build has no .git).
package version

import (
	_ "embed"
	"runtime"
	"runtime/debug"
	"strings"
	"time"
)

//go:embed VERSION
var file string

// Set by -ldflags at build time; empty = take them from the Go build stamp.
var (
	Commit string
	Built  string
)

var started = time.Now()

// Info is what /api/orbit/about, the orbit_version MCP tool and `orbit version` answer.
type Info struct {
	Name       string    `json:"name"`
	Version    string    `json:"version"`
	Commit     string    `json:"commit"`
	Built      string    `json:"built"`
	Go         string    `json:"go"`
	PocketBase string    `json:"pocketbase"`
	Started    time.Time `json:"started"`
	UptimeS    int64     `json:"uptime_s"`
}

// String is the bare version, e.g. 26.12.4-alpha.1300.
func String() string { return strings.TrimSpace(file) }

// Get returns everything known about this build.
func Get() Info {
	i := Info{Name: "Orbit MQTT", Version: String(), Commit: Commit, Built: Built, Go: runtime.Version(),
		Started: started.UTC().Truncate(time.Second), UptimeS: int64(time.Since(started).Seconds())}
	if bi, ok := debug.ReadBuildInfo(); ok {
		dirty := false
		for _, s := range bi.Settings {
			switch s.Key {
			case "vcs.revision":
				if i.Commit == "" {
					i.Commit = s.Value[:min(12, len(s.Value))]
				}
			case "vcs.time":
				if i.Built == "" {
					i.Built = s.Value
				}
			case "vcs.modified":
				dirty = s.Value == "true"
			}
		}
		if dirty && Commit == "" && i.Commit != "" {
			i.Commit += "+dirty"
		}
		for _, d := range bi.Deps {
			if d.Path == "github.com/pocketbase/pocketbase" {
				i.PocketBase = d.Version
			}
		}
	}
	if i.Commit == "" {
		i.Commit = "unknown"
	}
	return i
}
