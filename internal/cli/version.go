package cli

import (
	"fmt"
	"time"
)

// buildTime is the build time, set only by the build command:
//
//	go build -ldflags "-X github.com/rviscuso/warden/internal/cli.buildTime=$(date -u +%Y-%m-%dT%H:%M:%SZ)" ./cmd/warden
//
// Go records no build time itself (so that builds are reproducible). Without
// the flag it is empty and version prints "unknown".
var buildTime string

// runVersion prints the version from Go's embedded build info (the main
// module version, vcs.revision, vcs.modified and vcs.time, the commit time),
// plus the build time if the build set it.
func runVersion(e *env) int {
	version, revision, modified, committed, goVersion := "unknown", "unknown", "unknown", "unknown", "unknown"
	if bi, ok := e.buildInfo(); ok && bi != nil {
		if bi.Main.Version != "" {
			version = bi.Main.Version
		}
		if bi.GoVersion != "" {
			goVersion = bi.GoVersion
		}
		for _, s := range bi.Settings {
			switch s.Key {
			case "vcs.revision":
				revision = s.Value
			case "vcs.modified":
				modified = s.Value
			case "vcs.time":
				committed = utcTime(s.Value)
			}
		}
	}
	fmt.Fprintf(e.stdout, "warden %s\n  revision:  %s\n  modified:  %s\n  committed: %s\n  built:     %s\n  go:        %s\n",
		version, revision, modified, committed, utcTime(e.buildTime), goVersion)
	return ExitOK
}

// utcTime returns an RFC 3339 time in UTC, "unknown" for an empty one, and
// says so for one that doesn't parse rather than printing it as a time.
func utcTime(s string) string {
	if s == "" {
		return "unknown"
	}
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return fmt.Sprintf("unknown (%q is not an RFC 3339 time)", s)
	}
	return t.UTC().Format(time.RFC3339)
}

// wardenVersion is the main module version from build info, or "unknown".
func (e *env) wardenVersion() string {
	if bi, ok := e.buildInfo(); ok && bi != nil && bi.Main.Version != "" {
		return bi.Main.Version
	}
	return "unknown"
}
