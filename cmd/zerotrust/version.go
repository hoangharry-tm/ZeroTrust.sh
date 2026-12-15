package main

import (
	"runtime/debug"
	"strings"
)

// Release metadata. The release build sets these with -ldflags
// "-X main.version=… -X main.commit=… -X main.date=…". They stay empty for
// `go build` and `go install …@vX.Y.Z`, which is why versionLine falls back to
// the module and VCS information the Go toolchain embeds in the binary.
var (
	version string
	commit  string
	date    string
)

// shortCommit is how many hex digits of a commit hash the version line shows.
const shortCommit = 7

// versionLine renders the one-line output of `zerotrust --version` from the
// ldflags-set variables, falling back to the build info for any that are
// empty. A field that cannot be determined is omitted, and an unknown version
// is printed as "dev" rather than guessed.
func versionLine() string {
	info, _ := debug.ReadBuildInfo()
	return formatVersion(version, commit, date, info)
}

// formatVersion is versionLine with its inputs explicit, for testing. info may
// be nil (binaries built without module support).
func formatVersion(ver, rev, built string, info *debug.BuildInfo) string {
	if info != nil {
		if ver == "" {
			ver = info.Main.Version
		}
		for _, s := range info.Settings {
			switch s.Key {
			case "vcs.revision":
				if rev == "" {
					rev = s.Value
				}
			case "vcs.time":
				if built == "" {
					built = s.Value
				}
			}
		}
	}
	// "(devel)" is what the toolchain records for a build from a checkout.
	if ver == "" || ver == "(devel)" {
		ver = "dev"
	}
	if len(rev) > shortCommit {
		rev = rev[:shortCommit]
	}
	var extra []string
	if rev != "" {
		extra = append(extra, "commit "+rev)
	}
	if built != "" {
		extra = append(extra, "built "+built)
	}
	line := "zerotrust " + ver
	if len(extra) > 0 {
		line += " (" + strings.Join(extra, ", ") + ")"
	}
	return line
}
