package main

import (
	"encoding/json"
	"io"
	"runtime"
	"runtime/debug"
)

// Version identity is limited to already-public build metadata. It is not
// proof of artifact authenticity, runtime dependencies, or module health.
type versionIdentity struct {
	Schema    string  `json:"schema"`
	Version   *string `json:"version"`
	Commit    *string `json:"commit"`
	BuildDate *string `json:"build_date"`
	GoVersion *string `json:"go_version"`
	OS        *string `json:"os"`
	Arch      *string `json:"arch"`
}

func versionJSONRequested(args []string) bool {
	return len(args) == 1 && args[0] == "--json"
}

func versionIdentityValue(value, unknown string) *string {
	if value == "" || value == unknown {
		return nil
	}
	return &value
}

func writeVersionIdentity(w io.Writer, version, commit, buildDate, goVersion, goOS, goArch string) error {
	shortCommit := versionIdentityValue(commit, "dev")
	if shortCommit != nil {
		short := (*shortCommit)[:min(7, len(*shortCommit))]
		shortCommit = &short
	}
	return json.NewEncoder(w).Encode(versionIdentity{
		Schema:    "1sec-version-v1",
		Version:   versionIdentityValue(version, "unknown"),
		Commit:    shortCommit,
		BuildDate: versionIdentityValue(buildDate, "unknown"),
		GoVersion: versionIdentityValue(goVersion, "unknown"),
		OS:        versionIdentityValue(goOS, "unknown"),
		Arch:      versionIdentityValue(goArch, "unknown"),
	})
}

func printVersionJSON(w io.Writer, version, commit, buildDate string) error {
	goVersion := ""
	if bi, ok := debug.ReadBuildInfo(); ok {
		goVersion = bi.GoVersion
	}
	return writeVersionIdentity(w, version, commit, buildDate, goVersion, runtime.GOOS, runtime.GOARCH)
}
