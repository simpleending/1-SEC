// Package configs holds the settings file that comes with every release.
package configs

import (
	"bytes"
	_ "embed"
)

//go:embed default.yaml
var shipped []byte

// Unchanged reports whether data is still the file of this release. Line
// endings do not count, because Git and editors change them. The download with
// the Rust scanner has the same file with the scanner turned on.
func Unchanged(data []byte) bool {
	data = bytes.ReplaceAll(data, []byte("\r\n"), []byte("\n"))
	plain := bytes.ReplaceAll(shipped, []byte("\r\n"), []byte("\n"))
	return bytes.Equal(data, plain) || bytes.Equal(data, withRust(plain))
}

// withRust makes the change of .github/package-sidecar-bundles.py.
func withRust(file []byte) []byte {
	return bytes.Replace(file, []byte("\nrust_engine:\n  enabled: false"), []byte("\nrust_engine:\n  enabled: true"), 1)
}
