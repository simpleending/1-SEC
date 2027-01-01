// Package configs holds the settings file that comes with every release.
package configs

import (
	"bytes"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
)

//go:embed default.yaml
var shipped []byte

// earlier are the SHA-256 sums of the files of releases whose "1sec up" already
// protected without settings, plain and with the Rust scanner. An update
// replaces the program only, so such a file stays.
var earlier = map[string]bool{
	"bc060eddcf0742fff6b398aa9f2f73fc1b62633a7f2644944dcfbb0d4027dfaa": true, // 0.7.1
	"1d4aa1334ed0e71003fa2ac378fec55a6eccb52c79b923ce695ab23055fa1617": true,
	"8d4d678898f1a68cfe3f953312a28ef714b39c40ca531d1f1c8a26efb998fe45": true, // 0.7.2
	"95247671f71613cd70299c9ef6653151bce05294af625e842467ec6ff9545060": true,
}

// Unchanged reports whether data is still the file of a release. Line
// endings do not count, because Git and editors change them. The download with
// the Rust scanner has the same file with the scanner turned on.
func Unchanged(data []byte) bool {
	data = bytes.ReplaceAll(data, []byte("\r\n"), []byte("\n"))
	plain := bytes.ReplaceAll(shipped, []byte("\r\n"), []byte("\n"))
	sum := sha256.Sum256(data)
	return bytes.Equal(data, plain) || bytes.Equal(data, withRust(plain)) || earlier[hex.EncodeToString(sum[:])]
}

// withRust makes the change of .github/package-sidecar-bundles.py.
func withRust(file []byte) []byte {
	return bytes.Replace(file, []byte("\nrust_engine:\n  enabled: false"), []byte("\nrust_engine:\n  enabled: true"), 1)
}
