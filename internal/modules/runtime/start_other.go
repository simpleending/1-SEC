//go:build !linux && !windows && !darwin

package runtime

import (
	"errors"
	"io/fs"
)

func listStartEntries() (startList, error) {
	return startList{}, errors.New("not available on this system")
}

func findProgram(program string) string              { return program }
func packagesBusy() bool                             { return false }
func fileOrigins([]string) map[string]fileOrigin     { return nil }
func accountName(id string) string                   { return id }
func fileOwner(string, fs.FileInfo) string           { return "" }
func fileGroup(fs.FileInfo) string                   { return "" }
func lastChange(string, fs.FileInfo) (int64, uint64) { return 0, 0 }
