//go:build !linux

package collect

import "os"

func fileIdentity(info os.FileInfo) (uint64, uint64, bool) { return 0, 0, false }
func ownedByReader(info os.FileInfo) bool                  { return false }
