//go:build !linux && !windows && !darwin

package ransomware

import "io/fs"

func factsOf(info fs.FileInfo) fileFacts {
	return fileFacts{stamp: mix(uint64(info.Size()), uint64(info.ModTime().UnixNano())), born: info.ModTime()} // #nosec G115 -- only compared
}
