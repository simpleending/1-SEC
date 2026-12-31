//go:build !linux

package runtime

func fileNumber(string) (number uint64, disk uint32, names uint64) { return 0, 0, 0 }
