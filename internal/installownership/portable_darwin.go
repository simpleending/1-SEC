//go:build darwin

package installownership

import (
	"bytes"

	"golang.org/x/sys/unix"
)

func exchangePrograms(path, stage string) error {
	return unix.RenamexNp(path, stage, unix.RENAME_SWAP)
}

// Preserve download-origin metadata, including Gatekeeper quarantine.
// Unknown attributes require the original installation manager.
func copyProgramAttrs(old, next int) error {
	var attrs [8192]byte
	n, err := unix.Flistxattr(old, attrs[:])
	if err != nil {
		return err
	}
	for _, raw := range bytes.Split(attrs[:n], []byte{0}) {
		name := string(raw)
		switch name {
		case "":
			continue
		case "com.apple.quarantine", "com.apple.metadata:kMDItemWhereFroms":
		default:
			return errPortable
		}
		var data [16384]byte
		size, err := unix.Fgetxattr(old, name, data[:])
		if err != nil {
			return err
		}
		if err = unix.Fsetxattr(next, name, data[:size], 0); err != nil {
			return err
		}
	}
	return nil
}
