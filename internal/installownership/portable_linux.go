//go:build linux

package installownership

import "golang.org/x/sys/unix"

func exchangePrograms(path, stage string) error {
	return unix.Renameat2(unix.AT_FDCWD, path, unix.AT_FDCWD, stage, unix.RENAME_EXCHANGE)
}
func copyProgramAttrs(old, next int) error {
	for _, fd := range []int{old, next} {
		if n, err := unix.Flistxattr(fd, nil); err != nil || n != 0 {
			return errPortable
		}
	}
	return nil
}
