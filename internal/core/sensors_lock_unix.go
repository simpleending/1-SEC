//go:build !windows

package core

import (
	"errors"
	"golang.org/x/sys/unix"
	"os"
)

func lockSensorRegistry(f *os.File) error {
	return unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB)
}

// heldByOther tells a lock of another process from a disk that has no locks.
func heldByOther(err error) bool { return errors.Is(err, unix.EWOULDBLOCK) }
