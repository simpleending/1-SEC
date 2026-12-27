//go:build linux

package installownership

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

// CheckUpgrade rejects an ineligible installation before any asset download.
// Upgrade repeats every check after downloading, under an exclusive lease.
func CheckUpgrade(current string) error {
	return managedUpgrade(current, "", nil, nil)
}

// Upgrade publishes a verified standalone program. The caller must relaunch
// it in version-only mode inside confirm so a failed launch can be rolled back.
func Upgrade(current, next string, source io.Reader, confirm func(string) error) error {
	if source == nil || confirm == nil || next == "" || len(next) > 96 {
		return errors.New("incomplete managed upgrade")
	}
	return managedUpgrade(current, next, source, confirm)
}

func managedUpgrade(current, next string, source io.Reader, confirm func(string) error) error {
	l, err := currentLayout()
	if err != nil {
		return err
	}
	if int64(os.Geteuid()) != int64(l.uid) {
		return errors.New("the installation owner must run 1sec update")
	}
	dir, err := directoryFD(l.dir, l.uid)
	if err != nil {
		return err
	}
	defer unix.Close(dir)
	return upgrade(dir, l, current, next, source, func() error { return checkRunning(dir, l) }, confirm)
}

// Preserve administrative ownership of extended permissions and bundles.
func plainProgram(dir int) error {
	f, err := openFile(dir, executable, unix.O_RDONLY, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	if n, err := unix.Flistxattr(int(f.Fd()), nil); err != nil || n != 0 {
		return errors.New("cannot preserve custom file metadata automatically; use your installation manager")
	}
	var sidecar unix.Stat_t
	if err := unix.Fstatat(dir, "1sec-engine", &sidecar, unix.AT_SYMLINK_NOFOLLOW); !errors.Is(err, unix.ENOENT) {
		return errors.New("update the main program and sidecar together using a verified bundle")
	}
	return nil
}

func upgrade(dir int, l layout, current, next string, source io.Reader, check func() error, confirm func(string) error) error {
	meta, err := openMetadata(dir, l, false)
	if err != nil {
		return err
	}
	defer unix.Close(meta)
	lock, err := acquire(meta, l, true, false)
	if err != nil {
		return err
	}
	defer lock.Close()
	old, err := openReceipt(meta, l)
	if err != nil {
		return err
	}
	if strings.TrimPrefix(old.Version, "v") != strings.TrimPrefix(current, "v") {
		return errors.New("installed version does not match the current CLI")
	}
	verify := func() error {
		if err := assertAbsent(dir, installGuard); err != nil {
			return err
		}
		if err := plainProgram(dir); err != nil {
			return err
		}
		if _, err := verifyExecutable(dir, l, old, true); err != nil {
			return err
		}
		return check()
	}
	if err = verify(); err != nil || source == nil {
		return err
	}
	files, err := stageFiles(meta, l, source, next)
	if err != nil {
		return err
	}
	cleanup := true
	defer func() {
		if cleanup {
			files.remove(meta)
		}
	}()
	if err = verify(); err != nil {
		return err
	}
	if rec, e := openReceipt(meta, l); e != nil || rec != old {
		return errors.New("installation receipt changed during the update")
	}
	// Exchange keeps each old file available until both new files are
	// durable and the new CLI has reported the requested version.
	swapProgram := func() error { return unix.Renameat2(meta, files.program, dir, executable, unix.RENAME_EXCHANGE) }
	swapReceipt := func() error { return unix.Renameat2(meta, files.record, meta, receiptName, unix.RENAME_EXCHANGE) }
	syncDirs := func() error { return errors.Join(unix.Fsync(dir), unix.Fsync(meta)) }
	if err = swapProgram(); err != nil {
		return fmt.Errorf("atomic program exchange unavailable: %w", err)
	}
	err = swapReceipt()
	recordChanged := err == nil
	if err == nil {
		err = syncDirs()
	}
	if err == nil {
		rec, e := openReceipt(meta, l)
		if e != nil || rec.Version != next {
			err = errors.New("could not verify the new receipt")
		} else {
			_, err = verifyExecutable(dir, l, rec, true)
		}
	}
	if err == nil {
		err = confirm(filepath.Join(l.dir, executable))
	}
	if err == nil {
		return nil
	}
	var rollback error
	if recordChanged {
		rollback = swapReceipt()
	}
	rollback = errors.Join(rollback, swapProgram(), syncDirs())
	if rollback != nil {
		cleanup = false
		return fmt.Errorf("update and rollback failed; preserve %s and %s in %s for recovery: %w", files.program, files.record, metadata, errors.Join(err, rollback))
	}
	return fmt.Errorf("previous program and receipt restored: %w", err)
}
