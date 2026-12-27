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

// Read the existing version through the same non-mutating preview used by
// uninstall. The exchange takes its own lease and rechecks the receipt,
// program and service state before it publishes either file.
func upgradeFromInstaller(dir int, l layout, source io.Reader, next string, check func(layout) error, confirm func(string) error) error {
	plan, err := uninstall(dir, l, false, check)
	if err != nil {
		return err
	}
	return upgrade(dir, l, plan.Version, next, source, func() error { return check(l) }, confirm)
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

func upgrade(dir int, l layout, current, next string, source io.Reader, check func() error, confirm func(string) error) (err error) {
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
	old, err := installedReceipt(dir, meta, l, false)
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
	if err = finishRecovery(dir, meta, l, old); err != nil {
		return err
	}
	files, err := stageFiles(meta, l, source, next)
	if err != nil {
		return err
	}
	// Persist both recovery names before touching the installed executable.
	if err = prepareExchange(meta, &files); err != nil {
		files.remove(meta)
		return err
	}
	cleanup := true
	defer func() {
		if cleanup {
			if e := retireExchange(meta, true); e != nil {
				err = errors.Join(err, fmt.Errorf("update recovery files could not be retired: %w", e))
			}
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
	err = syncDirs()
	if err == nil {
		err = swapReceipt()
	}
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

const (
	pendingRecord  = "upgrade-receipt.json"
	pendingProgram = "upgrade-program"
)

// A receipt alone can be left by an interrupted staging or cleanup. The
// executable is never exchanged until both entries have reached disk.
func prepareExchange(meta int, files *stagedFiles) error {
	if err := unix.Renameat2(meta, files.record, meta, pendingRecord, unix.RENAME_NOREPLACE); err != nil {
		return err
	}
	files.record = pendingRecord
	if err := unix.Renameat2(meta, files.program, meta, pendingProgram, unix.RENAME_NOREPLACE); err != nil {
		return err
	}
	files.program = pendingProgram
	return unix.Fsync(meta)
}

// Readers can start after an interrupted exchange without writing to the
// installation. Only an owner holding the exclusive lease may finish it.
func installedReceipt(dir, meta int, l layout, repair bool) (receipt, error) {
	current, err := openReceipt(meta, l)
	if err != nil {
		return receipt{}, err
	}
	var st unix.Stat_t
	if err = unix.Fstatat(meta, pendingRecord, &st, unix.AT_SYMLINK_NOFOLLOW); errors.Is(err, unix.ENOENT) {
		return current, nil
	}
	if err != nil {
		return receipt{}, err
	}
	other, err := readReceipt(meta, l, pendingRecord)
	if err != nil {
		return receipt{}, err
	}
	_, currentErr := verifyExecutable(dir, l, current, true)
	if currentErr != nil {
		if _, err = verifyExecutable(dir, l, other, true); err != nil {
			return receipt{}, errors.Join(currentErr, err)
		}
		current, other = other, current
	}
	_, err = verifyProgram(meta, pendingProgram, l, other, true)
	if err != nil && (currentErr != nil || !errors.Is(err, unix.ENOENT)) {
		return receipt{}, err
	}
	if !repair {
		return current, nil
	}
	if currentErr != nil {
		if err = unix.Renameat2(meta, pendingRecord, meta, receiptName, unix.RENAME_EXCHANGE); err != nil {
			return receipt{}, err
		}
		if err = unix.Fsync(meta); err != nil {
			return receipt{}, err
		}
	}
	return current, retireExchange(meta, err == nil)
}

// Preflight and refused operations must leave any recovery pair intact.
func finishRecovery(dir, meta int, l layout, expected receipt) error {
	current, err := installedReceipt(dir, meta, l, true)
	if err != nil {
		return err
	}
	if current != expected {
		return errors.New("installation receipt changed during recovery")
	}
	return nil
}

// A cleanup failure must never orphan the program without its receipt.
func retireExchange(meta int, haveProgram bool) error {
	if haveProgram {
		if err := unix.Unlinkat(meta, pendingProgram, 0); err != nil {
			return err
		}
		if err := unix.Fsync(meta); err != nil {
			return err
		}
	}
	if err := unix.Unlinkat(meta, pendingRecord, 0); err != nil {
		return err
	}
	return unix.Fsync(meta)
}
