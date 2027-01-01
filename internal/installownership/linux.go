//go:build linux

package installownership

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

const (
	executable   = "1sec"
	metadata     = ".1sec-managed-install-v1"
	receiptName  = "receipt.json"
	lockName     = "lifecycle.lock"
	installGuard = ".1sec-install-operation-v1"
	maxReceipt   = 4096
)

type layout struct {
	dir      string
	uid      uint32
	binMode  uint32
	dirMode  uint32
	dataMode uint32
	system   bool
}

type receipt struct {
	Schema  int
	Path    string
	Version string
	Device  uint64
	Inode   uint64
	Size    int64
	Digest  string
}

func Supported() bool { return true }

func systemLayout() layout { return layout{"/usr/local/bin", 0, 0755, 0755, 0644, true} }

// Linux file metadata uses a 32-bit UID; never truncate the OS identity.
func checkedUID(uid int64) (uint32, bool) {
	if uid < 0 || uid > math.MaxUint32 {
		return 0, false
	}
	return uint32(uid), true
}

func userLayout() (layout, error) {
	home, err := os.UserHomeDir()
	if err != nil || !filepath.IsAbs(home) || home == "/" {
		return layout{}, ErrUnsupported
	}
	uid, ok := checkedUID(int64(os.Geteuid()))
	if !ok {
		return layout{}, ErrUnsupported
	}
	return layout{filepath.Join(home, ".local", "bin"), uid, 0700, 0700, 0600, false}, nil
}

func currentLayout() (layout, error) {
	path, err := os.Executable()
	if err != nil {
		return layout{}, err
	}
	if path == filepath.Join(systemLayout().dir, executable) {
		return systemLayout(), nil
	}
	l, err := userLayout()
	if err != nil || os.Geteuid() == 0 || path != filepath.Join(l.dir, executable) {
		return layout{}, ErrUnsupported
	}
	return l, nil
}

// sharedFolder explains which folder is not safe to install in, and what helps.
func sharedFolder(path string, st unix.Stat_t, uid uint32) error {
	if st.Uid != uid {
		return fmt.Errorf("%s belongs to or can be changed by another account, which could swap the program there", path)
	}
	return fmt.Errorf("other accounts can change %s and could swap the program there. To fix it, run: chmod go-w '%s'", path, path)
}

func directoryFD(path string, uid uint32) (int, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return -1, ErrUnsupported
	}
	const opts = unix.O_RDONLY | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC
	fd, err := unix.Open("/", opts, 0)
	if err != nil {
		return -1, err
	}
	at := "/"
	for _, part := range strings.Split(strings.TrimPrefix(path, "/"), "/") {
		if part == "" {
			continue
		}
		at = filepath.Join(at, part)
		next, e := unix.Openat(fd, part, opts, 0)
		_ = unix.Close(fd)
		if e != nil {
			return -1, e
		}
		fd = next
		var st unix.Stat_t
		if e = unix.Fstat(fd, &st); e != nil || st.Mode&0022 != 0 || (st.Uid != 0 && st.Uid != uid) {
			_ = unix.Close(fd)
			return -1, errors.Join(e, sharedFolder(at, st, uid))
		}
	}
	var st unix.Stat_t
	if err = unix.Fstat(fd, &st); err != nil || st.Uid != uid {
		_ = unix.Close(fd)
		return -1, errors.Join(err, errors.New("install directory is not owned by the expected user"))
	}
	return fd, nil
}

func openMetadata(dir int, l layout, create bool) (int, error) {
	created := false
	if create {
		err := unix.Mkdirat(dir, metadata, l.dirMode)
		if err != nil && !errors.Is(err, unix.EEXIST) {
			return -1, err
		}
		created = err == nil
	}
	fd, err := unix.Openat(dir, metadata, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, err
	}
	var st unix.Stat_t
	if err = unix.Fstat(fd, &st); err != nil || st.Uid != l.uid {
		_ = unix.Close(fd)
		return -1, errors.Join(err, errors.New("managed metadata directory failed ownership validation"))
	}
	if created {
		err = unix.Fchmod(fd, l.dirMode)
	} else if st.Mode&0777 != l.dirMode {
		err = errors.New("managed metadata permissions changed")
	}
	if err != nil {
		_ = unix.Close(fd)
		return -1, err
	}
	return fd, nil
}

func regular(file *os.File, uid, mode uint32) (unix.Stat_t, error) {
	var st unix.Stat_t
	if err := unix.Fstat(int(file.Fd()), &st); err != nil {
		return st, err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Uid != uid || st.Mode&07777 != mode || st.Nlink != 1 {
		return st, errors.New("managed file is not an owned regular file with its expected mode and link count")
	}
	return st, nil
}

func openFile(dir int, name string, opts int, mode uint32) (*os.File, error) {
	fd, err := unix.Openat(dir, name, opts|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, mode)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), name), nil
}

func acquire(meta int, l layout, exclusive, create bool) (*os.File, error) {
	mode := l.dataMode
	f, err := openFile(meta, lockName, unix.O_RDONLY, 0)
	if create && errors.Is(err, unix.ENOENT) {
		f, err = openFile(meta, lockName, unix.O_RDWR|unix.O_CREAT|unix.O_EXCL, mode)
		if err == nil {
			if err = f.Chmod(os.FileMode(mode)); err != nil {
				_ = f.Close()
				return nil, err
			}
		} else if errors.Is(err, unix.EEXIST) {
			f, err = openFile(meta, lockName, unix.O_RDONLY, 0)
		}
	}
	if err != nil {
		return nil, err
	}
	if _, err = regular(f, l.uid, mode); err != nil {
		_ = f.Close()
		return nil, err
	}
	op := unix.LOCK_SH
	if exclusive {
		op = unix.LOCK_EX
	}
	if err = unix.Flock(int(f.Fd()), op|unix.LOCK_NB); err != nil {
		_ = f.Close()
		if errors.Is(err, unix.EWOULDBLOCK) {
			return nil, ErrBusy
		}
		return nil, err
	}
	return f, nil
}

func openReceipt(meta int, l layout) (receipt, error) {
	return readReceipt(meta, l, receiptName)
}

func readReceipt(meta int, l layout, name string) (receipt, error) {
	var rec receipt
	f, err := openFile(meta, name, unix.O_RDONLY, 0)
	if err != nil {
		return rec, errors.Join(ErrUnsupported, err)
	}
	defer f.Close()
	st, err := regular(f, l.uid, l.dataMode)
	if err != nil || st.Size <= 0 || st.Size > maxReceipt {
		return rec, errors.Join(err, errors.New("invalid managed receipt size or owner"))
	}
	d := json.NewDecoder(io.LimitReader(f, maxReceipt+1))
	d.DisallowUnknownFields()
	if err = d.Decode(&rec); err != nil {
		return rec, fmt.Errorf("invalid managed install receipt: %w", err)
	}
	if _, err = d.Token(); err != io.EOF {
		return rec, errors.New("unexpected trailing managed receipt data")
	}
	sum, e := hex.DecodeString(rec.Digest)
	if rec.Schema != 1 || rec.Path != filepath.Join(l.dir, executable) || len(rec.Version) == 0 || len(rec.Version) > 96 || rec.Size <= 0 || e != nil || len(sum) != sha256.Size {
		return rec, errors.New("receipt does not identify an executable in this managed location")
	}
	return rec, nil
}

func verifyExecutable(dir int, l layout, rec receipt, hash bool) (unix.Stat_t, error) {
	return verifyProgram(dir, executable, l, rec, hash)
}

func verifyProgram(dir int, name string, l layout, rec receipt, hash bool) (unix.Stat_t, error) {
	f, err := openFile(dir, name, unix.O_RDONLY, 0)
	if err != nil {
		return unix.Stat_t{}, err
	}
	defer f.Close()
	st, err := regular(f, l.uid, l.binMode)
	if err != nil {
		return st, err
	}
	if st.Ino != rec.Inode || st.Dev != rec.Device || st.Size != rec.Size {
		return st, errors.New("executable identity changed after installation; nothing was removed")
	}
	if hash {
		h := sha256.New()
		if _, err = io.Copy(h, f); err != nil {
			return st, err
		}
		if hex.EncodeToString(h.Sum(nil)) != rec.Digest {
			return st, errors.New("installed executable checksum does not match its receipt; nothing was removed")
		}
	}
	return st, nil
}

// Managed reports whether the running program was put here by the installer.
func Managed() bool {
	l, err := currentLayout()
	if err != nil {
		return false
	}
	_, err = os.Lstat(filepath.Join(l.dir, metadata, receiptName))
	return err == nil
}

// RuntimeLease acquires an executable lease for standalone user archives or the receipt lock for managed copies.
// For a managed instance the descriptor remains open until the command ends.
func RuntimeLease() (func(), error) {
	l, err := currentLayout()
	if errors.Is(err, ErrUnsupported) {
		return portableRuntimeLease()
	}
	if err != nil {
		return nil, err
	}
	// Existing stock/custom paths without our metadata are not enrolled.
	if _, err = os.Lstat(filepath.Join(l.dir, metadata)); errors.Is(err, os.ErrNotExist) {
		return portableRuntimeLease()
	}
	if err != nil {
		return nil, err
	}
	dir, err := directoryFD(l.dir, l.uid)
	if err != nil {
		return nil, err
	}
	defer unix.Close(dir)
	meta, err := openMetadata(dir, l, false)
	if err != nil {
		return nil, err
	}
	defer unix.Close(meta)
	lock, err := acquire(meta, l, false, false)
	if err != nil {
		return nil, err
	}
	rec, err := installedReceipt(dir, meta, l, false)
	if err != nil {
		_ = lock.Close()
		return nil, err
	}
	st, err := verifyExecutable(dir, l, rec, false)
	var running unix.Stat_t
	if err == nil {
		err = unix.Stat("/proc/self/exe", &running)
	}
	if err != nil || st.Dev != running.Dev || st.Ino != running.Ino {
		_ = lock.Close()
		return nil, errors.Join(err, errors.New("running executable is not the receipt-backed installation"))
	}
	return func() { _ = lock.Close() }, nil
}

func temp(meta int) (*os.File, string, error) {
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, "", err
	}
	name := ".stage-" + hex.EncodeToString(nonce[:])
	f, err := openFile(meta, name, unix.O_RDWR|unix.O_CREAT|unix.O_EXCL, 0600)
	return f, name, err
}

func assertAbsent(dir int, name string) error {
	var st unix.Stat_t
	err := unix.Fstatat(dir, name, &st, unix.AT_SYMLINK_NOFOLLOW)
	if errors.Is(err, unix.ENOENT) {
		return nil
	}
	if err != nil {
		return err
	}
	return fmt.Errorf("%s already exists; this installer supports fresh managed installation only", name)
}

func ensureUserBin(l layout) error {
	home := filepath.Dir(filepath.Dir(l.dir))
	fd, err := directoryFD(home, l.uid)
	if err != nil {
		return err
	}
	defer func() { _ = unix.Close(fd) }()
	at := home
	for _, name := range []string{".local", "bin"} {
		at = filepath.Join(at, name)
		if e := unix.Mkdirat(fd, name, 0700); e != nil && !errors.Is(e, unix.EEXIST) {
			return e
		}
		next, e := unix.Openat(fd, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if e != nil {
			return e
		}
		_ = unix.Close(fd)
		fd = next
		var st unix.Stat_t
		if e = unix.Fstat(fd, &st); e != nil || st.Uid != l.uid || st.Mode&0022 != 0 {
			return errors.Join(e, sharedFolder(at, st, l.uid))
		}
	}
	return nil
}

// FreshInstall is invoked from the official installer only after archive
// verification, running the executable itself from the verified release tree.
func FreshInstall(scope, version string) error {
	return installSelf(scope, version, nil)
}

// UpgradeFromInstaller publishes the verified archive's own executable. Only
// the explicit upgrade operation may use an existing managed installation.
func UpgradeFromInstaller(scope, version string, confirm func(string) error) error {
	if confirm == nil {
		return errors.New("managed upgrade requires version confirmation")
	}
	return installSelf(scope, version, confirm)
}

func installSelf(scope, version string, confirm func(string) error) error {
	var l layout
	var err error
	switch scope {
	case "system":
		if os.Geteuid() != 0 {
			return errors.New("managed system installation requires the local root administrator")
		}
		l = systemLayout()
	case "user":
		if os.Geteuid() == 0 {
			return errors.New("root is not a supported managed user installation")
		}
		l, err = userLayout()
		if err != nil {
			return err
		}
	default:
		return ErrUnsupported
	}
	if len(version) == 0 || len(version) > 96 {
		return errors.New("invalid executable version")
	}
	if confirm == nil {
		if err := manualServicePresent(l); err != nil {
			return err
		}
		if !l.system {
			if err := ensureUserBin(l); err != nil {
				return err
			}
		}
	}
	source, err := os.Open("/proc/self/exe")
	if err != nil {
		return err
	}
	defer source.Close()
	dir, err := directoryFD(l.dir, l.uid)
	if err != nil {
		return err
	}
	defer unix.Close(dir)
	if confirm != nil {
		return upgradeFromInstaller(dir, l, source, version, manualServicePresent, confirm)
	}
	return install(dir, l, source, version)
}

func install(dir int, l layout, source io.Reader, version string) (err error) {
	// The Linux shell's legacy writer acquires this same operation guard.
	// It also excludes receipt-less installations before publishing.
	if err = unix.Mkdirat(dir, installGuard, 0700); err != nil {
		if errors.Is(err, unix.EEXIST) {
			return fmt.Errorf("another installation is running, or one was interrupted. If none is running, run: rmdir '%s'", filepath.Join(l.dir, installGuard))
		}
		return err
	}
	defer func() {
		if cleanup := unix.Unlinkat(dir, installGuard, unix.AT_REMOVEDIR); cleanup != nil {
			err = errors.Join(err, fmt.Errorf("installation operation guard could not be retired: %w", cleanup))
		}
	}()
	if err = assertAbsent(dir, executable); err != nil {
		return err
	}
	meta, err := openMetadata(dir, l, true)
	if err != nil {
		return err
	}
	defer unix.Close(meta)
	lock, err := acquire(meta, l, true, true)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err = assertAbsent(dir, executable); err != nil {
		return err
	}
	if err = assertAbsent(meta, receiptName); err != nil {
		return err
	}

	files, err := stageFiles(meta, l, source, version)
	if err != nil {
		return err
	}
	defer files.remove(meta)
	name, stage := files.program, files.record
	if err = unix.Linkat(meta, stage, meta, receiptName, 0); err != nil {
		return err
	}
	if err = unix.Unlinkat(meta, stage, 0); err != nil {
		return errors.Join(err, unix.Unlinkat(meta, receiptName, 0))
	}
	if err = unix.Fsync(meta); err != nil {
		return errors.Join(err, unix.Unlinkat(meta, receiptName, 0))
	}
	if err = unix.Linkat(meta, name, dir, executable, 0); err != nil {
		return errors.Join(err, unix.Unlinkat(meta, receiptName, 0))
	}
	if err = unix.Unlinkat(meta, name, 0); err != nil {
		return fmt.Errorf("managed executable was installed but staging cleanup failed: %w", err)
	}
	if err = errors.Join(unix.Fsync(dir), unix.Fsync(meta)); err != nil {
		return fmt.Errorf("managed executable was installed but directory sync failed: %w", err)
	}
	return nil
}

type stagedFiles struct{ program, record string }

func (files stagedFiles) remove(meta int) {
	unix.Unlinkat(meta, files.program, 0)
	unix.Unlinkat(meta, files.record, 0)
}

func stageFiles(meta int, l layout, source io.Reader, version string) (_ stagedFiles, err error) {
	f, name, err := temp(meta)
	if err != nil {
		return stagedFiles{}, err
	}
	defer func() {
		if err != nil {
			unix.Unlinkat(meta, name, 0)
		}
	}()
	h := sha256.New()
	_, err = io.Copy(io.MultiWriter(f, h), source)
	if err == nil {
		err = f.Chmod(os.FileMode(l.binMode))
	}
	if err == nil {
		err = f.Sync()
	}
	st, check := regular(f, l.uid, l.binMode)
	if err = errors.Join(err, check, f.Close()); err != nil {
		return stagedFiles{}, err
	}
	if st.Size <= 0 {
		return stagedFiles{}, errors.New("verified executable provided no content")
	}
	rec := receipt{1, filepath.Join(l.dir, executable), version, st.Dev, st.Ino, st.Size, hex.EncodeToString(h.Sum(nil))}
	r, stage, err := temp(meta)
	if err != nil {
		return stagedFiles{}, err
	}
	defer func() {
		if err != nil {
			unix.Unlinkat(meta, stage, 0)
		}
	}()
	err = json.NewEncoder(r).Encode(rec)
	if err == nil {
		err = r.Chmod(os.FileMode(l.dataMode))
	}
	if err == nil {
		err = r.Sync()
	}
	if err = errors.Join(err, r.Close()); err != nil {
		return stagedFiles{}, err
	}

	return stagedFiles{name, stage}, nil
}

func manualServicePresent(l layout) error {
	var roots []string
	if l.system {
		roots = []string{"/etc/systemd/system", "/run/systemd/system", "/run/systemd/transient", "/usr/local/lib/systemd/system", "/usr/lib/systemd/system", "/lib/systemd/system"}
	} else {
		home, err := os.UserHomeDir()
		if err != nil {
			return err
		}
		roots = []string{filepath.Join(home, ".config/systemd/user"), "/etc/systemd/user", "/usr/local/lib/systemd/user", "/usr/lib/systemd/user", "/lib/systemd/user"}
		if d := os.Getenv("XDG_CONFIG_HOME"); filepath.IsAbs(d) {
			roots = append(roots, filepath.Join(d, "systemd/user"))
		}
		if d := os.Getenv("XDG_RUNTIME_DIR"); filepath.IsAbs(d) {
			roots = append(roots, filepath.Join(d, "systemd/user"), filepath.Join(d, "systemd/transient"))
		}
	}
	for _, root := range roots {
		present, err := serviceIn(root)
		if err != nil {
			return fmt.Errorf("cannot verify the local service unit inventory: %w", err)
		}
		if present {
			return errors.New("a manually managed 1sec service/unit is present; the installer does not own it and will not remove or disable it. If \"1sec service install\" made it, run \"1sec service uninstall\" first; settings and data stay")
		}
	}
	return nil
}

// Anchor the two fixed unit entries to each configured lookup directory. Use
// Lstat so even a dangling unit symlink counts as an operator-managed unit.
func serviceIn(path string) (bool, error) {
	dir, err := os.OpenRoot(path)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer dir.Close()
	for _, name := range []string{"1sec.service", "1sec.service.d"} {
		if _, err := dir.Lstat(name); err == nil {
			return true, nil
		} else if !errors.Is(err, os.ErrNotExist) {
			return false, err
		}
	}
	return false, nil
}

// Uninstall defaults to read-only planning; filesystem mutations only follow
// positive receipt verification and an exclusive lifecycle lock.
func Uninstall(apply bool) (Plan, error) {
	l, err := currentLayout()
	if err != nil {
		return Plan{}, err
	}
	if apply && int64(os.Geteuid()) != int64(l.uid) {
		return Plan{}, errors.New("uninstall must be confirmed by the account that owns this installation")
	}
	dir, err := directoryFD(l.dir, l.uid)
	if err != nil {
		return Plan{}, err
	}
	defer unix.Close(dir)
	return uninstall(dir, l, apply, func(l layout) error { return checkRunning(dir, l) })
}

func checkRunning(dir int, l layout) error {
	var live, named unix.Stat_t
	if err := unix.Stat("/proc/self/exe", &live); err != nil {
		return err
	}
	if err := unix.Fstatat(dir, executable, &named, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return err
	}
	if live.Dev != named.Dev || live.Ino != named.Ino {
		return errors.New("this command is not running from the verified installed executable")
	}
	return manualServicePresent(l)
}

func uninstall(dir int, l layout, apply bool, checkService func(layout) error) (Plan, error) {
	meta, err := openMetadata(dir, l, false)
	if err != nil {
		return Plan{}, errors.Join(ErrUnsupported, err)
	}
	defer unix.Close(meta)
	lock, err := acquire(meta, l, true, false)
	if err != nil {
		return Plan{}, err
	}
	defer lock.Close()
	rec, err := installedReceipt(dir, meta, l, false)
	if err != nil {
		return Plan{}, err
	}
	st, err := verifyExecutable(dir, l, rec, true)
	if err != nil {
		return Plan{}, err
	}
	if err = checkService(l); err != nil {
		return Plan{}, err
	}
	plan := Plan{Path: rec.Path, Version: rec.Version}
	if !apply {
		return plan, nil
	}
	if err = finishRecovery(dir, meta, l, rec); err != nil {
		return plan, err
	}
	var latest unix.Stat_t
	if err = unix.Fstatat(dir, executable, &latest, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return plan, err
	}
	if st.Dev != latest.Dev || st.Ino != latest.Ino || st.Mode != latest.Mode || st.Size != latest.Size || st.Mtim != latest.Mtim || st.Ctim != latest.Ctim {
		return plan, errors.New("install destination changed during verification; nothing was removed")
	}
	if err = unix.Unlinkat(dir, executable, 0); err != nil {
		return plan, err
	}
	plan.Removed = true
	if err = unix.Fsync(dir); err != nil {
		return plan, fmt.Errorf("executable was removed, but the removal could not be persisted: %w", err)
	}
	if err = unix.Unlinkat(meta, receiptName, 0); err != nil {
		return plan, fmt.Errorf("executable was removed, but its receipt could not be retired: %w", err)
	}
	if err = unix.Fsync(meta); err != nil {
		return plan, fmt.Errorf("executable was removed, but receipt retirement could not be persisted: %w", err)
	}
	// Keep the empty lock and its protected directory to preserve one lock
	// identity across safe future reinstalls and kernel-held descriptors.
	return plan, nil
}
