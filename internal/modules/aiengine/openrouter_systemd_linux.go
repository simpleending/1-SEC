package aiengine

import (
	"bytes"
	"context"
	"errors"
	"io"
	"math"
	"os"

	"golang.org/x/sys/unix"
)

var errOpenRouterSystemdCredential = errors.New("OpenRouter service credential is not available from the trusted systemd unit")

// The only default host binding is a standard systemd service credential. Its
// content never traverses environment variables, argv, settings, or a prompt.
// CREDENTIALS_DIRECTORY is only checked for exact equality: its value is
// neither joined with a file name nor used as an open path.
func systemdOpenRouterCredentialSource() OpenRouterCredentialSource {
	return bindSystemdOpenRouterCredential(openRouterSystemdAdvisory)
}

func systemdOpenRouterCatalogCredentialSource() OpenRouterCredentialSource {
	return bindSystemdOpenRouterCredential(openRouterSystemdCatalog)
}

func bindSystemdOpenRouterCredential(purpose openRouterSystemdPurpose) OpenRouterCredentialSource {
	return bindSystemdOpenRouterNamedCredential(purpose, openRouterSystemdKeyName)
}

func systemdOpenRouterPurposeCredentialSource(purpose DirectAdvisoryPurpose, settings bool) OpenRouterCredentialSource {
	name := openRouterPurposeCredentialName(purpose)
	if name == "" {
		return nil
	}
	scope := openRouterSystemdAdvisory
	if settings {
		scope = openRouterSystemdCatalog
	}
	return bindSystemdOpenRouterNamedCredential(scope, name)
}

// Linux file metadata stores a UID as uint32 while os.Geteuid returns int.
func checkedSystemdUID(uid int64) (uint32, bool) {
	if uid < 0 || uid > math.MaxUint32 {
		return 0, false
	}
	return uint32(uid), true
}

func bindSystemdOpenRouterNamedCredential(purpose openRouterSystemdPurpose, keyName string) OpenRouterCredentialSource {
	euid := os.Geteuid()
	uid, ok := checkedSystemdUID(int64(euid))
	if !ok {
		return nil
	}
	name := openRouterSystemdScope(os.Getenv("CREDENTIALS_DIRECTORY"), uid, purpose)
	if name == "" {
		return nil
	}
	// Presence means the OS-managed scope and exact file metadata were
	// admitted, not that a key was read or that the provider accepted it.
	unit, dev, err := openRouterSystemdUnitFD(uid, name)
	if err != nil {
		return nil
	}
	file, _, err := systemdNamedCredentialPath(unit, uid, dev, keyName, openRouterSystemdMaxBytes)
	unix.Close(unit)
	if err != nil {
		return nil
	}
	unix.Close(file)
	return func(ctx context.Context) ([]byte, error) {
		if ctx == nil || ctx.Err() != nil || os.Geteuid() != euid ||
			openRouterSystemdScope(os.Getenv("CREDENTIALS_DIRECTORY"), uid, purpose) != name {
			return nil, errOpenRouterSystemdCredential
		}
		return readOpenRouterSystemdUnit(ctx, uid, name, keyName)
	}
}

const openRouterDirectoryFlags = unix.O_RDONLY | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC

func rootOpenRouterDirectory(fd int) bool {
	var st unix.Stat_t
	return unix.Fstat(fd, &st) == nil && st.Uid == 0 &&
		st.Mode&unix.S_IFMT == unix.S_IFDIR && st.Mode&0o7022 == 0
}

func openRouterSystemdUnitFD(uid uint32, name string) (int, uint64, error) {
	run, err := unix.Open("/run", openRouterDirectoryFlags, 0)
	if err != nil {
		return -1, 0, errOpenRouterSystemdCredential
	}
	defer unix.Close(run)
	if !rootOpenRouterDirectory(run) {
		return -1, 0, errOpenRouterSystemdCredential
	}
	credentials, err := unix.Openat(run, "credentials", openRouterDirectoryFlags, 0)
	if err != nil {
		return -1, 0, errOpenRouterSystemdCredential
	}
	defer unix.Close(credentials)
	if !rootOpenRouterDirectory(credentials) {
		return -1, 0, errOpenRouterSystemdCredential
	}
	unit, err := unix.Openat(credentials, name, openRouterDirectoryFlags, 0)
	if err != nil {
		return -1, 0, errOpenRouterSystemdCredential
	}

	// systemd either applies an access ACL to root's files or assigns the
	// service UID and mounts the credentials read-only. Refuse editable
	// host directories even if their files happen to be privately owned.
	var st unix.Stat_t
	var fs unix.Statfs_t
	if unix.Fstat(unit, &st) != nil || unix.Fstatfs(unit, &fs) != nil ||
		st.Mode&unix.S_IFMT != unix.S_IFDIR || (st.Uid != 0 && st.Uid != uid) ||
		st.Mode&0o7027 != 0 || st.Mode&0o0500 != 0o0500 || fs.Flags&unix.ST_RDONLY == 0 {
		unix.Close(unit)
		return -1, 0, errOpenRouterSystemdCredential
	}
	return unit, uint64(st.Dev), nil
}

func readOpenRouterSystemdUnit(ctx context.Context, uid uint32, name, keyName string) ([]byte, error) {
	unit, dev, err := openRouterSystemdUnitFD(uid, name)
	if err != nil {
		return nil, err
	}
	defer unix.Close(unit)
	return readSystemdNamedCredential(ctx, unit, uid, dev, keyName, openRouterSystemdMaxBytes, openRouterKeyShape.Match)
}

const openRouterSystemdMaxBytes = int64(len("sk-or-v1-") + 192 + 1) // optional one trailing LF

func validOpenRouterSystemdFile(st unix.Stat_t, uid uint32, dev uint64) bool {
	return validSystemdCredentialFile(st, uid, dev, openRouterSystemdMaxBytes)
}

func validSystemdCredentialFile(st unix.Stat_t, uid uint32, dev uint64, maxSize int64) bool {
	mode := st.Mode & 0o7777
	// A root-owned systemd credential may show a group-read ACL mask, not
	// an ordinary group grant. Only that root-owned mount may use 0440.
	modeOK := mode == 0o0400 || (st.Uid == 0 && mode == 0o0440)
	return st.Mode&unix.S_IFMT == unix.S_IFREG && (st.Uid == 0 || st.Uid == uid) &&
		uint64(st.Dev) == dev && st.Nlink == 1 && modeOK &&
		st.Size > 0 && st.Size <= maxSize
}

func sameOpenRouterSystemdFile(a, b unix.Stat_t) bool {
	return a.Dev == b.Dev && a.Ino == b.Ino && a.Mode == b.Mode && a.Uid == b.Uid &&
		a.Gid == b.Gid && a.Nlink == b.Nlink && a.Size == b.Size
}

func openRouterSystemdCredentialPath(unit int, uid uint32, dev uint64) (int, unix.Stat_t, error) {
	return systemdNamedCredentialPath(unit, uid, dev, openRouterSystemdKeyName, openRouterSystemdMaxBytes)
}

func systemdNamedCredentialPath(unit int, uid uint32, dev uint64, keyName string, maxSize int64) (int, unix.Stat_t, error) {
	// Classify the object without opening it for data. O_PATH|O_NOFOLLOW
	// yields a symlink handle, which fails the regular-file check below.
	fd, err := unix.Openat(unit, keyName, unix.O_PATH|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	var st unix.Stat_t
	if err != nil {
		return -1, st, errOpenRouterSystemdCredential
	}
	if unix.Fstat(fd, &st) != nil || !validSystemdCredentialFile(st, uid, dev, maxSize) {
		unix.Close(fd)
		return -1, st, errOpenRouterSystemdCredential
	}
	return fd, st, nil
}

func readOpenRouterSystemdCredential(ctx context.Context, unit int, uid uint32, dev uint64) ([]byte, error) {
	return readSystemdNamedCredential(ctx, unit, uid, dev, openRouterSystemdKeyName, openRouterSystemdMaxBytes, openRouterKeyShape.Match)
}

func readSystemdNamedCredential(ctx context.Context, unit int, uid uint32, dev uint64, keyName string, maxSize int64, validKey func([]byte) bool) ([]byte, error) {
	if ctx == nil || ctx.Err() != nil {
		return nil, errOpenRouterSystemdCredential
	}
	pre, expected, err := systemdNamedCredentialPath(unit, uid, dev, keyName, maxSize)
	if err != nil {
		return nil, err
	}
	defer unix.Close(pre)
	fd, err := unix.Openat(unit, keyName, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, errOpenRouterSystemdCredential
	}
	file := os.NewFile(uintptr(fd), keyName)
	if file == nil {
		unix.Close(fd)
		return nil, errOpenRouterSystemdCredential
	}
	defer file.Close()
	var before, after unix.Stat_t
	if unix.Fstat(fd, &before) != nil || !sameOpenRouterSystemdFile(expected, before) || ctx.Err() != nil {
		return nil, errOpenRouterSystemdCredential
	}
	data, err := io.ReadAll(io.LimitReader(file, maxSize+1))
	if err != nil || len(data) != int(before.Size) || unix.Fstat(fd, &after) != nil ||
		!sameOpenRouterSystemdFile(before, after) || ctx.Err() != nil {
		clear(data)
		return nil, errOpenRouterSystemdCredential
	}
	token := bytes.TrimSuffix(data, []byte{'\n'})
	if !validKey(token) {
		clear(data)
		return nil, errOpenRouterSystemdCredential
	}
	return token, nil
}
