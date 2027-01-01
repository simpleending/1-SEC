//go:build linux

package aiengine

import (
	"context"
	"errors"
	"os"

	"golang.org/x/sys/unix"
)

var errDirectAdvisoryCredential = errors.New("direct provider scoped service credential is not available")

const directAdvisoryMaxCredential = 257 // Up to 256 key bytes plus one trailing LF.
const directAdvisoryStateDir = "/var/lib/1sec"

func directAdvisoryUnit(settings bool) string {
	if settings {
		return "1sec-direct-provider-settings.service"
	}
	return "1sec.service"
}

func systemdDirectAdvisorySource(purpose DirectAdvisoryPurpose, profile directAdvisoryProfile, settings bool) OpenRouterCredentialSource {
	if (!validDirectAdvisoryPurpose(purpose) && purpose != exposurePurpose && purpose != alertExplainPurpose) || profile.acceptKey == nil {
		return nil
	}
	if _, ok := directAdvisoryProfileFor(profile.provider); !ok {
		return nil
	}
	name, euid := directAdvisoryUnit(settings), os.Geteuid()
	uid, ok := checkedSystemdUID(int64(euid))
	if !ok {
		return nil
	}
	matches := func() bool {
		return uid != 0 && os.Geteuid() == euid && os.Getenv("CREDENTIALS_DIRECTORY") == openRouterSystemdRoot+name
	}
	if !matches() {
		return nil
	}
	keyName := "1sec-direct-" + profile.provider + "-" + string(purpose)
	unit, dev, err := openRouterSystemdUnitFD(uid, name)
	if err != nil {
		return nil
	}
	file, _, err := systemdNamedCredentialPath(unit, uid, dev, keyName, directAdvisoryMaxCredential)
	unix.Close(unit)
	if err != nil {
		return nil
	}
	unix.Close(file)
	return func(ctx context.Context) ([]byte, error) {
		if ctx == nil || ctx.Err() != nil || !matches() {
			return nil, errDirectAdvisoryCredential
		}
		fd, dev, err := openRouterSystemdUnitFD(uid, name)
		if err != nil {
			return nil, errDirectAdvisoryCredential
		}
		defer unix.Close(fd)
		value, err := readSystemdNamedCredential(ctx, fd, uid, dev, keyName, directAdvisoryMaxCredential, profile.acceptKey)
		if err != nil {
			return nil, errDirectAdvisoryCredential
		}
		return value, nil
	}
}

func systemdDirectAdvisoryReserve(cfg directAdvisoryRouteConfig) func(context.Context) bool {
	euid := os.Geteuid()
	uid, ok := checkedSystemdUID(int64(euid))
	if !ok || uid == 0 || os.Getenv("STATE_DIRECTORY") != directAdvisoryStateDir ||
		os.Getenv("CREDENTIALS_DIRECTORY") != openRouterSystemdRoot+directAdvisoryUnit(false) {
		return nil
	}
	if !validDirectAdvisoryPurpose(cfg.purpose) && cfg.purpose != exposurePurpose && cfg.purpose != alertExplainPurpose {
		return nil
	}
	if _, ok := directAdvisoryProfileFor(cfg.profile.provider); !ok && !(cfg.purpose == exposurePurpose && cfg.profile.provider == "openrouter") {
		return nil
	}
	name := cfg.profile.provider + "-" + string(cfg.purpose) + ".attempts"
	return func(ctx context.Context) bool {
		if ctx == nil || ctx.Err() != nil || os.Geteuid() != euid ||
			os.Getenv("STATE_DIRECTORY") != directAdvisoryStateDir ||
			os.Getenv("CREDENTIALS_DIRECTORY") != openRouterSystemdRoot+directAdvisoryUnit(false) {
			return false
		}
		parent, err := unix.Open(directAdvisoryStateDir, openRouterDirectoryFlags, 0)
		if err != nil {
			return false
		}
		defer unix.Close(parent)
		return consumeDirectAdvisoryAttempt(ctx, parent, uid, name, cfg.quota)
	}
}

// A finite non-resetting attempt ledger, not an estimate of charges. The
// record is persisted before sending a paid request; lost replies are never
// refunded, and a restart or key rotation never resets the account slot.
func consumeDirectAdvisoryAttempt(ctx context.Context, dir int, uid uint32, name string, quota int) bool {
	if ctx == nil || ctx.Err() != nil || quota <= 0 || quota > 1_000_000 || uid == 0 {
		return false
	}
	var root unix.Stat_t
	if unix.Fstat(dir, &root) != nil || root.Uid != uid || root.Mode&unix.S_IFMT != unix.S_IFDIR ||
		root.Mode&0o7777 != 0o0700 {
		return false
	}
	fd, err := unix.Openat(dir, name, unix.O_RDWR|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_APPEND|unix.O_CREAT, 0o0600)
	if err != nil {
		return false
	}
	defer unix.Close(fd)
	if unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB) != nil {
		return false
	}
	defer unix.Flock(fd, unix.LOCK_UN)
	var st, link unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Mode&0o7777 != 0o0600 ||
		st.Uid != uid || st.Nlink != 1 || st.Dev != root.Dev || st.Size < 0 || st.Size >= int64(quota) ||
		unix.Fstatat(dir, name, &link, unix.AT_SYMLINK_NOFOLLOW) != nil || !sameOpenRouterSystemdFile(st, link) {
		return false
	}
	// A single byte per attempt has a bounded size and no secret or timing
	// data. Existing records cannot be silently reset after corruption.
	var buf [4096]byte
	for read := int64(0); read < st.Size; {
		n, err := unix.Read(fd, buf[:min(int64(len(buf)), st.Size-read)])
		if err != nil || n == 0 || ctx.Err() != nil {
			return false
		}
		for _, b := range buf[:n] {
			if b != '1' {
				return false
			}
		}
		read += int64(n)
	}
	if ctx.Err() != nil {
		return false
	}
	n, err := unix.Write(fd, []byte{'1'})
	if err != nil || n != 1 || unix.Fsync(fd) != nil || unix.Fsync(dir) != nil {
		return false
	}
	return ctx.Err() == nil
}
