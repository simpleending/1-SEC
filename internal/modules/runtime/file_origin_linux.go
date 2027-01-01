package runtime

import (
	"io/fs"
	"os"
	"os/user"
	"strconv"
	"sync"
	"syscall"

	"golang.org/x/sys/unix"
)

func fileOrigins(paths []string) map[string]fileOrigin {
	lists := packageLists{root: "/"}
	if info, err := os.Stat("/usr/bin/rpm"); err == nil && info.Mode().IsRegular() {
		if _, debian := os.Stat("/var/lib/dpkg/status"); debian != nil { // there it is only a tool
			lists.rpm = askRPM
		}
	}
	return lists.origins(paths)
}

// packagesBusy asks for the locks that package managers hold while they work.
func packagesBusy() bool {
	for _, path := range []string{"/var/lib/dpkg/lock", "/var/lib/dpkg/lock-frontend", "/var/lib/rpm/.rpm.lock", "/usr/lib/sysimage/rpm/.rpm.lock", "/lib/apk/db/lock", "/usr/lib/apk/db/lock"} {
		f, err := os.Open(path)
		if err != nil {
			continue
		}
		lock := unix.Flock_t{Type: unix.F_WRLCK}
		err = unix.FcntlFlock(f.Fd(), unix.F_GETLK, &lock)
		_ = f.Close()
		if err == nil && lock.Type != unix.F_UNLCK {
			return true
		}
	}
	return false
}

var accountNames sync.Map

func accountName(uid string) string {
	if name, ok := accountNames.Load(uid); ok {
		return name.(string)
	}
	name := "number " + uid
	if u, err := user.LookupId(uid); err == nil {
		name = u.Username
	}
	accountNames.Store(uid, name)
	return name
}

func fileOwner(_ string, info fs.FileInfo) string {
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		return accountName(strconv.FormatUint(uint64(st.Uid), 10))
	}
	return ""
}

func fileGroup(info fs.FileInfo) string {
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		return strconv.FormatUint(uint64(st.Gid), 10)
	}
	return ""
}

// lastChange is the time of any change to a file, which a program cannot set
// back, and the number of the file.
func lastChange(_ string, info fs.FileInfo) (int64, uint64) {
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		return st.Ctim.Nano(), st.Ino
	}
	return 0, 0
}
