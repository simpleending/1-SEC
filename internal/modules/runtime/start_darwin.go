package runtime

import (
	"bytes"
	"context"
	"io/fs"
	"os/exec"
	"os/user"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

var macStarts = &startFiles{root: "/", homes: accountHomes, owner: fileOwner, change: lastChange, more: personalLaunchItems}

func listStartEntries() (startList, error) {
	list := newStartList()
	macStarts.add(&list, macTextPlaces(), personalPlaces())
	macStarts.addLaunchItems(&list)
	macStarts.addLoginItems(&list)
	return list, nil
}

func findProgram(program string) string { return macStarts.resolveIn(program) }

func packagesBusy() bool { return false }

var signerLine = regexp.MustCompile(`(?m)^Authority=(.+)$`)

// fileOrigins asks codesign, which is part of macOS, who signed each program.
func fileOrigins(paths []string) map[string]fileOrigin {
	out := map[string]fileOrigin{}
	for _, path := range paths {
		if !strings.HasPrefix(path, "/") || strings.HasSuffix(path, ".plist") || strings.HasPrefix(path, "/etc/") {
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		// #nosec G204 -- a fixed program of the system; the path starts with a slash.
		verify := exec.CommandContext(ctx, "/usr/bin/codesign", "--verify", "--strict", path).Run()
		var text bytes.Buffer
		// #nosec G204 -- as above.
		show := exec.CommandContext(ctx, "/usr/bin/codesign", "-dvv", path)
		show.Stderr = &text
		err := show.Run()
		cancel()
		signer := signerLine.FindStringSubmatch(text.String())
		switch {
		case err != nil || signer == nil:
			if m := brewFormula.FindStringSubmatch(path); m != nil {
				out[path] = fileOrigin{text: "Homebrew package " + m[2] + ", not signed by a maker"}
			} else if err == nil {
				out[path] = fileOrigin{text: "signed without a maker's name"}
			}
		case verify != nil:
			out[path] = fileOrigin{text: "signed by " + signer[1] + ", but changed since"}
		default:
			out[path] = fileOrigin{text: "signed by " + signer[1], intact: true}
		}
	}
	return out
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

func lastChange(_ string, info fs.FileInfo) (int64, uint64) {
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		return st.Ctimespec.Nano(), st.Ino
	}
	return 0, 0
}
