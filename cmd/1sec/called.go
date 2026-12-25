package main

import (
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync"
)

// called is how this program has to be typed in a new terminal. Somebody who
// unpacked the download has no command named 1sec, and sudo looks only in the
// folders of the system.
type called struct{ me, sudo string }

var thisProgram = sync.OnceValue(func() called {
	exe, err := os.Executable()
	if err != nil {
		return called{"1sec", "sudo 1sec"}
	}
	return howToCall(exe, os.Getenv("PATH"), runtime.GOOS)
})

var sudoFolders = []string{"/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin", "/sbin", "/bin"}

func howToCall(exe, path, goos string) called {
	name := "1sec"
	if goos == "windows" {
		name = "1sec.exe"
	}
	typed := typedPath(exe, goos)
	c := called{typed, "sudo " + typed}
	own, err := os.Stat(exe)
	if err != nil {
		return c
	}
	for _, dir := range filepath.SplitList(path) {
		if !filepath.IsAbs(dir) {
			continue
		}
		// #nosec G703 -- name is a fixed program name and dir comes from PATH. Nothing is opened.
		found, err := os.Stat(filepath.Join(dir, name))
		if err != nil || found.IsDir() {
			continue
		}
		// The first one counts. It can be another version.
		if os.SameFile(own, found) {
			c.me = "1sec"
			if slices.Contains(sudoFolders, filepath.ToSlash(filepath.Clean(dir))) {
				c.sudo = "sudo 1sec"
			}
		}
		break
	}
	return c
}

var plainPath = regexp.MustCompile(`^[\w./\\:~+-]+$`)

// typedPath quotes a path for PowerShell or for a shell on Linux and macOS.
func typedPath(path, goos string) string {
	switch {
	case plainPath.MatchString(path):
		return path
	case goos == "windows":
		return "& '" + strings.ReplaceAll(path, "'", "''") + "'"
	default:
		return "'" + strings.ReplaceAll(path, "'", `'\''`) + "'"
	}
}

// in puts the right command into a text of ours. Never use it on text that
// others wrote, such as the title of an alert.
func (c called) in(text string) string {
	return strings.NewReplacer("sudo 1sec ", c.sudo+" ", "1sec ", c.me+" ").Replace(text)
}
