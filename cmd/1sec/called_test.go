package main

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestPrintedCommandsCanBeTyped(t *testing.T) {
	name := "1sec"
	if runtime.GOOS == "windows" {
		name = "1sec.exe"
	}
	put := func(dir string) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(dir), 0o700); err != nil {
			t.Fatal(err)
		}
		return path
	}
	mine, other := t.TempDir(), t.TempDir()
	exe := put(mine)
	put(other)
	path := func(dirs ...string) string { return strings.Join(dirs, string(filepath.ListSeparator)) }
	typed := typedPath(exe, runtime.GOOS)
	for what, tc := range map[string]struct {
		path string
		want called
	}{
		"unpacked":              {path(t.TempDir()), called{typed, "sudo " + typed}},
		"installed":             {path(t.TempDir(), mine), called{"1sec", "sudo " + typed}},
		"another version first": {path(other, mine), called{typed, "sudo " + typed}},
		"no folders":            {"", called{typed, "sudo " + typed}},
	} {
		if got := howToCall(exe, tc.path, runtime.GOOS); got != tc.want {
			t.Errorf("%s: %+v, want %+v", what, got, tc.want)
		}
	}
	for _, tc := range [][3]string{
		{"/home/a/1sec", "linux", "/home/a/1sec"},
		{"/home/my files/it's/1sec", "linux", `'/home/my files/it'\''s/1sec'`},
		{`C:\Tools\1sec.exe`, "windows", `C:\Tools\1sec.exe`},
		{`C:\My Files\1sec.exe`, "windows", `& 'C:\My Files\1sec.exe'`},
	} {
		if got := typedPath(tc[0], tc[1]); got != tc[2] {
			t.Errorf("%s: %s, want %s", tc[0], got, tc[2])
		}
	}
	c := called{"/x/1sec", "sudo /x/1sec"}
	if got := c.in("Start it with: sudo 1sec up. Then `1sec alerts`. 1-SEC works."); got != "Start it with: sudo /x/1sec up. Then `/x/1sec alerts`. 1-SEC works." {
		t.Error(got)
	}
}
