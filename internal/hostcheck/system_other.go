//go:build !windows

package hostcheck

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"syscall"
)

// System reads this computer.
func System() *Env {
	env := []string{"LC_ALL=C", "LANG=C", "PATH=/usr/sbin:/usr/bin:/sbin:/bin"}
	return &Env{
		OS:    runtime.GOOS,
		Admin: os.Geteuid() == 0,
		Path:  os.Getenv("PATH"),
		Read:  readBounded,
		Stat: func(path string) (Meta, error) {
			info, err := os.Stat(path)
			if err != nil {
				return Meta{}, err
			}
			m := Meta{Mode: info.Mode()}
			if st, ok := info.Sys().(*syscall.Stat_t); ok {
				m.UID, m.OwnerSet = st.Uid, true
			}
			return m, nil
		},
		Glob: filepath.Glob,
		Run: func(ctx context.Context, path string, args ...string) (string, int, error) {
			return runProgram(ctx, env, path, args...)
		},
	}
}
