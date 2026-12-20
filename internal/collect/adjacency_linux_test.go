//go:build linux

package collect

import (
	"github.com/rs/zerolog"
	"os"
	"path/filepath"
	"testing"
)

func TestFileBoundaryAdjacency(t *testing.T) {
	for _, mode := range []string{"interrupted", "incomplete", "not retained", "nonadjacent", "single"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.Chmod(dir, 0700); err != nil {
				t.Fatal(err)
			}
			source := filepath.Join(dir, "log")
			f, err := os.OpenFile(source, os.O_CREATE|os.O_RDWR, 0600)
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			start := func(offset int64) *fileSession {
				session := &fileSession{dir: dir, logger: zerolog.Nop()}
				session.start(f, source, "example", offset)
				return session
			}
			receipt := func(s *fileSession, kind string) string {
				return filepath.Join(dir, s.boundary.Session+"-"+kind+".json")
			}
			first := start(0)
			first.save("stop")
			before := receipt(first, "stop")
			if _, err := f.WriteString("routine\n"); err != nil {
				t.Fatal(err)
			}
			switch mode {
			case "interrupted":
				start(8)
			case "incomplete":
				start(3)
			case "not retained":
				if err := os.Remove(filepath.Join(dir, "."+first.boundary.Source+".reader")); err != nil {
					t.Fatal(err)
				}
			case "nonadjacent":
				start(8).save("stop")
			}
			last := start(8)
			after := receipt(last, "start")
			output := filepath.Join(dir, "result.offline")
			n, lines, err := RecoverFileGap(source, before, after, output)
			if mode == "single" {
				if n != 8 || lines != 1 || err != nil {
					t.Fatal(n, lines, err)
				}
				if err := os.Remove(before); err != nil {
					t.Fatal(err)
				}
				if _, _, err := RecoverFileGap(source, before, after, output+".offline"); err == nil {
					t.Fatal("lost receipt accepted")
				}
			} else {
				if err == nil || n != 0 || lines != 0 {
					t.Fatal("joined unrelated sessions")
				}
				if _, err := os.Stat(output); !os.IsNotExist(err) {
					t.Fatal("unconfirmed output created")
				}
			}
		})
	}
}
