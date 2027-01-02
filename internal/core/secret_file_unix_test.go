//go:build !windows

package core

import (
	"os"
	"testing"
)

func openToAll(t *testing.T, path string) {
	t.Helper()
	if err := os.Chmod(path, 0o640); err != nil {
		t.Fatal(err)
	}
}

func TestContainerSecret(t *testing.T) {
	inside := insideContainer
	defer func() { insideContainer = inside }()
	for path, want := range map[string]bool{"/run/secrets/key": true, "/run/secrets/a/../key": true, "/run/secrets/../key": false, "/tmp/run/secrets/key": false, "run/secrets/key": false} {
		for _, in := range []bool{true, false} {
			insideContainer = func() bool { return in }
			if got := containerSecret(path); got != (want && in) {
				t.Errorf("%s, in a container %v: %v", path, in, got)
			}
		}
	}
}
