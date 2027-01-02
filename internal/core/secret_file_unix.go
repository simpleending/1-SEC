//go:build !windows

package core

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// containerSecrets is where Docker and Podman show the secrets of a container.
const containerSecrets = "/run/secrets/"

func openSecretFile(path string) (*os.File, error) {
	if containerSecret(path) { // Kubernetes shows a link to a file next to it
		real, err := filepath.EvalSymlinks(path)
		if err != nil || !strings.HasPrefix(real, containerSecrets) {
			return nil, errors.New("this secret of the container cannot be read")
		}
		path = real
	}
	return os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0) // #nosec G304 -- the administrator names it
}

// onlyForUs trusts the owner and the mode. In a container, a secret belongs to
// whoever made it outside and can be read by everybody inside, which is 1-SEC.
func onlyForUs(_ *os.File, info os.FileInfo, path string) error {
	mode := info.Mode().Perm()
	if containerSecret(path) {
		if mode&0o022 != 0 {
			return ErrSecretFileOpen
		}
		return nil
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || mode&0o077 != 0 || stat.Uid != 0 && int(stat.Uid) != os.Geteuid() {
		return ErrSecretFileOpen
	}
	return nil
}

func containerSecret(path string) bool {
	return strings.HasPrefix(filepath.Clean(path), containerSecrets) && insideContainer()
}

var insideContainer = func() bool {
	for _, mark := range []string{"/.dockerenv", "/run/.containerenv", "/var/run/secrets/kubernetes.io"} {
		if _, err := os.Lstat(mark); err == nil {
			return true
		}
	}
	return false
}
