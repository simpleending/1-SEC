package core

// The local key lets the person who started the engine, and an assistant that
// works for them, acknowledge alerts, undo a block or stop the engine without
// setting up API keys first. It is new at every start and works only on this
// computer. Only the account that started the engine can read it.

import (
	"crypto/rand"
	"encoding/hex"
	"os"
	"path/filepath"
	"runtime"
	"time"
)

// localKeyFile is where an engine with or without administrator rights keeps
// its key. An administrator's key must not lie in a folder of another person.
func localKeyFile(administrator bool) string {
	if administrator && runtime.GOOS != "windows" {
		return "/var/run/1sec/local-key"
	}
	home, err := os.UserHomeDir()
	if err != nil || !filepath.IsAbs(home) {
		return ""
	}
	if administrator {
		return filepath.Join(home, ".1sec", "administrator-key")
	}
	return filepath.Join(home, ".1sec", "local-key")
}

// LocalKeyFolder is where this engine keeps its key.
func LocalKeyFolder() string {
	if path := serviceKeyFile(); path != "" && os.Getenv("ONESEC_SERVICE") == "1" {
		return filepath.Dir(path)
	}
	if path := localKeyFile(runsAsAdministrator()); path != "" {
		return filepath.Dir(path)
	}
	return ""
}

// CreateLocalKey writes a new key and returns it with a function that removes
// the file again.
func CreateLocalKey() (key string, remove func(), err error) {
	path := localKeyFile(runsAsAdministrator())
	if service := serviceKeyFile(); service != "" && os.Getenv("ONESEC_SERVICE") == "1" {
		path = service
	}
	return createLocalKey(path, runsAsAdministrator())
}

// serviceKeyFile is where an engine that the system started keeps its key, so
// that an administrator finds it. On Linux systemd made the folder for it, and
// only root and the account of the service can enter.
func serviceKeyFile() string {
	switch data := os.Getenv("ProgramData"); {
	case runtime.GOOS == "windows" && filepath.IsAbs(data):
		return filepath.Join(data, "1-SEC", "administrator-key")
	case runtime.GOOS == "linux" && os.Getenv("RUNTIME_DIRECTORY") == "/run/1sec":
		return localKeyFile(true)
	}
	return ""
}

func createLocalKey(path string, administrator bool) (string, func(), error) {
	if path == "" {
		return "", nil, os.ErrNotExist
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return "", nil, err
	}
	var random [32]byte
	if _, err := rand.Read(random[:]); err != nil {
		return "", nil, err
	}
	key := hex.EncodeToString(random[:])
	err := WritePrivateFile(path, []byte(key))
	if err == nil && administrator {
		err = restrictToAdministrators(path)
	}
	if err != nil {
		_ = os.Remove(path)
		return "", nil, err
	}
	return key, func() {
		// Another engine may have started since and written its own key.
		if now, err := os.ReadFile(path); err == nil && string(now) == key {
			_ = os.Remove(path)
		}
	}, nil
}

// LocalKey returns the newest key that this account may read, or "".
func LocalKey() string {
	return newestLocalKey(localKeyFile(true), localKeyFile(false), serviceKeyFile())
}

func newestLocalKey(paths ...string) (newest string) {
	var at time.Time
	for _, path := range paths {
		info, err := os.Lstat(path) // a link could make root send another file
		if err != nil || !info.Mode().IsRegular() || info.Size() != 64 || !info.ModTime().After(at) {
			continue
		}
		if data, err := os.ReadFile(path); err == nil {
			newest, at = string(data), info.ModTime()
		}
	}
	return newest
}
