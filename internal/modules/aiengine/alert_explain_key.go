package aiengine

import (
	"bytes"
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sync"

	"github.com/1sec-project/1sec/internal/core"
)

// The key of a cloud model can also stand in a file of its own. This works on
// every system. The settings name the file, never the key.

// providerKeyFile is such a file. valid knows the form of a key of this provider.
type providerKeyFile struct {
	path  string
	valid func([]byte) bool
}

var (
	errKeyFilePath  = errors.New("key_file must be the full path of a file that holds only the key")
	errKeyFileRoute = errors.New("key_file is only for openrouter and direct; a model on this computer needs no key")
	errKeyFileForm  = errors.New("this is no key of this provider")
)

func parseKeyFile(value any) (*providerKeyFile, error) {
	path, ok := value.(string)
	if !ok || !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, errKeyFilePath
	}
	return &providerKeyFile{path: path}, nil
}

func (k providerKeyFile) read(ctx context.Context) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	key, err := core.ReadSecretFile(k.path, 256)
	if err == nil && !k.valid(key) {
		clear(key)
		return nil, errKeyFileForm
	}
	return key, err
}

// problem is a fixed code for what is wrong with the file, or "".
func (k providerKeyFile) problem() string {
	key, err := k.read(context.Background())
	clear(key)
	switch {
	case err == nil:
		return ""
	case errors.Is(err, core.ErrSecretFileOpen):
		return "key_file_open_to_others"
	case errors.Is(err, errKeyFileForm):
		return "key_file_holds_no_key"
	}
	return "key_file_not_read"
}

// attemptsIn counts paid questions in a file, one byte for each, as the systemd
// route does. The number is stored before the question goes out. Neither a
// restart nor another key starts it again.
func attemptsIn(dir string, cfg directAdvisoryRouteConfig) func(context.Context) bool {
	var mu sync.Mutex
	return func(ctx context.Context) bool {
		mu.Lock()
		defer mu.Unlock()
		if dir == "" || ctx == nil || ctx.Err() != nil {
			return false
		}
		path := filepath.Join(dir, cfg.profile.provider+"-"+string(cfg.purpose)+".attempts")
		if info, err := os.Lstat(path); err == nil && !info.Mode().IsRegular() || err != nil && !errors.Is(err, fs.ErrNotExist) {
			return false
		}
		file, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_APPEND, 0o600) // #nosec G304 -- a fixed name in the folder of the engine
		if err != nil {
			return false
		}
		defer file.Close()
		used, err := io.ReadAll(io.LimitReader(file, int64(cfg.quota)+1))
		if err != nil || len(used) >= cfg.quota || len(bytes.Trim(used, "1")) != 0 {
			return false
		}
		_, err = file.Write([]byte{'1'})
		return err == nil && file.Sync() == nil && ctx.Err() == nil
	}
}
