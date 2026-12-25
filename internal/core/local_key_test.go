package core

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestLocalKey(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sub", "local-key")
	first, forgetFirst, err := createLocalKey(path, false)
	if err != nil || len(first) != 64 || newestLocalKey(path) != first {
		t.Fatal("no key", err)
	}
	second, forgetSecond, err := createLocalKey(path, false)
	if err != nil || second == first {
		t.Fatal("the key is not new", err)
	}
	forgetFirst()
	if newestLocalKey(path) != second {
		t.Fatal("an older engine removed the key of a newer one")
	}
	other := filepath.Join(t.TempDir(), "old")
	if err := os.WriteFile(other, []byte(strings.Repeat("a", 64)), 0o600); err != nil {
		t.Fatal(err)
	}
	_ = os.Chtimes(other, time.Now().Add(-time.Hour), time.Now().Add(-time.Hour))
	if newestLocalKey(other, path) != second || newestLocalKey(path, other) != second {
		t.Fatal("a stale key won")
	}
	forgetSecond()
	if newestLocalKey(path) != "" {
		t.Fatal("the key outlived the engine")
	}

	cfg := DefaultConfig()
	if cfg.UseLocalKey("") || !cfg.UseLocalKey(first) || cfg.AuthEnabled() {
		t.Fatal("the local key changes who may read")
	}
	if cfg.ValidateAPIKey(first) != "write" || cfg.ValidateAPIKey("") != "" || cfg.ValidateAPIKey(second) != "" {
		t.Fatal("wrong scope")
	}
	open := DefaultConfig()
	open.Server.Host = "0.0.0.0"
	keyed := DefaultConfig()
	keyed.Server.APIKeys = []string{"k"}
	if open.UseLocalKey(first) || keyed.UseLocalKey(first) {
		t.Fatal("a local key next to remote access or real keys")
	}
}
