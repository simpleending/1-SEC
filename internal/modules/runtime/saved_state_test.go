package runtime

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/1sec-project/1sec/internal/core"
)

func TestSavedState(t *testing.T) {
	cfg := core.DefaultConfig()
	cfg.Bus.DataDir = t.TempDir()
	open := func() (*savedState, map[string]string, string) {
		s, out := openSavedState(cfg, "test"), map[string]string{}
		found, err := s.load(&out)
		if err != nil {
			t.Fatal(err)
		}
		return s, out, found
	}
	s, _, found := open()
	if found != savedFirst {
		t.Fatalf("a new folder: %s", found)
	}
	first := s.mark("line")
	if touched, err := s.save(map[string]string{"a": "1"}); touched || err != nil {
		t.Fatal(touched, err)
	}
	s, out, found := open()
	if found != savedKept || out["a"] != "1" || s.mark("line") != first {
		t.Fatalf("%s %v", found, out)
	}
	if touched, err := s.save(map[string]string{"a": "2"}); touched || err != nil {
		t.Fatal(touched, err)
	}
	// Somebody writes while the engine runs.
	if err := os.WriteFile(s.file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if touched, err := s.save(map[string]string{"a": "3"}); !touched || err != nil {
		t.Fatal("a change by somebody else was not noticed", err)
	}
	if _, out, found = open(); found != savedKept || out["a"] != "3" {
		t.Fatalf("%s %v", found, out)
	}
	for _, name := range []string{"test.baseline", "test.baseline.key"} {
		path := filepath.Join(cfg.Bus.DataDir, "runtime", name)
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		data[len(data)/2] ^= 1
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		s, _, found := open()
		if found != savedChanged {
			t.Fatalf("one changed byte in %s: %s", name, found)
		}
		if _, err := s.save(map[string]string{"a": "4"}); err != nil {
			t.Fatal(err)
		}
	}
	cfg.Bus.DataDir = filepath.Join(cfg.Bus.DataDir, "none")
	if _, _, found := open(); found != savedFirst {
		t.Fatalf("without a data folder: %s", found)
	}
}
