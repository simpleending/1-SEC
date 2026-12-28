package installownership

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// The runner's temp root can be a short Windows path or an alias. Supply
// canonical directories first, then create only the specific link under test.
func archiveFixtureDir(t *testing.T) string {
	t.Helper()
	raw := t.TempDir()
	dir, err := filepath.EvalSymlinks(raw)
	if err != nil {
		t.Fatal(err)
	}
	if dir != raw {
		t.Log("archive fixture resolved a temporary directory alias")
	}
	return dir
}

func TestV071ArchiveRemoval(t *testing.T) {
	main, side := archiveNames()
	for _, mode := range []string{"preview", "apply", "binary", "mismatch", "managed", "link", "linked-directory", "same", "missing", "relative"} {
		t.Run(mode, func(t *testing.T) {
			src, dst := archiveFixtureDir(t), archiveFixtureDir(t)
			write := func(dir, name, value string) {
				t.Helper()
				if err := os.WriteFile(filepath.Join(dir, name), []byte(value), 0600); err != nil {
					t.Fatal(err)
				}
			}
			for _, dir := range []string{src, dst} {
				for _, file := range []string{main, side, "config.yaml", "history", "other"} {
					write(dir, file, "sample-"+file)
				}
			}
			exe, target := filepath.Join(src, main), dst
			switch mode {
			case "managed":
				write(dst, ".1sec-managed-install-v1", "protected")
			case "mismatch":
				write(dst, side, "other")
			case "link":
				if err := os.Remove(filepath.Join(dst, side)); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(filepath.Join(src, side), filepath.Join(dst, side)); err != nil {
					t.Skipf("symlinks unavailable: %v", err)
				}
			case "linked-directory":
				target = filepath.Join(src, "linked archive")
				if err := os.Symlink(dst, target); err != nil {
					t.Skipf("directory symlinks unavailable: %v", err)
				}
			case "same":
				exe = filepath.Join(dst, main)
			case "missing":
				if err := os.Remove(filepath.Join(src, side)); err != nil {
					t.Fatal(err)
				}
			case "relative":
				target = "."
			}
			result, err := archiveUninstall(exe, target, mode == "binary", mode != "preview")
			ok := mode == "apply" || mode == "binary" || mode == "preview"
			if (err == nil) != ok {
				t.Fatalf("unexpected result %+v %v", result, err)
			}
			if mode == "link" || mode == "linked-directory" {
				link, want := filepath.Join(dst, side), side+" must be a regular program file"
				if mode == "linked-directory" {
					link, want = target, "use the real directory without links"
				}
				if err == nil || err.Error() != want || len(result.Removed) != 0 {
					t.Fatalf("expected refusal %q with no removals, got %+v, %v", want, result, err)
				}
				if st, e := os.Lstat(link); e != nil || st.Mode()&os.ModeSymlink == 0 {
					t.Fatalf("link no longer present: %v", e)
				}
				for _, dir := range []string{src, dst} {
					if data, e := os.ReadFile(filepath.Join(dir, side)); e != nil || string(data) != "sample-"+side {
						t.Fatalf("sidecar changed: %v", e)
					}
				}
			}
			if mode == "preview" && (len(result.Files) != 2 || len(result.Removed) != 0) {
				t.Fatalf("preview: %+v", result)
			}
			for _, file := range []string{main, side, "config.yaml", "history", "other"} {
				data, err := os.ReadFile(filepath.Join(dst, file))
				gone := (mode == "apply" && (file == main || file == side)) || (mode == "binary" && file == main)
				if gone != errors.Is(err, os.ErrNotExist) {
					t.Errorf("file %s removal mismatch: %v", file, err)
				}
				if !gone && file != side && string(data) != "sample-"+file {
					t.Errorf("file %s changed", file)
				}
			}
		})
	}
}

func TestV071ArchiveRetry(t *testing.T) {
	main, side := archiveNames()
	src, dst := archiveFixtureDir(t), archiveFixtureDir(t)
	for _, dir := range []string{src, dst} {
		for _, file := range []string{main, side, "history"} {
			if err := os.WriteFile(filepath.Join(dir, file), []byte("fixture-"+file), 0600); err != nil {
				t.Fatal(err)
			}
		}
	}
	exe := filepath.Join(src, main)
	preview, err := archiveUninstall(exe, dst, false, false)
	if err != nil || len(preview.Files) != 2 || filepath.Base(preview.Files[0]) != side {
		t.Fatal("must preserve main for retry", preview, err)
	}
	// Simulate interruption after the first verified removal.
	if err := os.Remove(preview.Files[0]); err != nil {
		t.Fatal(err)
	}
	result, err := archiveUninstall(exe, dst, false, true)
	if err != nil || len(result.Removed) != 1 || filepath.Base(result.Removed[0]) != main {
		t.Fatal(result, err)
	}
	if data, e := os.ReadFile(filepath.Join(dst, "history")); e != nil || string(data) != "fixture-history" {
		t.Fatal("data changed", e)
	}
}
