package collect

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/rs/zerolog"
)

func TestOfflineEvidenceInterruptedReader(t *testing.T) {
	const flag = "ONESEC_SAMPLE_READER"
	if os.Getenv(flag) == "child" {
		ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
		defer cancel()
		s := &fileSession{dir: ".", logger: zerolog.Nop()}
		_, err := tailFileWithReceipts(ctx, "sample.log", "sample", func(string) bool { os.Exit(17); return false }, s, zerolog.Nop())
		if err != nil {
			t.Fatal(err)
		}
		writeOfflineEvidence(t, "sample.log", "unconfirmed\n", os.O_APPEND)
		<-ctx.Done()
		t.Fatal("reader did not interrupt")
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	writeOfflineEvidence(t, filepath.Join(dir, "sample.log"), "prior\n", os.O_TRUNC)
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	child := exec.Command(exe, "-test.run=^TestOfflineEvidenceInterruptedReader$")
	child.Dir = dir
	child.Env = []string{flag + "=child", "HOME=" + dir, "TMPDIR=" + dir}
	err = child.Run()
	if e, ok := err.(*exec.ExitError); !ok || e.ExitCode() != 17 {
		t.Fatalf("interruption: %v", err)
	}
	starts, _ := filepath.Glob(filepath.Join(dir, "*-start.json"))
	stops, _ := filepath.Glob(filepath.Join(dir, "*-stop.json"))
	if len(starts) != 1 || len(stops) != 0 {
		t.Fatal("unconfirmed reader left a stop receipt")
	}
}
