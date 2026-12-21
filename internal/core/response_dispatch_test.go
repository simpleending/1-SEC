package core

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rs/zerolog"
)

type holdingExecutor struct {
	calls            atomic.Int32
	started, release chan struct{}
}

func (*holdingExecutor) Validate(ResponseRule) error { return nil }
func (h *holdingExecutor) Execute(ctx context.Context, a *Alert, rule ResponseRule, l zerolog.Logger) (string, string, error) {
	switch h.calls.Add(1) {
	case 1:
		close(h.started)
		<-h.release
		return "", "", errors.New("temporary")
	default:
		return "", "", nil
	}
}

func TestDispatchConcurrentReservation(t *testing.T) {
	re := testResponseEngine(t, enforcementConfig("safe", false))
	h := &holdingExecutor{started: make(chan struct{}), release: make(chan struct{})}
	a := testAlertWithIP("demo", "192.0.2.1", SeverityHigh)
	re.executors[ActionBlockIP] = h
	re.policies["demo"] = &ResponsePolicy{Enabled: true, Cooldown: time.Minute, Actions: []ResponseRule{{Action: ActionBlockIP, SkipApproval: true}}}
	done := make(chan struct{})
	go func() { defer close(done); re.handleAlert(a) }()
	select {
	case <-h.started:
	case <-time.After(2 * time.Second):
		t.Fatal("executor not called")
	}
	re.handleAlert(a)
	close(h.release)
	<-done
	re.handleAlert(a)
	re.handleAlert(a)
	got := re.GetRecords(5, "demo")
	if h.calls.Load() != 2 || len(got) != 4 || got[0].Status != ActionStatusCooldown || got[1].Status != ActionStatusSuccess || got[2].Status != ActionStatusFailed || got[3].Status != ActionStatusCooldown {
		t.Fatalf("calls %d, records %v", h.calls.Load(), got)
	}
}

func TestLocalFileReceipt(t *testing.T) {
	for _, mode := range []string{"restore", "replacement", "changed", "missing", "legacy"} {
		t.Run(mode, func(t *testing.T) {
			re := testResponseEngine(t, enforcementConfig("safe", false))
			dir, err := filepath.EvalSymlinks(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(dir, "sample.txt")
			if err := os.WriteFile(path, []byte("normal"), 0600); err != nil {
				t.Fatal(err)
			}
			a := testAlertWithIP("demo", "192.0.2.1", SeverityHigh)
			a.Metadata["file_path"] = path
			rule := ResponseRule{Action: ActionQuarantineFile, Params: map[string]string{"quarantine_dir": filepath.Join(dir, "private")}, SkipApproval: true}
			re.policies["demo"] = &ResponsePolicy{Enabled: true, Actions: []ResponseRule{rule}}
			re.handleAlert(a)
			got := re.GetRecords(1, "demo")
			if len(got) != 1 {
				t.Fatal("missing record")
			}
			r := got[0]
			if !r.FileMoveObserved || r.quarantine == nil || !r.quarantine.measured || r.Target != path {
				t.Fatal(r.Status, r.Error, r.Details)
			}
			m := r.quarantine
			switch mode {
			case "legacy":
				re.recordAction(a, rule, path, ActionStatusSuccess, r.Details, 0, nil)
				r = re.GetRecords(1, "demo")[0]
			case "replacement":
				err = os.WriteFile(path, []byte("new file"), 0600)
			case "changed":
				err = os.WriteFile(m.stored, []byte("edited"), 0600)
				if err == nil {
					err = os.Chtimes(m.stored, m.identity.ModTime(), m.identity.ModTime())
				}
			case "missing":
				err = os.Remove(m.stored)
			}
			if err != nil {
				t.Fatal(err)
			}
			if _, err := re.RollbackRecord(r.ID, true); err != ErrRollbackUnsupported {
				t.Fatal("remote scope")
			}
			receipt, err := re.RollbackRecord(r.ID, false)
			if mode == "restore" {
				if err != nil || receipt.Effect != "verified" || !m.restored() {
					t.Fatal(receipt, err)
				}
			} else {
				if err != ErrRollbackFailed || receipt.Effect != "unknown" {
					t.Fatal(receipt, err)
				}
				if mode == "replacement" {
					b, err := os.ReadFile(path)
					if err != nil || string(b) != "new file" {
						t.Fatal("replacement changed")
					}
				} else if _, err := os.Lstat(path); !os.IsNotExist(err) {
					t.Fatal("unexpected restore")
				}
			}
			if r.Rollback != nil {
				t.Fatal("original changed")
			}
			if prev, err := re.RollbackRecord(r.ID, false); err != ErrRollbackRequested || prev.ID != receipt.ID {
				t.Fatal("repeated rollback")
			}
		})
	}
}
