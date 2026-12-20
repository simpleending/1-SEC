package core

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rs/zerolog"
)

func TestOfflineEvidenceConcurrentReceipt(t *testing.T) {
	original := &ResponseRecord{ID: "sample", Action: ActionBlockIP, Target: "192.0.2.1", Status: ActionStatusSuccess}
	engine := &ResponseEngine{logger: zerolog.Nop(), records: []*ResponseRecord{original}}
	entered, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	unblock := func() { once.Do(func() { close(release) }) }
	defer unblock()
	var calls atomic.Int32
	apply := func(ResponseRecord) error {
		if calls.Add(1) == 1 {
			close(entered)
			<-release
		}
		return nil
	}
	complete := make(chan RollbackReceipt, 1)
	go func() {
		receipt, err := engine.rollbackRecord("sample", false, apply, nil)
		if err != nil {
			t.Error(err)
		}
		complete <- receipt
	}()
	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		t.Fatal("adapter not reached")
	}
	pending := engine.FindRecord("sample")
	if pending.Rollback == nil || pending.Rollback.Attempt != "in_progress" {
		t.Fatal("missing pending receipt")
	}
	var readers sync.WaitGroup
	for i := 0; i < 12; i++ {
		readers.Add(1)
		go func() {
			defer readers.Done()
			same, err := engine.rollbackRecord("sample", false, apply, nil)
			if err != ErrRollbackRequested || same.ID != pending.Rollback.ID || same.Effect != "unknown" || same.Attempt != "in_progress" {
				t.Error("retry lost pending receipt")
			}
		}()
	}
	readers.Wait()
	unblock()
	final := <-complete
	same, err := engine.rollbackRecord("sample", false, apply, nil)
	if final.Attempt != "returned" || final.Effect != "unknown" || final.ID != pending.Rollback.ID || same.ID != final.ID || err != ErrRollbackRequested || calls.Load() != 1 || pending.Rollback.Attempt != "in_progress" || original.Rollback != nil || original.Status != ActionStatusSuccess {
		t.Fatal("original or attempt changed")
	}
}
