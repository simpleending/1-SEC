package collect

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sync/atomic"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

// pollLoop runs one remote reader. poll returns one of the states that
// OktaCollector.pollState lists; "catching_up" asks for the next part soon.
type pollLoop struct {
	interval time.Duration
	pause    time.Duration
	cancel   context.CancelFunc
	done     chan struct{}
	last     atomic.Pointer[remotePollReceipt]
}

// A place that moved without anything new is written only so often.
const pollSaveEvery = 10 * time.Minute

var errManyPages = errors.New("there are more pages than one poll may read")

func (p *pollLoop) start(ctx context.Context, poll func(context.Context) string) {
	ctx, p.cancel = context.WithCancel(ctx)
	p.done = make(chan struct{})
	p.last.Store(nil)
	go func() {
		defer close(p.done)
		defer func() { p.last.Store(&remotePollReceipt{time.Now(), "stopped"}) }()
		for {
			state := poll(ctx)
			p.last.Store(&remotePollReceipt{time.Now(), state})
			wait := p.interval
			if state == "catching_up" {
				wait = p.pause
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(wait):
			}
		}
	}()
}

func (p *pollLoop) Stop() error {
	if p.cancel != nil {
		p.cancel()
		<-p.done
	}
	return nil
}

func (p *pollLoop) pollState(now time.Time) string {
	return remotePollState(p.last.Load(), p.interval, now)
}

// loadPollState reads where an earlier run stopped. Without a file, into stays
// as it is.
func loadPollState(file string, into any) error {
	if file == "" {
		return nil
	}
	dir := filepath.Dir(file)
	// #nosec G703 -- the operator chose the folder, and the name in it is a hash
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("creating checkpoint directory: %w", err)
	}
	if err := core.RestrictPrivatePath(dir, true); err != nil {
		return fmt.Errorf("securing checkpoint directory: %w", err)
	}
	f, err := os.Open(file) // #nosec G703 -- as above
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("opening checkpoint: %w", err)
	}
	defer f.Close()
	data, err := core.ReadBoundedResponse(f, 32<<20)
	if err != nil {
		return fmt.Errorf("reading checkpoint: %w", err)
	}
	if err := json.Unmarshal(data, into); err != nil {
		return fmt.Errorf("the checkpoint %s is damaged; keep a copy before you remove it", file)
	}
	return nil
}

func savePollState(file string, state any) error {
	if file == "" {
		return nil
	}
	data, err := json.Marshal(state)
	if err != nil {
		return err
	}
	return core.WritePrivateFile(file, data)
}
