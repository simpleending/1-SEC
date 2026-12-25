package collect

import (
	"context"
	"errors"
	"io/fs"
	"time"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/rs/zerolog"
)

// How often a log that could not be opened is tried again. Tests shorten it.
var collectorRetry = 10 * time.Second

// fromStartKey marks a log that appeared after the engine started. All of it is new.
type fromStartKey struct{}

// waitingCollector starts its collector as soon as the log can be opened.
type waitingCollector struct {
	Collector
	cancel  context.CancelFunc
	done    chan struct{}
	started bool // read only after done
}

func retryCollector(ctx context.Context, c Collector, bus *core.EventBus, logger zerolog.Logger, first error) *waitingCollector {
	ctx, cancel := context.WithCancel(ctx)
	w := &waitingCollector{Collector: c, cancel: cancel, done: make(chan struct{})}
	witness, _ := ctx.Value(sourceWitnessKey{}).(*sourceWitness)
	missing := errors.Is(first, fs.ErrNotExist)
	go func() {
		defer close(w.done)
		ticker := time.NewTicker(collectorRetry)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
			startCtx := ctx
			if missing {
				startCtx = context.WithValue(ctx, fromStartKey{}, true)
			}
			err := c.Start(startCtx, bus, logger)
			if err == nil {
				w.started = true
				witness.failed(false)
				logger.Info().Str("collector", c.Name()).Msg("log file is readable now; collector started")
				return
			}
			missing = errors.Is(err, fs.ErrNotExist)
		}
	}()
	return w
}

func (w *waitingCollector) Stop() error {
	// Canceling also ends a collector that did start, so stop that one first.
	select {
	case <-w.done:
	default:
		w.cancel()
		<-w.done
	}
	defer w.cancel()
	if w.started {
		return w.Collector.Stop()
	}
	return nil
}
