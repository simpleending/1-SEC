package core

// The embedded event store remembers its first failed write and refuses every
// later one until it is started again, even when the disk is fine by then. One
// busy moment of a backup program or one full disk would otherwise stop all
// detection until somebody restarts the engine.

import (
	"errors"
	"fmt"
	"time"

	"github.com/nats-io/nats-server/v2/server"
)

const (
	// Without a fixed limit the store allows 75% of the free disk and refuses to
	// start below about 3 GiB. The responses and the results of the optional Rust
	// engine reserve 768 MiB; the rest is for the files that the store rewrites.
	busStoreExtra   = 5 << 29          // 2.5 GiB, so 4 GiB with the default limits
	busSyncInterval = 15 * time.Second // the most a power cut can take from the store
	lowDiskBytes    = 512 << 20
)

// KeepConfig limits how much the event store keeps. What is over a limit is
// deleted, the oldest first.
type KeepConfig struct {
	EventsDays int `yaml:"events_days"`
	EventsMB   int `yaml:"events_mb"`
	AlertsDays int `yaml:"alerts_days"`
	AlertsMB   int `yaml:"alerts_mb"`
}

// orDefault fills what is not set. These are the limits of every version so far.
func (k KeepConfig) orDefault() KeepConfig {
	for _, v := range []struct {
		value *int
		usual int
	}{{&k.EventsDays, 7}, {&k.EventsMB, 1024}, {&k.AlertsDays, 30}, {&k.AlertsMB, 512}} {
		if *v.value == 0 {
			*v.value = v.usual
		}
	}
	return k
}

func (k KeepConfig) validate() error {
	for _, v := range []struct {
		name        string
		value       int
		least, most int
		unit        string
	}{
		{"events_days", k.EventsDays, 1, 3650, "days"},
		{"alerts_days", k.AlertsDays, 1, 3650, "days"},
		{"events_mb", k.EventsMB, 64, 1 << 20, "MB"},
		{"alerts_mb", k.AlertsMB, 64, 1 << 20, "MB"},
	} {
		if v.value != 0 && (v.value < v.least || v.value > v.most) {
			return fmt.Errorf("bus.keep.%s must be %d to %d %s", v.name, v.least, v.most, v.unit)
		}
	}
	return nil
}

func (k KeepConfig) storeLimit() int64 {
	k = k.orDefault()
	return megabytes(k.EventsMB) + megabytes(k.AlertsMB) + busStoreExtra
}

func days(n int) time.Duration { return time.Duration(n) * 24 * time.Hour }
func megabytes(n int) int64    { return int64(n) << 20 }

// How often the store is checked. Tests shorten it.
var busStorageCheck = 10 * time.Second

func (b *EventBus) startServer() (*server.Server, error) {
	ns, err := server.NewServer(&server.Options{
		Host:              "127.0.0.1",
		Port:              b.port,
		JetStream:         true,
		JetStreamMaxStore: b.storeLimit,
		SyncInterval:      busSyncInterval,
		StoreDir:          b.dataDir,
		NoLog:             true,
		NoSigs:            true,
		Authorization:     b.token,
	})
	if err != nil {
		return nil, fmt.Errorf("creating embedded NATS server: %w", err)
	}
	ns.Start()
	if !ns.ReadyForConnections(10 * time.Second) {
		ns.Shutdown()
		return nil, fmt.Errorf("the embedded event bus did not start on 127.0.0.1:%d; another program may use this port (bus.port)", b.port)
	}
	return ns, nil
}

func (b *EventBus) server() *server.Server {
	b.nsMu.RLock()
	defer b.nsMu.RUnlock()
	return b.ns
}

// StorageError reports why the embedded store cannot take events, or nil. An
// external broker is watched by its own operator.
func (b *EventBus) StorageError() error {
	if !b.embedded {
		return nil
	}
	ns := b.server()
	if ns == nil {
		return errors.New("the event store is restarting")
	}
	for _, problem := range ns.Healthz(&server.HealthzOptions{Details: true}).Errors {
		if problem.Stream == "" || b.usesStream(problem.Stream) && problem.Consumer == "" {
			return fmt.Errorf("the event store refuses new events: %s", problem.Error)
		}
		// A stream of an earlier configuration, for example. Events do not need
		// it, and starting the store again would not repair it.
		if _, told := b.damaged.LoadOrStore(problem.Error, true); !told {
			b.logger.Warn().Str("dir", b.dataDir).Msg("a part of the event store that is not in use is damaged; new events are not affected: " + problem.Error)
		}
	}
	return nil
}

func (b *EventBus) usesStream(name string) bool {
	return name == eventStreamName || name == responseStreamName || name == alertStreamName ||
		name == rustMatchesStream && b.rustDeliveries.activeSubscription() != nil
}

// watchStorage restarts a store that refuses writes. It waits longer after
// every restart that did not help, for example while the disk is still full.
func (b *EventBus) watchStorage() {
	defer close(b.watchDone)
	ticker := time.NewTicker(busStorageCheck)
	defer ticker.Stop()
	failures, restarts := 0, 0
	var restarted time.Time
	lowDisk := false
	for {
		select {
		case <-b.watchStop:
			return
		case <-ticker.C:
		}
		if free, err := freeDiskBytes(b.dataDir); err == nil && (free < lowDiskBytes) != lowDisk {
			lowDisk = !lowDisk
			if lowDisk {
				b.logger.Error().Uint64("free_mib", free>>20).Str("dir", b.dataDir).Msg("the disk is almost full; the engine soon cannot store events")
			} else {
				b.logger.Info().Uint64("free_mib", free>>20).Msg("the disk has room again")
			}
		}
		err := b.StorageError()
		if err == nil {
			failures = 0
			if restarts > 0 && time.Since(restarted) > 10*time.Minute {
				restarts = 0
			}
			continue
		}
		failures++
		if failures < 2 || time.Since(restarted) < min(busStorageCheck<<min(restarts, 5), 5*time.Minute) {
			continue
		}
		b.logger.Error().Err(err).Msg("restarting the event store")
		restarted = time.Now()
		restarts++
		if err := b.restartServer(); err != nil {
			b.logger.Error().Err(err).Msg("the event store did not start; the engine tries again")
			continue
		}
		failures = 0
		b.metrics.mu.Lock()
		b.metrics.StoreRestarts++
		b.metrics.mu.Unlock()
		b.logger.Warn().Msg("the event store runs again; events sent in between were refused")
	}
}

func (b *EventBus) restartServer() error {
	b.nsMu.Lock()
	old := b.ns
	b.ns = nil
	b.nsMu.Unlock()
	if old != nil {
		old.Shutdown()
		old.WaitForShutdown()
	}
	ns, err := b.startServer()
	if err != nil {
		return err
	}
	b.nsMu.Lock()
	b.ns = ns
	b.nsMu.Unlock()
	return nil
}
