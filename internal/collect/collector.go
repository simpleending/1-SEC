package collect

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"os"
	"sync"
	"time"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/rs/zerolog"
)

// Collector is the interface for all reference collectors.
type Collector interface {
	Name() string
	Start(ctx context.Context, bus *core.EventBus, logger zerolog.Logger) error
	Stop() error
}

// Manager manages multiple collector instances.
type Manager struct {
	files      fileCounters
	mu         sync.Mutex
	collectors []Collector
	logger     zerolog.Logger
}

// NewManager creates a collector manager.
func NewManager(logger zerolog.Logger) *Manager {
	return &Manager{
		logger: logger.With().Str("component", "collector_manager").Logger(),
	}
}

// StartAll creates and starts collectors from config.
func (m *Manager) StartAll(ctx context.Context, cfg core.CollectorsConfig, bus *core.EventBus) error {
	if err := cfg.Validate(); err != nil || !cfg.Enabled {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	ctx = context.WithValue(ctx, fileCountersKey{}, &m.files)
	first := len(m.collectors)
	for _, cc := range cfg.Sources {
		var c Collector
		switch cc.Type {
		case "nginx":
			nginx := NewNginxCollector(cc.LogPath, cc.Tag)
			nginx.checkpointDir = cc.CheckpointDir
			c = nginx
		case "auth", "authlog":
			c = NewAuthLogCollector(cc.LogPath, cc.Tag)
		case "pfsense":
			c = NewPfSenseCollector(cc.LogPath, cc.Tag)
		case "json", "jsonlog":
			c = NewJSONLogCollector(cc.LogPath, cc.Tag)
		case "github":
			github := NewGitHubCollector(cc.LogPath, cc.Tag)
			github.useCheckpointDir(cfg.StateDir)
			c = github
		}

		if err := c.Start(ctx, bus, m.logger); err != nil {
			m.stopFrom(first)
			return fmt.Errorf("starting %s: %w", c.Name(), err)
		}

		m.collectors = append(m.collectors, c)

		m.logger.Info().Str("collector", c.Name()).Str("path", cc.LogPath).Msg("collector started")
	}
	return nil
}

// StopAll stops all running collectors.
func (m *Manager) StopAll() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.stopFrom(0)
}

func (m *Manager) stopFrom(first int) {
	for _, c := range m.collectors[first:] {
		if err := c.Stop(); err != nil {
			m.logger.Error().Err(err).Str("collector", c.Name()).Msg("error stopping collector")
		}
	}
	clear(m.collectors[first:])
	m.collectors = m.collectors[:first]
}

// Count returns the number of running collectors.
func (m *Manager) Count() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.collectors)
}

// GitHubPollHealth exposes only aggregate poll evidence on unauthenticated readiness.
// Repository names, source tags, credentials and upstream error text are private.
type GitHubPollHealth struct {
	Status         string         `json:"status"`
	Configured     int            `json:"configured"`
	States         map[string]int `json:"states"`
	HistoryLimited int            `json:"sources_with_limited_lookback_since_start"`
}

func (m *Manager) GitHubPollHealth(configured int) GitHubPollHealth {
	h := GitHubPollHealth{Configured: configured, States: make(map[string]int)}
	running := 0
	if m != nil {
		m.mu.Lock()
		defer m.mu.Unlock()
		now := time.Now()
		for _, c := range m.collectors {
			if gh, ok := c.(*GitHubCollector); ok {
				state, limited := gh.pollState(now)
				h.States[state]++
				if limited {
					h.HistoryLimited++
				}
				running++
			}
		}
	}
	if running < configured {
		h.States["unknown"] += configured - running
	}
	switch {
	case configured > 0 && running == configured && h.States["current"] == configured:
		h.Status = "current"
	case running <= configured && h.States["unknown"]+h.States["current"] == configured:
		h.Status = "unknown"
	default:
		h.Status = "degraded"
	}
	return h
}

// Status returns collector status for the API.
func (m *Manager) Status() []map[string]interface{} {
	m.mu.Lock()
	defer m.mu.Unlock()
	result := make([]map[string]interface{}, 0, len(m.collectors))
	for _, c := range m.collectors {
		result = append(result, map[string]interface{}{
			"name": c.Name(),
		})
	}
	return result
}

// ---------------------------------------------------------------------------
// tailFile — shared log tailing utility used by all collectors.
// Seeks to end of file and follows new lines. Handles log rotation by
// detecting file truncation or inode change.
// ---------------------------------------------------------------------------

func tailFile(parent context.Context, path string, handler func(line string), logger zerolog.Logger) (stop func(), err error) {
	return tailFileWithReceipts(parent, path, "", func(line string) bool { handler(line); return true }, nil, logger)
}

func tailFileWithReceipts(parent context.Context, path, tag string, handler func(string) bool, session *fileSession, logger zerolog.Logger) (stop func(), err error) {
	f, err := openLogFile(path)
	if err != nil {
		return nil, fmt.Errorf("opening %s: %w", path, err)
	}

	// Seek to end — we only want new lines
	start, err := f.Seek(0, io.SeekEnd)
	if err != nil {
		f.Close()
		return nil, fmt.Errorf("seeking to end of %s: %w", path, err)
	}

	logger.Info().
		Str("file_collection_scope", "after_startup_seek").
		Str("prior_file_coverage", "unknown").
		Msg("file collection starts at the end of the log; earlier lines are not read")

	// Tail from EOF, but do not turn the suffix of a pre-existing partial
	// record into a complete event. A read failure leaves that line unknown.
	discardFirst := false
	if start > 0 {
		var last [1]byte
		_, readErr := f.ReadAt(last[:], start-1)
		discardFirst = readErr != nil || last[0] != '\n'
		if discardFirst {
			logger.Warn().Msg("file starts inside an unconfirmed record; skipping through the next newline")
		}
	}
	session.start(f, path, tag, start)
	counters, _ := parent.Value(fileCountersKey{}).(*fileCounters)
	evidence := counters.start()
	ctx, cancel := context.WithCancel(parent)
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer evidence.stop()
		defer func() { f.Close() }()
		reader := bufio.NewReader(f)
		const maxLineBytes = 1024 * 1024
		var pending []byte
		discarding := discardFirst
		finish := func(rotation bool) {
			evidence.boundary(len(pending) > 0 || discarding, rotation)
			if len(pending) > 0 || discarding {
				session.consumed(nil, false)
			}
			session.save("stop")
		}
		defer finish(false)

		for {
			select {
			case <-ctx.Done():
				return
			default:
			}

			fragment, err := reader.ReadSlice('\n')
			if !discarding {
				if len(pending)+len(fragment) > maxLineBytes {
					session.consumed(nil, false)
					logger.Warn().Str("path", path).Msg("oversized log record discarded")
					pending = nil
					discarding = true
				} else {
					pending = append(pending, fragment...)
				}
			}
			if err == bufio.ErrBufferFull {
				continue
			}
			if err != nil {
				if err == io.EOF {
					// Check for log rotation (file truncated or replaced)
					if info, statErr := os.Stat(path); statErr == nil {
						opened, openedErr := f.Stat()
						offset, seekErr := f.Seek(0, io.SeekCurrent)
						if openedErr != nil || seekErr != nil {
							evidence.health(true)
						} else if !os.SameFile(opened, info) || info.Size() < offset {
							// File was truncated/rotated — reopen
							logger.Info().Str("path", path).Msg("log rotation detected, reopening")
							newF, openErr := openLogFile(path)
							if openErr != nil {
								evidence.health(true)
								logger.Error().Err(openErr).Str("path", path).Msg("failed to reopen after rotation")
							} else {
								finish(true)
								evidence.health(false)
								f.Close()
								f = newF
								session.start(f, path, tag, 0)
								reader = bufio.NewReader(f)
								pending = nil
								discarding = false
								continue
							}
						} else {
							evidence.health(false)
						}
					} else {
						evidence.health(true)
					}
					select {
					case <-ctx.Done():
						return
					case <-time.After(250 * time.Millisecond):
					}
					continue
				}
				if ctx.Err() != nil {
					return
				}
				session.consumed(nil, false)
				evidence.health(true)
				logger.Error().Err(err).Str("path", path).Msg("read error")
				select {
				case <-ctx.Done():
					return
				case <-time.After(time.Second):
				}
				continue
			}

			if !discarding && len(pending) > 1 {
				acked := handler(string(pending[:len(pending)-1]))
				evidence.line(acked)
				session.consumed(pending, acked)
			} else {
				evidence.line(false)
				session.consumed(nil, false)
			}
			pending = pending[:0]
			discarding = false
		}
	}()

	return func() {
		cancel()
		<-done
	}, nil
}

func openLogFile(path string) (*os.File, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("expected a regular log file")
	}
	return openFollowingLog(path)
}

func publishCollectedEvent(bus *core.EventBus, event *core.SecurityEvent, logger zerolog.Logger) bool {
	if err := bus.PublishEvent(event); err != nil {
		logger.Error().Err(err).Str("type", event.Type).Msg("failed to publish collector event")
		return false
	}
	return true
}
