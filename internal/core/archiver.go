package core

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/nats-io/nats.go"
	"github.com/rs/zerolog"
)

// ArchiveConfig holds cold archiver settings.
type ArchiveConfig struct {
	Enabled        bool         `yaml:"enabled"`
	Dir            string       `yaml:"dir"`
	RotateBytes    int64        `yaml:"rotate_bytes"`    // rotate file after N bytes (default 100MB)
	RotateInterval string       `yaml:"rotate_interval"` // rotate after duration (default "1h")
	Compress       bool         `yaml:"compress"`        // gzip compress (default true)
	SampleRules    []SampleRule `yaml:"sample_rules"`    // optional sampling for high-volume types
	// The archive deletes nothing unless one of these is set. Then the oldest
	// files go first.
	KeepDays int `yaml:"keep_days"`
	KeepMB   int `yaml:"keep_mb"`
}

// SampleRule defines a sampling rate for specific event types or severity levels.
// Keep 1 in every N events matching the criteria. N=1 means keep all.
type SampleRule struct {
	EventType   string `yaml:"event_type"`   // event type glob (e.g., "dns_query", "http_request")
	MaxSeverity string `yaml:"max_severity"` // only sample events AT OR BELOW this severity (default: INFO)
	SampleRate  int    `yaml:"sample_rate"`  // keep 1 in N (e.g., 100 = keep 1%)
}

// DefaultArchiveConfig returns sane defaults for the cold archiver.
func DefaultArchiveConfig() ArchiveConfig {
	return ArchiveConfig{
		Enabled:        false,
		Dir:            "./data/archive",
		RotateBytes:    100 * 1024 * 1024, // 100MB
		RotateInterval: "1h",
		Compress:       true,
	}
}

// Archiver consumes events and alerts from JetStream and writes them to
// compressed NDJSON files for indefinite cold retention.
type Archiver struct {
	cfg    ArchiveConfig
	bus    *EventBus
	logger zerolog.Logger

	mu             sync.Mutex
	currentFile    *os.File
	currentGz      *gzip.Writer
	currentPath    string
	currentBytes   int64
	rotateInterval time.Duration
	fileOpenedAt   time.Time

	// Metrics
	eventsArchived    int64
	alertsArchived    int64
	filesRotated      int64
	filesDeleted      int64
	filesStored       int   // when the archive was last measured
	bytesStored       int64 // the same
	bytesWritten      int64
	eventsSampled     int64            // events dropped by sampling
	sampleCounters    map[string]int64 // per-type counters for sampling
	writeFailures     int64
	responsesArchived int64
	lastError         string
	running           bool
	closed            bool
	syncFile          func(*os.File) error // nil uses File.Sync; private I/O fault seam

	queue chan archiveItem
}

// These bound how many records share one disk flush.
const (
	maxArchiveBatch      = 128
	maxArchiveBatchBytes = 4 << 20
	// A short wait lets a steady stream share flushes. Records are not
	// acknowledged while they wait, so a crash delays them but loses none.
	archiveLinger = 100 * time.Millisecond
)

type archiveItem struct {
	recordType string
	data       []byte
	msg        *nats.Msg
}

// NewArchiver creates a cold archiver.
func NewArchiver(cfg ArchiveConfig, bus *EventBus, logger zerolog.Logger) (*Archiver, error) {
	if err := os.MkdirAll(cfg.Dir, 0700); err != nil {
		return nil, fmt.Errorf("creating archive dir %s: %w", cfg.Dir, err)
	}
	if err := RestrictPrivatePath(cfg.Dir, true); err != nil {
		return nil, fmt.Errorf("securing archive dir: %w", err)
	}
	entries, err := os.ReadDir(cfg.Dir)
	if err != nil {
		return nil, err
	}
	for _, entry := range entries {
		if isArchiveFile(entry) {
			if err := RestrictPrivatePath(filepath.Join(cfg.Dir, entry.Name()), false); err != nil {
				return nil, fmt.Errorf("securing existing archive: %w", err)
			}
		}
	}

	interval := time.Hour
	if d, err := time.ParseDuration(cfg.RotateInterval); err == nil && d > 0 {
		interval = d
	}

	if cfg.RotateBytes <= 0 {
		cfg.RotateBytes = 100 * 1024 * 1024
	}

	return &Archiver{
		cfg:            cfg,
		bus:            bus,
		logger:         logger.With().Str("component", "archiver").Logger(),
		rotateInterval: interval,
		sampleCounters: make(map[string]int64),
		queue:          make(chan archiveItem, maxArchiveBatch),
	}, nil
}

// Start subscribes to events and alerts with a separate durable consumer.
func (a *Archiver) Start(ctx context.Context) error {
	go a.writeLoop(ctx)
	enqueue := func(recordType string, msg *nats.Msg) {
		select {
		case a.queue <- archiveItem{recordType, msg.Data, msg}:
		case <-ctx.Done(): // not acknowledged, so the broker keeps it
		}
	}
	// Subscribe to all events
	if err := a.bus.Subscribe("sec.events.>", archiveEventsConsumer, func(msg *nats.Msg) {
		if a.shouldSample(msg.Data) {
			a.mu.Lock()
			a.eventsSampled++
			a.mu.Unlock()
			_ = msg.Ack()
			return
		}
		if kept := withoutMailText(msg.Data); kept != nil {
			msg.Data = kept
		}
		enqueue("event", msg)
	}); err != nil {
		return fmt.Errorf("archiver subscribing to events: %w", err)
	}

	// Subscribe to all alerts
	if err := a.bus.Subscribe("sec.alerts.>", archiveAlertsConsumer, func(msg *nats.Msg) {
		enqueue("alert", msg)
	}); err != nil {
		return fmt.Errorf("archiver subscribing to alerts: %w", err)
	}

	// Subscribe to responses
	if err := a.bus.Subscribe("sec.responses.>", archiveResponsesConsumer, func(msg *nats.Msg) {
		enqueue("response", msg)
	}); err != nil {
		return fmt.Errorf("archiver subscribing to responses: %w", err)
	}
	a.mu.Lock()
	a.running = true
	a.mu.Unlock()

	// Rotation ticker
	go func() {
		ticker := time.NewTicker(30 * time.Second)
		defer ticker.Stop()
		clean := time.NewTicker(archiveCleanEvery)
		defer clean.Stop()
		a.cleanUp(time.Now())
		for {
			select {
			case <-ctx.Done():
				a.closeFile()
				return
			case <-clean.C:
				a.cleanUp(time.Now())
			case <-ticker.C:
				a.mu.Lock()
				if a.currentFile != nil && time.Since(a.fileOpenedAt) >= a.rotateInterval {
					if err := a.rotateFileLocked(); err != nil {
						a.recordFailureLocked(err)
					}
				}
				a.mu.Unlock()
			}
		}
	}()

	a.logger.Info().
		Str("dir", a.cfg.Dir).
		Str("rotate_interval", a.rotateInterval.String()).
		Int64("rotate_bytes", a.cfg.RotateBytes).
		Bool("compress", a.cfg.Compress).
		Msg("cold archiver started")

	return nil
}

// archiveRecord is the NDJSON envelope written to archive files.
type archiveRecord struct {
	Type      string          `json:"type"` // "event", "alert", "response"
	Timestamp time.Time       `json:"ts"`
	Data      json.RawMessage `json:"data"`
}

// withoutMailText removes the private words of a message that the mail reader
// took from a mailbox. An archive keeps its records for years. It returns nil
// for every other event.
func withoutMailText(data []byte) []byte {
	if !bytes.Contains(data, []byte(`"mail_source":"file"`)) {
		return nil
	}
	var event map[string]any
	if json.Unmarshal(data, &event) != nil || event["type"] != "email_received" {
		return nil
	}
	details, _ := event["details"].(map[string]any)
	for _, key := range []string{"subject", "body", "headers", "references", "in_reply_to"} {
		delete(details, key)
	}
	kept, err := json.Marshal(event)
	if err != nil {
		return nil
	}
	return kept
}

// withoutNameList removes the list of names that the store keeps beside an
// alert. Nothing reads it from an archive.
func withoutNameList(data []byte) []byte {
	var alert map[string]json.RawMessage
	if !bytes.Contains(data, []byte(`"names_`)) || json.Unmarshal(data, &alert) != nil {
		return data
	}
	delete(alert, "names_in_text")
	delete(alert, "names_missing")
	kept, err := json.Marshal(alert)
	if err != nil {
		return data
	}
	return kept
}

// writeLoop groups the records that are already waiting. Each one is
// acknowledged only after the flush that covers it, so a crash loses none.
func (a *Archiver) writeLoop(ctx context.Context) {
	batch := make([]archiveItem, 0, maxArchiveBatch)
	for {
		select {
		case <-ctx.Done():
			return
		case item := <-a.queue:
			batch = append(batch[:0], item)
		}
		size := len(batch[0].data)
		linger := time.After(archiveLinger)
	drain:
		for len(batch) < maxArchiveBatch && size < maxArchiveBatchBytes {
			select {
			case item := <-a.queue:
				batch = append(batch, item)
				size += len(item.data)
			case <-linger:
				break drain
			case <-ctx.Done():
				return
			}
		}
		a.archiveBatch(batch)
	}
}

func (a *Archiver) archiveBatch(batch []archiveItem) {
	valid := batch[:0]
	for _, item := range batch {
		if json.Valid(item.data) {
			valid = append(valid, item)
			continue
		}
		// Invalid JSON cannot become a RawMessage envelope. Keep the original
		// in its bounded source stream; do not spin on a poison delivery.
		a.mu.Lock()
		a.recordFailureLocked(errors.New("archive record is not valid JSON"))
		a.mu.Unlock()
		if err := item.msg.Term(); err != nil {
			a.logger.Error().Err(err).Msg("terminating invalid archive delivery")
		}
	}
	if len(valid) == 0 {
		return
	}
	if err := a.writeRecords(valid); err != nil {
		a.logger.Error().Err(err).Int("records", len(valid)).Msg("archive records not committed; retaining broker deliveries")
		for _, item := range valid {
			if err := item.msg.NakWithDelay(time.Second); err != nil {
				a.logger.Error().Err(err).Msg("scheduling archive retry")
			}
		}
		return
	}
	for _, item := range valid {
		if err := item.msg.Ack(); err != nil {
			a.logger.Error().Err(err).Msg("acknowledging committed archive record")
		}
	}
}

func (a *Archiver) writeRecord(recordType string, data []byte) error {
	return a.writeRecords([]archiveItem{{recordType: recordType, data: data}})
}

// writeRecords commits all records with one flush, or none of them.
func (a *Archiver) writeRecords(items []archiveItem) (writeErr error) {
	var lines []byte
	for _, item := range items {
		if item.recordType == "alert" {
			item.data = withoutNameList(item.data)
		}
		line, err := json.Marshal(archiveRecord{Type: item.recordType, Timestamp: time.Now().UTC(), Data: json.RawMessage(item.data)})
		if err != nil {
			a.mu.Lock()
			a.recordFailureLocked(err)
			a.mu.Unlock()
			return fmt.Errorf("marshaling archive record: %w", err)
		}
		lines = append(append(lines, line...), '\n')
	}

	a.mu.Lock()
	defer a.mu.Unlock()
	defer func() {
		if writeErr != nil {
			a.recordFailureLocked(writeErr)
		} else {
			a.lastError = ""
		}
	}()
	if a.closed {
		return fmt.Errorf("archive is closed")
	}

	if a.currentFile == nil {
		if err := a.openFileLocked(); err != nil {
			return fmt.Errorf("opening archive file: %w", err)
		}
	}

	before, err := a.currentFile.Stat()
	if err != nil {
		return errors.Join(err, a.discardFailedFileLocked())
	}
	if a.currentGz != nil {
		a.currentGz.Reset(a.currentFile)
	}
	n, err := writeArchiveLine(a.currentFile, a.currentGz, lines)
	if err == nil {
		if a.syncFile != nil {
			err = a.syncFile(a.currentFile)
		} else {
			err = a.currentFile.Sync()
		}
	}
	if err != nil {
		// Remove a partial record/member when the filesystem permits it. Retry
		// opens a separate file, never appending behind a corrupt gzip tail.
		rollbackErr := a.currentFile.Truncate(before.Size())
		return errors.Join(err, rollbackErr, a.discardFailedFileLocked())
	}

	a.currentBytes += int64(n)
	a.bytesWritten += int64(n)

	for _, item := range items {
		switch item.recordType {
		case "event":
			a.eventsArchived++
		case "alert":
			a.alertsArchived++
		case "response":
			a.responsesArchived++
		}
	}

	// Rotate on size
	if a.currentBytes >= a.cfg.RotateBytes {
		if err := a.rotateFileLocked(); err != nil {
			return err
		}
	}
	return nil
}

func (a *Archiver) discardFailedFileLocked() error {
	path, noCommittedRecords := a.currentPath, a.currentBytes == 0
	err := a.closeFileLocked()
	if noCommittedRecords && path != "" {
		if removeErr := os.Remove(path); !errors.Is(removeErr, os.ErrNotExist) {
			err = errors.Join(err, removeErr)
		}
	}
	return err
}

// Finish one independent gzip member before syncing/acknowledging its records.
// Standard gzip multistream readers (including archive restore) read all members.
func writeArchiveLine(dst io.Writer, gz *gzip.Writer, line []byte) (int, error) {
	writer := dst
	if gz != nil {
		writer = gz
	}
	n, err := writer.Write(line)
	if err == nil && n != len(line) {
		err = io.ErrShortWrite
	}
	if gz != nil {
		err = errors.Join(err, gz.Close())
	}
	return n, err
}

func (a *Archiver) recordFailureLocked(err error) {
	a.writeFailures++
	a.lastError = err.Error()
}

func (a *Archiver) openFileLocked() error {
	ts := time.Now().UTC().Format("20060102T150405.000000000Z")
	ext := ".ndjson"
	if a.cfg.Compress {
		ext = ".ndjson.gz"
	}
	f, err := os.CreateTemp(a.cfg.Dir, fmt.Sprintf("1sec-archive-%s-*%s", ts, ext))
	if err != nil {
		return err
	}
	path := f.Name()
	filename := filepath.Base(path)
	if err := RestrictPrivatePath(f.Name(), false); err != nil {
		f.Close()
		return err
	}

	a.currentFile = f
	a.currentPath = path
	a.currentBytes = 0
	a.fileOpenedAt = time.Now()

	if a.cfg.Compress {
		a.currentGz, _ = gzip.NewWriterLevel(f, gzip.BestSpeed)
	}

	a.logger.Debug().Str("file", filename).Msg("opened archive file")
	return nil
}

func (a *Archiver) rotateFileLocked() error {
	err := a.closeFileLocked()
	a.filesRotated++
	// Next write will open a new file
	return err
}

func (a *Archiver) closeFile() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.closed, a.running = true, false
	if err := a.closeFileLocked(); err != nil {
		a.recordFailureLocked(err)
	}
}

func (a *Archiver) closeFileLocked() error {
	var err error
	if a.currentGz != nil {
		err = a.currentGz.Close()
		a.currentGz = nil
	}
	if a.currentFile != nil {
		err = errors.Join(err, a.currentFile.Sync(), a.currentFile.Close())
		a.currentFile = nil
	}
	return err
}

// Ready reports subscription startup and the latest archive write outcome.
func (a *Archiver) Ready() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.running && !a.closed && a.lastError == ""
}

// shouldSample returns true if this event should be DROPPED (not archived)
// based on sampling rules. Only events are sampled; alerts and responses are
// always archived.
func (a *Archiver) shouldSample(data []byte) bool {
	if len(a.cfg.SampleRules) == 0 {
		return false
	}

	// Quick parse — only extract type and severity
	var partial struct {
		Type     string `json:"type"`
		Severity string `json:"severity"`
	}
	if err := json.Unmarshal(data, &partial); err != nil {
		return false // can't parse → keep it
	}

	for _, rule := range a.cfg.SampleRules {
		if rule.SampleRate <= 1 {
			continue // rate 1 = keep all
		}
		if rule.EventType != "" && rule.EventType != partial.Type {
			continue
		}
		// Check severity threshold — only sample events at or below max_severity
		maxSev := ParseSeverity(rule.MaxSeverity)
		eventSev := ParseSeverity(partial.Severity)
		if eventSev > maxSev {
			continue // event is above threshold → always keep
		}

		// Increment counter and check if this one should be kept
		a.mu.Lock()
		key := rule.EventType + ":" + rule.MaxSeverity
		a.sampleCounters[key]++
		count := a.sampleCounters[key]
		a.mu.Unlock()

		if count%int64(rule.SampleRate) != 0 {
			return true // drop this one
		}
		return false // keep this one (1 in N)
	}

	return false
}

// Status returns archiver metrics for the API.
func (a *Archiver) Status() map[string]interface{} {
	a.mu.Lock()
	defer a.mu.Unlock()
	return map[string]interface{}{
		"enabled":            a.cfg.Enabled,
		"dir":                a.cfg.Dir,
		"events_archived":    a.eventsArchived,
		"alerts_archived":    a.alertsArchived,
		"responses_archived": a.responsesArchived,
		"write_failures":     a.writeFailures,
		"last_error":         a.lastError,
		"running":            a.running && !a.closed,
		"events_sampled":     a.eventsSampled,
		"files_rotated":      a.filesRotated,
		"files_deleted":      a.filesDeleted,
		"files_stored":       a.filesStored,
		"bytes_stored":       a.bytesStored,
		"keep_days":          a.cfg.KeepDays,
		"keep_mb":            a.cfg.KeepMB,
		"bytes_written":      a.bytesWritten,
		"current_file":       filepath.Base(a.currentPath),
		"current_bytes":      a.currentBytes,
		"compress":           a.cfg.Compress,
	}
}
