package core

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/nats-io/nats.go"
	"github.com/rs/zerolog"
)

const (
	// The broker takes 1 MiB with its headers.
	observerRecordMax     = 1<<20 - 4<<10
	observerBrokerTimeout = time.Second
)

type observerReportLimits struct {
	records int
	bytes   int64
}

func defaultObserverReportLimits() observerReportLimits {
	return observerReportLimits{records: 4096, bytes: 32 << 20}
}

// The on-disk type has no route for SECURITY_EVENTS, Rust matches, or
// commands. These records report completed observations; replay never invokes
// handlers, executes a response, or completes an intake receipt.
type observerReport struct {
	Kind   string          `json:"kind"`
	ID     string          `json:"id"`
	Module string          `json:"module"`
	Suffix string          `json:"suffix"`
	Data   json.RawMessage `json:"data"`
}

func (r observerReport) destination() (stream, subject, id string, err error) {
	if !validRoutingToken(r.Module) || !validRoutingToken(strings.ToLower(r.ID)) || !json.Valid(r.Data) {
		return "", "", "", errors.New("invalid observer record")
	}
	id = "1sec-observer-" + r.Kind + ":" + r.ID
	switch r.Kind {
	case "alert":
		switch r.Suffix {
		case "INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL", "UNKNOWN":
			return alertStreamName, "sec.alerts." + r.Module + "." + r.Suffix, id, nil
		}
	case "response":
		if validRoutingToken(r.Suffix) {
			return "SECURITY_RESPONSES", "sec.responses." + r.Module + "." + r.Suffix, id, nil
		}
	}
	return "", "", "", errors.New("unsupported observer destination")
}

type observerReportSink func(context.Context, observerReport) (duplicate bool, err error)

type observerFile struct {
	path     string
	bytes    int64
	time     time.Time
	unsynced bool
}

type observerReportStats struct {
	pending, pendingBytes, oldestSeconds int64
	durable, recovered, rejected         int64
	confirmed, duplicates, retries       int64
	blocked                              bool
}

// observerOutbox owns one FIFO and one publisher per private data directory.
// Local decisions are made before entering it. Neither admission nor metrics
// wait for broker I/O. Failure to claim the directory cannot start a second
// writer or silently fall back to synchronous publication.
type observerOutbox struct {
	dir     string
	lock    *os.File
	limits  observerReportLimits
	sink    observerReportSink
	logger  zerolog.Logger
	ctx     context.Context
	cancel  context.CancelFunc
	started chan struct{}
	wake    chan struct{}
	done    chan struct{}

	mu          sync.Mutex
	inputClosed bool
	sequence    uint64
	pending     []observerFile
	counts      observerReportStats
}

func newObserverOutbox(dir string, limits observerReportLimits, sink observerReportSink, logger zerolog.Logger) (*observerOutbox, error) {
	if limits.records < 1 || limits.bytes < 1 || sink == nil {
		return nil, errors.New("invalid observation reporting configuration")
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	st, err := os.Lstat(dir)
	if err != nil || !st.IsDir() {
		return nil, errors.New("observation reporting requires a private directory")
	}
	if err := RestrictPrivatePath(dir, true); err != nil {
		return nil, err
	}
	lockPath := filepath.Join(dir, ".owner")
	if st, err := os.Lstat(lockPath); err == nil && !st.Mode().IsRegular() {
		return nil, errors.New("invalid observation reporting owner file")
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	keep := false
	defer func() {
		if !keep {
			_ = f.Close()
		}
	}()
	if err := lockSensorRegistry(f); err != nil {
		return nil, fmt.Errorf("observation reporting owner is already held or cannot be verified: %w", err)
	}
	if err := RestrictPrivatePath(lockPath, false); err != nil {
		return nil, err
	}
	q := &observerOutbox{
		dir: dir, lock: f, limits: limits, sink: sink, logger: logger,
		started: make(chan struct{}), wake: make(chan struct{}, 1), done: make(chan struct{}),
	}
	if err := q.recoverFiles(); err != nil {
		return nil, err
	}
	q.ctx, q.cancel = context.WithCancel(context.Background())
	keep = true
	go q.work()
	return q, nil
}

func (q *observerOutbox) recoverFiles() error {
	d, err := os.Open(q.dir)
	if err != nil {
		return err
	}
	defer d.Close()
	// Limit recovery even when presented with an unexpected directory. At
	// most one atomic write can have left an uncommitted temporary file.
	files, err := d.ReadDir(q.limits.records + 4)
	if err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	if len(files) >= q.limits.records+4 {
		return errors.New("observation reporting exceeds retained record limit")
	}
	sort.Slice(files, func(i, j int) bool { return files[i].Name() < files[j].Name() })
	for _, entry := range files {
		name := entry.Name()
		if name == ".owner" || name == observerBadDir && entry.IsDir() {
			continue
		}
		path := filepath.Join(q.dir, name)
		info, err := entry.Info()
		if err != nil || !info.Mode().IsRegular() {
			return errors.New("unexpected observation reporting file type")
		}
		if strings.HasPrefix(name, ".pending-") {
			if err := os.Remove(path); err != nil {
				return err
			}
			continue
		}
		if len(name) != 25 || !strings.HasSuffix(name, ".json") {
			return errors.New("unrecognized observation reporting file")
		}
		sequence, err := strconv.ParseUint(name[:20], 10, 64)
		size := info.Size()
		if err != nil || sequence <= q.sequence || size <= 0 || size > 1<<20 {
			return errors.New("invalid retained observation reporting record")
		}
		if len(q.pending) >= q.limits.records || size > q.limits.bytes-q.counts.pendingBytes {
			return errors.New("observation reporting exceeds retained capacity")
		}
		q.sequence = sequence
		q.counts.pendingBytes += size
		q.pending = append(q.pending, observerFile{path: path, bytes: size, time: info.ModTime()})
	}
	q.counts.recovered = int64(len(q.pending))
	return syncAuditDirectory(q.dir)
}

func (q *observerOutbox) enable() { close(q.started) }

// published waits until what an earlier run left here is in the stream, or
// until the time is over.
func (q *observerOutbox) published(limit time.Duration) {
	q.mu.Lock()
	last := q.sequence
	q.mu.Unlock()
	// A slow disk needs longer: only a queue that does not get shorter is given up.
	now := time.Now()
	least, stuck, end := -1, now.Add(limit), now.Add(6*limit)
	for ; now.Before(stuck) && now.Before(end); now = time.Now() {
		q.mu.Lock()
		if left := len(q.pending); least < 0 || left < least {
			least, stuck = left, now.Add(limit)
		}
		done := len(q.pending) == 0 || filepath.Base(q.pending[0].path) > fmt.Sprintf("%020d.json", last)
		q.mu.Unlock()
		if done {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	q.logger.Warn().Msg("not every alert of the last run was stored in time; the alert list may be incomplete until the next start")
}

func (q *observerOutbox) signal() {
	select {
	case q.wake <- struct{}{}:
	default:
	}
}

func (q *observerOutbox) offer(r observerReport) error {
	_, _, _, err := r.destination()
	if err != nil || len(r.Data) > observerRecordMax {
		q.reject()
		return errors.New("invalid or oversized observation report")
	}
	wire, err := json.Marshal(r)
	if err != nil || len(wire) > observerRecordMax {
		q.reject()
		return errors.New("invalid or oversized encoded observation report")
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.inputClosed || q.ctx.Err() != nil || q.sequence == ^uint64(0) ||
		len(q.pending) >= q.limits.records || int64(len(wire)) > q.limits.bytes-q.counts.pendingBytes {
		q.counts.rejected++
		return errors.New("observation reporting is closed or at capacity")
	}
	q.sequence++
	path := filepath.Join(q.dir, fmt.Sprintf("%020d.json", q.sequence))
	renamed, err := q.save(path, wire)
	if !renamed {
		q.counts.rejected++
		return err
	}
	q.pending = append(q.pending, observerFile{path: path, bytes: int64(len(wire)), time: time.Now(), unsynced: err != nil})
	q.counts.pendingBytes += int64(len(wire))
	if err == nil {
		q.counts.durable++
	}
	q.signal()
	return err
}

func (q *observerOutbox) reject() {
	q.mu.Lock()
	q.counts.rejected++
	q.mu.Unlock()
}

func (q *observerOutbox) save(path string, wire []byte) (bool, error) {
	f, err := os.CreateTemp(q.dir, ".pending-")
	if err != nil {
		return false, err
	}
	defer os.Remove(f.Name())
	if err = RestrictPrivatePath(f.Name(), false); err == nil {
		_, err = f.Write(wire)
	}
	if err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return false, err
	}
	if err := renameOver(f.Name(), path); err != nil {
		return false, err
	}
	return true, syncAuditDirectory(q.dir)
}

// errObserverRecord marks a record that no later attempt can deliver.
var errObserverRecord = errors.New("unusable observation report")

func readObserverReport(entry observerFile) (observerReport, error) {
	var record observerReport
	f, err := os.Open(entry.path)
	if errors.Is(err, os.ErrNotExist) {
		return record, fmt.Errorf("%w: its file is gone", errObserverRecord)
	}
	if err != nil {
		return record, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, 1<<20+1))
	if err != nil {
		return record, err
	}
	if int64(len(raw)) != entry.bytes || json.Unmarshal(raw, &record) != nil {
		return record, fmt.Errorf("%w: its file is damaged", errObserverRecord)
	}
	if _, _, _, err = record.destination(); err != nil {
		return record, fmt.Errorf("%w: %w", errObserverRecord, err)
	}
	return record, nil
}

// setAside keeps a record that cannot be delivered next to the queue, so the
// ones behind it go on.
func (q *observerOutbox) setAside(entry observerFile, why error) error {
	bad := filepath.Join(q.dir, observerBadDir)
	if err := os.MkdirAll(bad, 0o700); err != nil {
		return err
	}
	if kept, _ := os.ReadDir(bad); len(kept) < 100 {
		if err := os.Rename(entry.path, filepath.Join(bad, filepath.Base(entry.path))); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	q.logger.Error().Err(why).Str("file", filepath.Base(entry.path)).Msg("an alert record could not be delivered to the stream and was set aside")
	q.reject()
	return q.retire(entry)
}

const observerBadDir = "bad"

func (q *observerOutbox) first() (observerFile, bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if len(q.pending) > 0 {
		return q.pending[0], false
	}
	return observerFile{}, q.inputClosed
}

func (q *observerOutbox) syncEntry() {
	q.mu.Lock()
	q.pending[0].unsynced = false
	q.counts.durable++
	q.mu.Unlock()
}

func (q *observerOutbox) retire(entry observerFile) error {
	if err := os.Remove(entry.path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := syncAuditDirectory(q.dir); err != nil {
		return err
	}
	q.mu.Lock()
	q.counts.pendingBytes -= entry.bytes
	q.pending[0] = observerFile{}
	q.pending = q.pending[1:]
	q.counts.blocked = false
	q.mu.Unlock()
	return nil
}

func (q *observerOutbox) work() {
	defer func() {
		// Admission holds mu through its local file commit. An old publisher
		// must not relinquish the directory while an admitted caller writes.
		q.mu.Lock()
		q.inputClosed = true
		_ = q.lock.Close()
		q.mu.Unlock()
		close(q.done)
	}()
	select {
	case <-q.started:
	case <-q.ctx.Done():
		return
	}
	for q.ctx.Err() == nil {
		entry, closed := q.first()
		if closed {
			return
		}
		if entry.path == "" {
			select {
			case <-q.wake:
			case <-q.ctx.Done():
			}
			continue
		}
		if !q.deliver(entry) {
			return
		}
	}
}

// Preserve the known receipt in memory while removing the journal entry. If
// stopping between those operations, stable broker message IDs deduplicate
// the replay for as long as the existing stream still remembers the ID.
func (q *observerOutbox) deliver(entry observerFile) bool {
	backoff := 100 * time.Millisecond
	var record observerReport
	haveRecord, receipt := false, false
	for q.ctx.Err() == nil {
		var err error
		if entry.unsynced {
			err = syncAuditDirectory(q.dir)
			if err == nil {
				q.syncEntry()
				entry.unsynced = false
			}
		}
		if err == nil && !haveRecord {
			record, err = readObserverReport(entry)
			haveRecord = err == nil
		}
		if err == nil && !receipt {
			ctx, cancel := context.WithTimeout(q.ctx, observerBrokerTimeout)
			var duplicate bool
			duplicate, err = q.sink(ctx, record)
			cancel()
			receipt = err == nil
			if receipt {
				q.mu.Lock()
				q.counts.confirmed++
				if duplicate {
					q.counts.duplicates++
				}
				q.mu.Unlock()
			}
		}
		if err == nil && receipt {
			if err = q.retire(entry); err == nil {
				return true
			}
		}
		if errors.Is(err, errObserverRecord) || errors.Is(err, nats.ErrMaxPayload) {
			if q.setAside(entry, err) == nil {
				return true
			}
		}
		q.mu.Lock()
		wasBlocked := q.counts.blocked
		q.counts.blocked = true
		q.counts.retries++
		q.mu.Unlock()
		if !wasBlocked {
			q.logger.Warn().Msg("observer reporting awaiting a storage receipt or local spool recovery")
		}
		timer := time.NewTimer(backoff)
		select {
		case <-q.ctx.Done():
			timer.Stop()
			return false
		case <-timer.C:
			backoff = min(backoff*2, 3*time.Second)
		}
	}
	return false
}

func (q *observerOutbox) drain(ctx context.Context) error {
	q.mu.Lock()
	q.inputClosed = true
	q.mu.Unlock()
	q.signal()
	select {
	case <-q.done:
		return nil
	case <-ctx.Done():
		q.cancel()
		return ctx.Err()
	}
}

func (q *observerOutbox) stats() observerReportStats {
	q.mu.Lock()
	defer q.mu.Unlock()
	s := q.counts
	s.pending = int64(len(q.pending))
	if s.pending != 0 {
		s.oldestSeconds = max(0, int64(time.Since(q.pending[0].time)/time.Second))
	}
	return s
}
