package core

// Opt-in storage for webhook deliveries. A pending delivery is one private file
// that is removed only after the receiver answers 2xx, so a restart or crash
// repeats a delivery instead of losing it. Receivers can drop repeats by the
// X-1SEC-Delivery-ID header.

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
)

const (
	maxSpooledDeliveries = 10000
	maxSpooledBytes      = 1 << 20
	maxReceiptFileBytes  = 4 << 20
	recentReceipts       = 200
	spoolWriters         = 4
	incomingDeliveries   = maxSpooledDeliveries // waiting to be stored
)

// DeliveryReceipt records that the receiver answered 2xx. It proves receipt by
// that endpoint, not that a person saw the alert.
type DeliveryReceipt struct {
	ID          string    `json:"id"`
	Host        string    `json:"host"` // never the URL, which can hold a secret
	Status      int       `json:"http_status"`
	Attempts    int       `json:"attempts"`
	QueuedAt    time.Time `json:"queued_at"`
	DeliveredAt time.Time `json:"delivered_at"`
}

type webhookSpool struct {
	mu      sync.Mutex // guards the counts and the receipts file
	dir     string
	pending int
	dead    int
}

func openWebhookSpool(dir string) (*webhookSpool, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	if err := RestrictPrivatePath(dir, true); err != nil {
		return nil, err
	}
	for _, sub := range []string{"pending", "dead"} {
		if err := os.MkdirAll(filepath.Join(dir, sub), 0o700); err != nil {
			return nil, err
		}
	}
	return &webhookSpool{dir: dir}, nil
}

func (s *webhookSpool) file(kind, id string) string { return filepath.Join(s.dir, kind, id+".json") }

func writeSynced(path string, data []byte) error {
	temp := path + ".tmp"
	f, err := os.OpenFile(temp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err == nil {
		err = RenameOver(temp, path)
	}
	if err != nil {
		_ = os.Remove(temp)
	}
	return err
}

func (s *webhookSpool) add(d *WebhookDelivery) error {
	data, err := json.Marshal(d)
	if err != nil {
		return err
	}
	if len(data) > maxSpooledBytes {
		return errors.New("delivery is too large to store")
	}
	s.mu.Lock()
	if s.pending >= maxSpooledDeliveries {
		s.mu.Unlock()
		return errors.New("too many stored deliveries")
	}
	s.pending++
	s.mu.Unlock()
	// Several deliveries can be flushed at the same time.
	if err := writeSynced(s.file("pending", d.ID), data); err != nil {
		s.mu.Lock()
		s.pending--
		s.mu.Unlock()
		return err
	}
	d.stored = true
	return nil
}

func (s *webhookSpool) removePending(id string) {
	if os.Remove(s.file("pending", id)) == nil {
		s.pending--
	}
}

func (s *webhookSpool) cancel(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.removePending(id)
}

func (s *webhookSpool) delivered(r DeliveryReceipt) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	path := filepath.Join(s.dir, "receipts.jsonl")
	if info, err := os.Stat(path); err == nil && info.Size() > maxReceiptFileBytes {
		if err := os.Rename(path, path+".1"); err != nil {
			return err
		}
	}
	line, err := json.Marshal(r)
	if err != nil {
		return err
	}
	if err := appendSynced(path, append(line, '\n')); err != nil {
		return err // the pending file stays, so the delivery is repeated
	}
	s.removePending(r.ID)
	return nil
}

func (s *webhookSpool) keepDead(entry *DeadLetterEntry) error {
	data, err := json.Marshal(entry)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.dead >= maxSpooledDeliveries {
		// Sending it again at every start would not change the answer.
		s.removePending(entry.Delivery.ID)
		return errors.New("the dead-letter folder is full, so this one is lost at the next restart; remove old files from it")
	}
	if err := writeSynced(s.file("dead", entry.Delivery.ID), data); err != nil {
		return err
	}
	s.dead++
	s.removePending(entry.Delivery.ID)
	return nil
}

func (s *webhookSpool) forgetDead(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if os.Remove(s.file("dead", id)) == nil {
		s.dead--
	}
}

// load returns what an earlier run left. Files that cannot be read are counted
// and left in place for inspection.
func (s *webhookSpool) load() (pending []*WebhookDelivery, dead []*DeadLetterEntry, receipts []DeliveryReceipt, unreadable int, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	read := func(kind string, use func([]byte) bool) error {
		entries, err := os.ReadDir(filepath.Join(s.dir, kind))
		if err != nil {
			return err
		}
		for _, entry := range entries {
			id, ok := strings.CutSuffix(entry.Name(), ".json")
			if !ok || uuid.Validate(id) != nil {
				continue
			}
			info, err := entry.Info()
			if err != nil || !info.Mode().IsRegular() || info.Size() > 2*maxSpooledBytes {
				unreadable++
				continue
			}
			data, err := os.ReadFile(s.file(kind, id))
			if err != nil || !use(data) {
				unreadable++
			}
		}
		return nil
	}
	if err = read("pending", func(data []byte) bool {
		var d WebhookDelivery
		if json.Unmarshal(data, &d) != nil || uuid.Validate(d.ID) != nil || d.URL == "" {
			return false
		}
		d.Attempts, d.Status, d.stored = 0, "pending", true
		pending = append(pending, &d)
		return true
	}); err != nil {
		return
	}
	s.pending = len(pending)
	if err = read("dead", func(data []byte) bool {
		var e DeadLetterEntry
		if json.Unmarshal(data, &e) != nil || uuid.Validate(e.Delivery.ID) != nil {
			return false
		}
		dead = append(dead, &e)
		return true
	}); err != nil {
		return
	}
	s.dead = len(dead)
	slices.SortFunc(pending, func(a, b *WebhookDelivery) int { return a.CreatedAt.Compare(b.CreatedAt) })
	slices.SortFunc(dead, func(a, b *DeadLetterEntry) int { return a.FailedAt.Compare(b.FailedAt) })

	data, readErr := os.ReadFile(filepath.Join(s.dir, "receipts.jsonl"))
	if readErr != nil && !errors.Is(readErr, fs.ErrNotExist) {
		err = readErr
		return
	}
	for line := range bytes.Lines(data) {
		var r DeliveryReceipt
		if json.Unmarshal(line, &r) == nil {
			receipts = append(receipts, r)
		}
	}
	if len(receipts) > recentReceipts {
		receipts = slices.Clone(receipts[len(receipts)-recentReceipts:])
	}
	return
}

func deliveryDir(cfg *Config, name string) string {
	if cfg == nil || cfg.Alerts.DeliveryDir == "" {
		return ""
	}
	return filepath.Join(cfg.Alerts.DeliveryDir, name)
}

func webhookHost(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return u.Host
}

// storeIn keeps deliveries in dir and resumes what an earlier run left there. An
// empty dir keeps them in memory only. With targets, nothing is sent to an
// address that was removed from the configuration since.
func (d *WebhookDispatcher) storeIn(dir string, targets ...string) error {
	if dir == "" {
		return nil
	}
	spool, err := openWebhookSpool(dir)
	if err != nil {
		return fmt.Errorf("open webhook delivery folder: %w", err)
	}
	pending, dead, receipts, unreadable, err := spool.load()
	if err != nil {
		return fmt.Errorf("read webhook delivery folder: %w", err)
	}
	if unreadable > 0 {
		d.logger.Warn().Int("files", unreadable).Msg("stored webhook deliveries could not be read and were left in place")
	}
	if len(dead) > d.maxDL {
		dead = dead[len(dead)-d.maxDL:]
	}
	d.incoming = make(chan *WebhookDelivery, incomingDeliveries)
	d.dlMu.Lock()
	d.spool, d.deadLetter, d.receipts = spool, append(d.deadLetter, dead...), receipts
	d.dlMu.Unlock()
	if len(targets) > 0 {
		pending = slices.DeleteFunc(pending, func(delivery *WebhookDelivery) bool {
			gone := !slices.Contains(targets, delivery.URL)
			if gone {
				d.addDeadLetter(delivery, "the webhook address is no longer configured")
			}
			return gone
		})
	}
	d.waiting = pending
	writers := spoolWriters
	if d.cfg.ordered {
		writers = 1
	}
	d.wg.Add(writers + 1)
	for range writers {
		go d.storeIncoming(spool)
	}
	go d.feed()
	return nil
}

// storeIncoming keeps disk flushes away from the code that raised the alert.
func (d *WebhookDispatcher) storeIncoming(spool *webhookSpool) {
	defer d.wg.Done()
	store := func(delivery *WebhookDelivery) {
		if err := spool.add(delivery); err != nil {
			d.logger.Error().Err(err).Str("id", delivery.ID).Msg("webhook delivery could not be stored; it will not survive a restart")
			d.offer(delivery)
			return
		}
		d.waitMu.Lock()
		d.waiting = append(d.waiting, delivery)
		d.waitMu.Unlock()
		select {
		case d.wake <- struct{}{}:
		default:
		}
	}
	for {
		select {
		case delivery := <-d.incoming:
			store(delivery)
		case <-d.ctx.Done():
			for { // what was accepted before the stop is still stored
				select {
				case delivery := <-d.incoming:
					store(delivery)
				default:
					return
				}
			}
		}
	}
}

// feed moves stored deliveries to the queue, oldest first. The backlog can be
// larger than the queue, so a full queue delays a stored delivery.
func (d *WebhookDispatcher) feed() {
	defer d.wg.Done()
	for {
		d.waitMu.Lock()
		var next *WebhookDelivery
		if len(d.waiting) > 0 {
			next = d.waiting[0]
			d.waiting[0] = nil
			d.waiting = d.waiting[1:]
		}
		d.waitMu.Unlock()
		if next == nil {
			select {
			case <-d.wake:
				continue
			case <-d.ctx.Done():
				return
			}
		}
		select {
		case d.queue <- next:
		case <-d.ctx.Done():
			return
		}
	}
}

func (d *WebhookDispatcher) stored() *webhookSpool {
	d.dlMu.RLock()
	defer d.dlMu.RUnlock()
	return d.spool
}

func (d *WebhookDispatcher) recordReceipt(delivery *WebhookDelivery, status int) {
	r := DeliveryReceipt{ID: delivery.ID, Host: webhookHost(delivery.URL), Status: status, Attempts: delivery.Attempts,
		QueuedAt: delivery.CreatedAt, DeliveredAt: time.Now().UTC()}
	d.dlMu.Lock()
	d.deliveredTotal++
	if len(d.receipts) >= recentReceipts {
		d.receipts = slices.Delete(d.receipts, 0, 1)
	}
	d.receipts = append(d.receipts, r)
	spool := d.spool
	d.dlMu.Unlock()
	if spool != nil {
		if err := spool.delivered(r); err != nil {
			d.logger.Warn().Err(err).Str("id", r.ID).Msg("delivery receipt could not be stored; the delivery will repeat after a restart")
		}
	}
}

// Receipts returns the most recent 2xx answers, newest last.
func (d *WebhookDispatcher) Receipts() []DeliveryReceipt {
	d.dlMu.RLock()
	defer d.dlMu.RUnlock()
	return slices.Clone(d.receipts)
}
