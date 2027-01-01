package core

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/url"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"github.com/rs/zerolog"
)

// ---------------------------------------------------------------------------
// webhook_retry.go — reliable webhook delivery with exponential backoff,
// dead letter buffer, and circuit breaker.
//
// SOC teams depend on webhook notifications reaching PagerDuty/Slack/etc.
// A transient 503 from Slack shouldn't silently drop a CRITICAL alert.
//
// Design:
//   - Async delivery queue with configurable concurrency
//   - Exponential backoff: 1s → 2s → 4s → 8s → 16s (max 5 retries)
//   - Dead letter buffer for permanently failed deliveries (queryable via API)
//   - Circuit breaker: if a URL fails 5 times in a row, pause for 60s
//   - All zero-dependency, pure Go
// ---------------------------------------------------------------------------

// WebhookDelivery represents a single webhook delivery attempt.
type WebhookDelivery struct {
	ID        string                 `json:"id"`
	URL       string                 `json:"url"`
	Payload   map[string]interface{} `json:"payload"`
	Headers   map[string]string      `json:"headers,omitempty"`
	CreatedAt time.Time              `json:"created_at"`
	Attempts  int                    `json:"attempts"`
	LastError string                 `json:"last_error,omitempty"`
	Status    string                 `json:"status"` // "pending", "delivered", "dead_letter"
	heldSince time.Time
	stored    bool // a file on disk repeats this delivery after a restart
	hopeless  bool // the last answer means that waiting will not help
}

// DeadLetterEntry is a failed delivery preserved for inspection.
type DeadLetterEntry struct {
	Delivery  WebhookDelivery `json:"delivery"`
	FailedAt  time.Time       `json:"failed_at"`
	LastError string          `json:"last_error"`
}

// WebhookRetryConfig controls retry behavior.
type WebhookRetryConfig struct {
	client *http.Client
	// send replaces the HTTP POST, for alert outputs. It returns a status that
	// is read like an HTTP status.
	send           func(context.Context, *WebhookDelivery) (int, error)
	ordered        bool          // one after the other, as far as the receiver answers
	MaxRetries     int           `yaml:"max_retries" json:"max_retries"`
	InitialBackoff time.Duration `yaml:"initial_backoff" json:"initial_backoff"`
	MaxBackoff     time.Duration `yaml:"max_backoff" json:"max_backoff"`
	QueueSize      int           `yaml:"queue_size" json:"queue_size"`
	Workers        int           `yaml:"workers" json:"workers"`
	CircuitBreaker int           `yaml:"circuit_breaker_threshold" json:"circuit_breaker_threshold"`
	CircuitPause   time.Duration `yaml:"circuit_pause" json:"circuit_pause"`
	// MaxHold bounds how long a delivery waits for an endpoint to come back.
	MaxHold time.Duration `yaml:"max_hold" json:"max_hold"`
}

// DefaultWebhookRetryConfig returns sane defaults.
func DefaultWebhookRetryConfig() WebhookRetryConfig {
	return WebhookRetryConfig{
		MaxRetries:     5,
		InitialBackoff: 1 * time.Second,
		MaxBackoff:     30 * time.Second,
		QueueSize:      1000,
		Workers:        4,
		CircuitBreaker: 5,
		CircuitPause:   60 * time.Second,
		MaxHold:        time.Hour,
	}
}

// WebhookDispatcher manages reliable webhook delivery.
type WebhookDispatcher struct {
	logger     zerolog.Logger
	cfg        WebhookRetryConfig
	queue      chan *WebhookDelivery
	deadLetter []*DeadLetterEntry
	dlMu       sync.RWMutex
	maxDL      int

	// Circuit breaker state per URL
	cbMu       sync.Mutex
	cbFailures map[string]int
	cbOpenedAt map[string]time.Time

	// Deliveries waiting for an open circuit to close.
	heldMu sync.Mutex
	held   map[*WebhookDelivery]*time.Timer

	// Guarded by dlMu.
	spool          *webhookSpool
	receipts       []DeliveryReceipt
	deliveredTotal uint64

	// Used only with a spool.
	incoming chan *WebhookDelivery
	wake     chan struct{}
	waitMu   sync.Mutex
	waiting  []*WebhookDelivery

	// For the counts of alert outputs.
	inflight        atomic.Int64
	failed, dropped atomic.Uint64
	lastError       atomic.Value // string
	failing         atomic.Bool  // the newest attempt failed

	// Held for reading while a delivery is accepted, so Stop misses none.
	closeMu sync.RWMutex
	closed  bool

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup
}

// NewWebhookDispatcher creates a dispatcher with background workers.
func NewWebhookDispatcher(logger zerolog.Logger, cfg WebhookRetryConfig) *WebhookDispatcher {
	ctx, cancel := context.WithCancel(context.Background())
	d := &WebhookDispatcher{
		logger:     logger.With().Str("component", "webhook_dispatcher").Logger(),
		cfg:        cfg,
		queue:      make(chan *WebhookDelivery, cfg.QueueSize),
		deadLetter: make([]*DeadLetterEntry, 0, 100),
		maxDL:      500,
		cbFailures: make(map[string]int),
		cbOpenedAt: make(map[string]time.Time),
		held:       make(map[*WebhookDelivery]*time.Timer),
		wake:       make(chan struct{}, 1),
		ctx:        ctx,
		cancel:     cancel,
	}

	workers := cfg.Workers
	if workers <= 0 {
		workers = 4
	}
	for i := 0; i < workers; i++ {
		d.wg.Add(1)
		go d.worker(i)
	}

	d.logger.Info().Int("workers", workers).Int("queue_size", cfg.QueueSize).Msg("webhook dispatcher started")
	return d
}

// Enqueue adds a webhook delivery to the async queue.
// Returns immediately. Delivery happens in background with retries.
func (d *WebhookDispatcher) Enqueue(url string, payload map[string]interface{}, headers map[string]string) string {
	delivery := &WebhookDelivery{
		ID:        uuid.New().String(),
		URL:       url,
		Payload:   payload,
		Headers:   headers,
		CreatedAt: time.Now().UTC(),
		Status:    "pending",
	}
	d.closeMu.RLock()
	defer d.closeMu.RUnlock()
	if d.closed { // an alert raised while the engine shuts down
		d.keepForLater(delivery)
		return delivery.ID
	}
	if d.stored() != nil {
		select {
		case d.incoming <- delivery:
			return delivery.ID
		default: // the disk is far behind; more could not be stored anyway
		}
	}
	d.offer(delivery)
	return delivery.ID
}

// keepForLater stores a delivery that no worker will send any more.
func (d *WebhookDispatcher) keepForLater(delivery *WebhookDelivery) {
	if delivery.stored {
		return
	}
	if spool := d.stored(); spool != nil {
		if err := spool.add(delivery); err == nil {
			return
		}
	}
	d.addDeadLetter(delivery, "stopped before the delivery could be sent")
}

// offer queues a delivery that is not on disk.
func (d *WebhookDispatcher) offer(delivery *WebhookDelivery) {
	select {
	case d.queue <- delivery:
		d.logger.Debug().Str("id", delivery.ID).Msg("webhook enqueued")
	default:
		if d.cfg.send != nil {
			// No disk write and no line per alert in the path that raised it.
			if n := d.dropped.Add(1); n == 1 || n%1000 == 0 {
				d.logger.Warn().Uint64("dropped", n).Msg("alert output queue full; alerts are dropped")
			}
			return
		}
		d.logger.Warn().Str("id", delivery.ID).Msg("webhook queue full; delivery moved to the dead letters")
		d.addDeadLetter(delivery, "queue full")
	}
}

// GetDeadLetters returns failed deliveries for inspection.
func (d *WebhookDispatcher) GetDeadLetters(limit int) []*DeadLetterEntry {
	d.dlMu.RLock()
	defer d.dlMu.RUnlock()

	if limit <= 0 || limit > len(d.deadLetter) {
		limit = len(d.deadLetter)
	}
	result := make([]*DeadLetterEntry, 0, limit)
	start := len(d.deadLetter) - limit
	if start < 0 {
		start = 0
	}
	for i := start; i < len(d.deadLetter); i++ {
		snapshot := *d.deadLetter[i]
		result = append(result, &snapshot)
	}
	return result
}

// RetryDeadLetter re-enqueues a dead letter entry by ID.
func (d *WebhookDispatcher) RetryDeadLetter(id string) bool {
	d.closeMu.RLock()
	defer d.closeMu.RUnlock()
	if d.closed {
		return false
	}
	d.dlMu.Lock()
	defer d.dlMu.Unlock()

	for i, dl := range d.deadLetter {
		if dl.Delivery.ID == id {
			dl.Delivery.Attempts = 0
			dl.Delivery.Status = "pending"
			dl.Delivery.LastError = ""
			dl.Delivery.heldSince = time.Time{}
			dl.Delivery.CreatedAt = time.Now().UTC() // a new start for the age limit
			// Store before queueing: a worker can finish the delivery at once.
			stored := d.spool != nil
			if stored {
				if err := d.spool.add(&dl.Delivery); err != nil {
					d.logger.Warn().Err(err).Str("id", id).Msg("dead letter was not retried because it could not be stored")
					return false
				}
			}
			select {
			case d.queue <- &dl.Delivery:
				d.deadLetter = append(d.deadLetter[:i], d.deadLetter[i+1:]...)
				if stored {
					d.spool.forgetDead(id)
				}
				return true
			default:
				if stored {
					dl.Delivery.stored = false
					d.spool.cancel(id)
				}
				return false
			}
		}
	}
	return false
}

// Stats returns dispatcher statistics.
func (d *WebhookDispatcher) Stats() map[string]interface{} {
	d.dlMu.RLock()
	dlCount := len(d.deadLetter)
	delivered, stored := d.deliveredTotal, d.spool != nil
	d.dlMu.RUnlock()

	d.cbMu.Lock()
	openCircuits := 0
	for url, openedAt := range d.cbOpenedAt {
		if time.Since(openedAt) < d.cfg.CircuitPause {
			openCircuits++
		} else {
			delete(d.cbOpenedAt, url)
			delete(d.cbFailures, url)
		}
	}
	d.cbMu.Unlock()

	d.waitMu.Lock()
	waiting := len(d.waiting) + len(d.incoming)
	d.waitMu.Unlock()

	return map[string]interface{}{
		"waiting":        waiting, // accepted, not yet in the queue
		"queue_depth":    len(d.queue),
		"queue_capacity": d.cfg.QueueSize,
		"dead_letters":   dlCount,
		"delivered":      delivered, // answered 2xx since start
		"stored":         stored,    // pending deliveries survive a restart
		"open_circuits":  openCircuits,
		"held":           d.heldCount(),
		"workers":        d.cfg.Workers,
		"max_retries":    d.cfg.MaxRetries,
	}
}

// Stop gracefully shuts down the dispatcher, draining the queue.
func (d *WebhookDispatcher) Stop() {
	d.closeMu.Lock()
	d.closed = true
	d.closeMu.Unlock()
	d.cancel()
	d.wg.Wait()
	d.heldMu.Lock()
	for delivery, timer := range d.held {
		timer.Stop()
		d.keepForLater(delivery)
	}
	clear(d.held)
	d.heldMu.Unlock()
	for left := true; left; {
		select {
		case delivery := <-d.queue:
			d.keepForLater(delivery)
		default:
			left = false
		}
	}
	d.logger.Info().Int("dead_letters", len(d.deadLetter)).Msg("webhook dispatcher stopped")
}

func (d *WebhookDispatcher) worker(id int) {
	defer d.wg.Done()
	client := newWebhookHTTPClient()
	if d.cfg.client != nil {
		client = d.cfg.client
	}

	for {
		select {
		case <-d.ctx.Done():
			return
		case delivery, ok := <-d.queue:
			if !ok {
				return
			}
			d.inflight.Add(1)
			d.deliver(client, delivery)
			d.inflight.Add(-1)
		}
	}
}

func (d *WebhookDispatcher) deliver(client *http.Client, delivery *WebhookDelivery) {
	for attempt := delivery.Attempts; attempt <= d.cfg.MaxRetries; attempt++ {
		if d.ctx.Err() != nil && delivery.stored {
			return // resumes at the next start
		}
		// An unreachable endpoint delays the delivery; it does not discard it.
		if d.isCircuitOpen(delivery.URL) {
			d.hold(delivery)
			return
		}
		delivery.Attempts = attempt + 1

		var status int
		var err error
		if d.cfg.send != nil {
			status, err = d.cfg.send(d.ctx, delivery)
		} else {
			data, marshalErr := json.Marshal(delivery.Payload)
			if marshalErr != nil {
				delivery.LastError = fmt.Sprintf("marshal error: %v", marshalErr)
				d.addDeadLetter(delivery, delivery.LastError)
				return
			}

			req, reqErr := http.NewRequestWithContext(d.ctx, "POST", delivery.URL, bytes.NewReader(data))
			if reqErr != nil {
				delivery.LastError = fmt.Sprintf("request creation error: %v", reqErr)
				d.addDeadLetter(delivery, delivery.LastError)
				return
			}
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("User-Agent", "1sec-webhook-dispatcher/1.0")
			req.Header.Set("X-1SEC-Delivery-ID", delivery.ID)
			req.Header.Set("X-1SEC-Attempt", fmt.Sprintf("%d", delivery.Attempts))
			for k, v := range delivery.Headers {
				req.Header.Set(k, v)
			}

			var resp *http.Response
			if resp, err = client.Do(req); err == nil {
				status = resp.StatusCode
				resp.Body.Close()
			}
		}
		if err != nil {
			if d.ctx.Err() != nil && delivery.stored {
				return
			}
			var withURL *url.Error // chat services put the secret in the path
			if errors.As(err, &withURL) {
				err = withURL.Err
			}
			delivery.LastError = fmt.Sprintf("request failed: %v", err)
			d.lastError.Store(delivery.LastError)
			d.failing.Store(true)
			delivery.hopeless = errors.Is(err, errWebhookTarget) || d.cfg.send == nil && !webURL(delivery.URL)
			if delivery.hopeless { // say so at once instead of after days of retries
				d.addDeadLetter(delivery, delivery.LastError)
				return
			}
			d.recordFailure(delivery.URL)
			if attempt < d.cfg.MaxRetries {
				d.backoff(attempt)
				continue
			}
			d.giveUp(delivery)
			return
		}

		if status >= 200 && status < 300 {
			delivery.Status = "delivered"
			d.recordReceipt(delivery, status)
			d.recordSuccess(delivery.URL)
			d.logger.Debug().
				Str("id", delivery.ID).
				Str("host", webhookHost(delivery.URL)).
				Int("attempts", delivery.Attempts).
				Int("status", status).
				Msg("webhook delivered")
			return
		}

		// Retry on 5xx and 429, dead-letter on 4xx (except 429)
		if status >= 400 && status < 500 && status != 429 {
			delivery.LastError = fmt.Sprintf("client error: HTTP %d", status)
			d.lastError.Store(delivery.LastError)
			d.failing.Store(true)
			d.addDeadLetter(delivery, delivery.LastError)
			return
		}

		delivery.LastError = fmt.Sprintf("server error: HTTP %d", status)
		d.lastError.Store(delivery.LastError)
		d.failing.Store(true)
		delivery.hopeless = status < 400 // redirects are never followed
		d.recordFailure(delivery.URL)
		if attempt < d.cfg.MaxRetries {
			d.backoff(attempt)
		}
	}

	d.giveUp(delivery)
}

func webURL(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && (u.Scheme == "https" || u.Scheme == "http") && u.Host != ""
}

const tooManyWaiting = "too many deliveries waiting for unavailable endpoints"

// counts reports what happened to the deliveries of an alert output since start.
func (d *WebhookDispatcher) counts() (sent uint64, waiting int, failed, dropped uint64, lastError string) {
	d.dlMu.RLock()
	sent = d.deliveredTotal
	d.dlMu.RUnlock()
	d.waitMu.Lock()
	waiting = len(d.waiting) + len(d.incoming)
	d.waitMu.Unlock()
	waiting += len(d.queue) + d.heldCount() + int(d.inflight.Load())
	lastError, _ = d.lastError.Load().(string)
	return sent, waiting, d.failed.Load(), d.dropped.Load(), lastError
}

// A receiver that stays away this long is not coming back.
const maxDeliveryAge = 7 * 24 * time.Hour

// giveUp ends a round of retries. A stored delivery starts another round later,
// unless waiting cannot help.
func (d *WebhookDispatcher) giveUp(delivery *WebhookDelivery) {
	if delivery.stored && !delivery.hopeless && time.Since(delivery.CreatedAt) < maxDeliveryAge {
		delivery.Attempts = 0
		d.hold(delivery)
		return
	}
	d.addDeadLetter(delivery, delivery.LastError)
}

func (d *WebhookDispatcher) heldCount() int {
	d.heldMu.Lock()
	defer d.heldMu.Unlock()
	return len(d.held)
}

// hold parks a delivery until the circuit can close, without using a worker.
func (d *WebhookDispatcher) hold(delivery *WebhookDelivery) {
	if delivery.heldSince.IsZero() {
		delivery.heldSince = time.Now()
	}
	if !delivery.stored && d.cfg.MaxHold > 0 && time.Since(delivery.heldSince) >= d.cfg.MaxHold {
		d.addDeadLetter(delivery, "endpoint stayed unavailable")
		return
	}
	d.cbMu.Lock()
	wait := d.cfg.CircuitPause
	if openedAt, open := d.cbOpenedAt[delivery.URL]; open {
		wait -= time.Since(openedAt)
	}
	d.cbMu.Unlock()

	d.heldMu.Lock()
	defer d.heldMu.Unlock()
	if !delivery.stored && len(d.held) >= max(d.cfg.QueueSize, 1) {
		n := d.dropped.Add(1)
		d.keepDeadLetter(delivery, tooManyWaiting, d.cfg.send == nil || n == 1 || n%1000 == 0)
		return
	}
	d.held[delivery] = time.AfterFunc(max(wait, time.Millisecond), func() { d.release(delivery) })
}

func (d *WebhookDispatcher) release(delivery *WebhookDelivery) {
	d.heldMu.Lock()
	defer d.heldMu.Unlock()
	if _, ok := d.held[delivery]; !ok || d.ctx.Err() != nil {
		return
	}
	select {
	case d.queue <- delivery:
		delete(d.held, delivery)
	default:
		d.held[delivery] = time.AfterFunc(time.Second, func() { d.release(delivery) })
	}
}

func (d *WebhookDispatcher) backoff(attempt int) {
	delay := time.Duration(float64(d.cfg.InitialBackoff) * math.Pow(2, float64(attempt)))
	if delay > d.cfg.MaxBackoff {
		delay = d.cfg.MaxBackoff
	}
	select {
	case <-time.After(delay):
	case <-d.ctx.Done():
	}
}

func (d *WebhookDispatcher) addDeadLetter(delivery *WebhookDelivery, reason string) {
	d.keepDeadLetter(delivery, reason, true)
}

func (d *WebhookDispatcher) keepDeadLetter(delivery *WebhookDelivery, reason string, tell bool) {
	if reason != tooManyWaiting && reason != "queue full" {
		d.failed.Add(1)
	}
	delivery.Status = "dead_letter"
	entry := &DeadLetterEntry{
		Delivery:  *delivery,
		FailedAt:  time.Now().UTC(),
		LastError: reason,
	}
	d.dlMu.Lock()
	if len(d.deadLetter) >= d.maxDL { // older ones stay on disk when a folder is set
		d.deadLetter = d.deadLetter[d.maxDL/10:]
	}
	d.deadLetter = append(d.deadLetter, entry)
	spool := d.spool
	d.dlMu.Unlock()
	if spool != nil {
		if err := spool.keepDead(entry); err != nil {
			d.logger.Warn().Err(err).Str("id", delivery.ID).Msg("dead letter could not be stored")
		}
	}
	if !tell {
		return
	}
	d.logger.Warn().
		Str("id", delivery.ID).
		Str("host", webhookHost(delivery.URL)).
		Int("attempts", delivery.Attempts).
		Str("error", reason).
		Msg("webhook moved to dead letter")
}

func (d *WebhookDispatcher) isCircuitOpen(url string) bool {
	d.cbMu.Lock()
	defer d.cbMu.Unlock()
	if openedAt, ok := d.cbOpenedAt[url]; ok {
		if time.Since(openedAt) < d.cfg.CircuitPause {
			return true
		}
		// Circuit half-open — allow retry
		delete(d.cbOpenedAt, url)
		d.cbFailures[url] = 0
	}
	return false
}

func (d *WebhookDispatcher) recordFailure(url string) {
	d.cbMu.Lock()
	defer d.cbMu.Unlock()
	d.cbFailures[url]++
	if d.cbFailures[url] >= d.cfg.CircuitBreaker {
		d.cbOpenedAt[url] = time.Now()
		d.logger.Warn().Str("host", webhookHost(url)).Int("failures", d.cbFailures[url]).Msg("circuit breaker opened for webhook URL")
	}
}

func (d *WebhookDispatcher) recordSuccess(url string) {
	d.cbMu.Lock()
	defer d.cbMu.Unlock()
	d.failing.Store(false)
	d.cbFailures[url] = 0
	delete(d.cbOpenedAt, url)
}
