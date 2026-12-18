package aiengine

import (
	"context"
	"crypto/sha256"
	"errors"
	"sync"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

type purposeAdvisoryIngress struct {
	schemas map[string]core.EventSchema
	mu      sync.Mutex
	recent  [3]localAdvisoryFact
}

func newPurposeAdvisoryIngress() *purposeAdvisoryIngress {
	return &purposeAdvisoryIngress{schemas: core.EventSchemaMap()}
}

func (i *purposeAdvisoryIngress) offer(ctx context.Context, signal *core.SecurityEvent,
	triage, deep func(time.Time, []localAdvisoryFact)) {
	if ctx == nil || ctx.Err() != nil || signal == nil || signal.Module == ModuleName || signal.ObservationOnly ||
		signal.Severity < core.SeverityMedium || signal.Severity > core.SeverityCritical {
		return
	}
	schema, ok := i.schemas[signal.Type]
	if !ok {
		return
	}
	now := time.Now()
	fact := localAdvisoryFact{Type: schema.Type, Category: schema.Category, Severity: signal.Severity.String(), queuedAt: now}
	if triage != nil {
		triage(now, []localAdvisoryFact{fact})
	}
	if deep == nil || signal.Severity < core.SeverityHigh {
		return
	}
	// A distinct recent set is a review hint, not a claim of incident
	// correlation. Neither a model result nor free-form data enters the queue.
	related := make([]localAdvisoryFact, 1, len(i.recent))
	related[0] = fact
	i.mu.Lock()
	for _, prior := range i.recent {
		if len(related) == cap(related) {
			break
		}
		age := now.Sub(prior.queuedAt)
		if prior.Type == "" || age < 0 || age > 15*time.Minute {
			continue
		}
		if prior.Type != fact.Type {
			related = append(related, prior)
		}
	}
	// A repeated type refreshes its entry without evicting another fresh
	// type. Keep newest first even if two callers take the lock out of order.
	slot := len(i.recent) - 1
	for j, prior := range i.recent {
		if prior.Type == fact.Type {
			slot = j
			break
		}
	}
	if !i.recent[slot].queuedAt.After(now) {
		for slot > 0 && !i.recent[slot-1].queuedAt.After(now) {
			i.recent[slot] = i.recent[slot-1]
			slot--
		}
		i.recent[slot] = fact
	}
	i.mu.Unlock()
	if len(related) >= 2 {
		deep(now, related)
	}
}

var errAdvisoryCredentialReused = errors.New("credential is not exclusive to its advisory purpose")

// Each worker is given only its own credential. The fence can privately
// compare the already bound managed slots before returning either key; its
// peer lookup never goes to the other provider, tool, worker, or log.
type purposeAdvisoryKey struct {
	source OpenRouterCredentialSource
	shape  func([]byte) bool
}

// No raw key or persistent identifier is retained. Current managed slots
// are compared before the first request, and a process-local digest fence
// also rejects a later attempted reuse through an injected/runtime source.
type purposeAdvisoryCredentialFence struct {
	mu   sync.Mutex
	seen map[[sha256.Size]byte]DirectAdvisoryPurpose
}

func (f *purposeAdvisoryCredentialFence) bind(purpose DirectAdvisoryPurpose, current, peer purposeAdvisoryKey) OpenRouterCredentialSource {
	if current.source == nil || current.shape == nil {
		return nil
	}
	return func(ctx context.Context) ([]byte, error) {
		if ctx == nil || ctx.Err() != nil {
			return nil, context.Canceled
		}
		key, err := current.source(ctx)
		if err != nil || !current.shape(key) {
			return key, err
		}
		id := sha256.Sum256(key)
		if peer.source != nil && peer.shape != nil {
			other, peerErr := peer.source(ctx)
			duplicate := peerErr == nil && peer.shape(other) && sha256.Sum256(other) == id
			clear(other)
			if duplicate {
				clear(key)
				return nil, errAdvisoryCredentialReused
			}
		}
		if err := ctx.Err(); err != nil {
			clear(key)
			return nil, err
		}
		f.mu.Lock()
		prior, exists := f.seen[id]
		collision := exists && prior != purpose
		if !exists {
			if f.seen == nil {
				f.seen = make(map[[sha256.Size]byte]DirectAdvisoryPurpose)
			}
			f.seen[id] = purpose
		}
		f.mu.Unlock()
		if collision {
			clear(key)
			return nil, errAdvisoryCredentialReused
		}
		return key, nil
	}
}
