package cloudposture

import (
	"crypto/sha256"
	"strings"
	"sync"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

// This is receipt accounting only, never a source of alerts or action authority.
// At capacity an untracked scope is unknown; it cannot evict current evidence.
const maxSnapshotScopes = 4096
const scanWindow = 24 * time.Hour

type scanShape struct {
	complete bool
	counts   [3]int64
}

type scanReceipt struct {
	at       time.Time
	shape    scanShape
	conflict bool
}

type scanHistory struct {
	mu        sync.Mutex
	latest    map[[32]byte]scanReceipt
	nextSweep time.Time
}

func (h *scanHistory) reset() {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.latest, h.nextSweep = nil, time.Time{}
}

// Keep only a bounded local fingerprint of separately framed labels. They
// partition reports, not identities or permissions. No raw scope is exported.
func scanKey(e *core.SecurityEvent) ([32]byte, bool) {
	scope, ok := core.AdvisoryScope(e)
	provider, _ := e.Details["provider"].(string)
	region, _ := e.Details["region"].(string)
	id, _ := e.Details["scope_id"].(string)
	if !ok || e.Source == "" || provider == "" || region == "" || id == "" {
		return [32]byte{}, false
	}
	resource, valid := e.Details["resource_type"].(string)
	if _, present := e.Details["resource_type"]; present && !valid {
		return [32]byte{}, false
	}
	lane := "regular"
	if scope.ObservationOnly {
		lane = "observation"
	}
	labels := []string{e.Type, e.Source, e.Module, provider, region, id, resource, scope.Tenant, scope.Sensor, scope.Host, lane}
	// The general report scope includes a bound sensor host, but not the
	// optional host/workload hints carried by supplied records. Keep each
	// declared field separate; never infer equivalence from two aliases.
	// Contradictory or malformed declarations cannot enter this history.
	if _, hasSensorHint := e.Details["sensor_id"]; hasSensorHint {
		return [32]byte{}, false
	}
	host := scope.Host
	for _, key := range [...]string{"host_id", "hostname", "process_host", "syslog_hostname", "workload_id"} {
		var value string
		if raw, present := e.Details[key]; present {
			var ok bool
			if value, ok = raw.(string); !ok || value == "" {
				return [32]byte{}, false
			}
			if key != "workload_id" {
				if host != "" && value != host {
					return [32]byte{}, false
				}
				host = value
			}
		}
		labels = append(labels, value)
	}
	for _, s := range labels {
		if len(s) > 512 || strings.TrimSpace(s) != s || strings.IndexByte(s, 0) >= 0 {
			return [32]byte{}, false
		}
	}
	return sha256.Sum256([]byte(strings.Join(labels, "\x00"))), true
}

func (h *scanHistory) observe(e *core.SecurityEvent, now time.Time) core.InputState {
	state := scanEvidence(e, now)
	if state != core.InputReported && state != core.InputUnavailable {
		return state // invalid or old input cannot replace usable history
	}
	raw, _ := e.Details["observed_at"].(string)
	at, err := time.Parse(time.RFC3339, raw)
	if err != nil || at.After(now) || now.Sub(at) > scanWindow {
		return state // undated partial report remains unavailable
	}
	// A module name or the shared HTTP fallback is not a producer identity.
	// Preserve standalone field quality; these receipts never compare or
	// advance another source's clock.
	if e.Source == "" || e.Source == "external" {
		return state
	}
	key, ok := scanKey(e)
	if !ok {
		// No scope agreement, but do not erase standalone field quality.
		return state
	}
	shape := scanShape{complete: e.Details["scan_complete"] == true}
	if shape.complete {
		for i, field := range [...]string{"resource_count", "critical_count", "high_count"} {
			count, valid := core.InputCount(e, field)
			if !valid {
				return state // an incomplete denominator is not a comparable frame
			}
			shape.counts[i] = count
		}
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.latest == nil {
		h.latest = make(map[[32]byte]scanReceipt)
	}
	if !now.Before(h.nextSweep) {
		for k, prior := range h.latest {
			if now.Sub(prior.at) > scanWindow {
				delete(h.latest, k)
			}
		}
		h.nextSweep = now.Add(time.Minute)
	}
	if prior, found := h.latest[key]; found {
		if at.Before(prior.at) {
			return core.InputStale
		}
		if at.Equal(prior.at) {
			if prior.conflict || prior.shape != shape {
				prior.conflict = true // replay cannot resolve a same-time disagreement
				h.latest[key] = prior
				return core.InputInconsistent
			}
			return state // duplicate is still one receipt, not an additional scope
		}
	} else if len(h.latest) >= maxSnapshotScopes {
		return core.InputUnavailable
	}
	h.latest[key] = scanReceipt{at: at.UTC(), shape: shape}
	return state
}
