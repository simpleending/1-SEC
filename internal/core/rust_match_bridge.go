package core

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/rs/zerolog"
)

// ---------------------------------------------------------------------------
// Rust Match Result types — mirrors the Rust MatchResult/PatternMatch structs
// published to sec.matches.> by the Rust sidecar engine.
// ---------------------------------------------------------------------------

// RustMatchResult is the Go representation of the Rust engine's MatchResult.
type RustMatchResult struct {
	SensorEvent      json.RawMessage    `json:"sensor_event,omitempty"`
	Context          map[string]string  `json:"context,omitempty"`
	EventID          string             `json:"event_id"`
	Timestamp        time.Time          `json:"timestamp"`
	Matches          []RustPatternMatch `json:"matches"`
	AggregateScore   float64            `json:"aggregate_score"`
	HighestSeverity  string             `json:"highest_severity"`
	ProcessingTimeUs uint64             `json:"processing_time_us"`
}

// RustPatternMatch is a single pattern match from the Rust engine.
type RustPatternMatch struct {
	PatternName string `json:"pattern_name"`
	Category    string `json:"category"`
	Severity    string `json:"severity"`
	MatchedText string `json:"matched_text"`
	Field       string `json:"field"`
	Offset      int    `json:"offset"`
}

// ---------------------------------------------------------------------------
// RustMatchBridge — converts Rust match results into alerts for enforcement.
//
// Design decisions informed by best practices:
// - Deduplication: tracks recently seen event IDs to avoid double-enforcement
//   when both Go and Rust detect the same threat on the same event.
// - Enrichment: carries pattern match details into alert metadata so the
//   ResponseEngine has full context for enforcement decisions.
// - Severity mapping: maps Rust severity strings to Go Severity iota values.
// ---------------------------------------------------------------------------

const (
	rustBindingCheckInterval = time.Second
	rustBindingCheckTimeout  = 400 * time.Millisecond
	rustBindingFreshness     = 3 * time.Second
)

// RustMatchBridge subscribes to Rust sidecar match results and converts them
// into alerts that feed the enforcement pipeline.
type RustMatchBridge struct {
	logger   zerolog.Logger
	pipeline *AlertPipeline
	bus      *EventBus

	// Deduplication: track event IDs we've already generated alerts for
	// from duplicate sidecar deliveries.
	seen         map[string]time.Time
	seenMu       sync.Mutex
	ctx          context.Context
	started      bool
	lastVerified time.Time
	status       RustMatchBridgeStatus
}

// RustMatchBridgeStatus describes the Go receiver and durable alert handoff,
// not whether the sidecar has scanned every input.
type RustMatchBridgeStatus struct {
	State                 string    `json:"state"`
	Persisted             uint64    `json:"persisted"`
	Retries               uint64    `json:"retries"`
	Duplicates            uint64    `json:"duplicates"`
	RecoveredObservations uint64    `json:"recovered_observations"`
	Rejected              uint64    `json:"rejected"`
	LastPersisted         time.Time `json:"last_persisted,omitzero"`
	LastProjectionRetry   time.Time `json:"last_projection_retry,omitzero"`
	LastBindingVerified   time.Time `json:"last_binding_verified,omitzero"`
	AttachFailures        uint64    `json:"attach_failures"`
	AlertStoreUnavailable bool      `json:"alert_store_unavailable"`
}

// NewRustMatchBridge creates a new bridge between Rust match results and the
// Go alert/enforcement pipeline.
func NewRustMatchBridge(logger zerolog.Logger, pipeline *AlertPipeline, bus *EventBus) *RustMatchBridge {
	return &RustMatchBridge{
		logger:   logger.With().Str("component", "rust_match_bridge").Logger(),
		pipeline: pipeline,
		bus:      bus,
		seen:     make(map[string]time.Time),
		ctx:      context.Background(),
		status:   RustMatchBridgeStatus{State: "not_started"},
	}
}

// Start subscribes to sec.matches.> and begins converting Rust match results
// into alerts. Call after the EventBus is ready.
func (b *RustMatchBridge) Start(ctx context.Context) error {
	b.seenMu.Lock()
	if b.started {
		b.seenMu.Unlock()
		return nil
	}
	b.started = true
	b.ctx = ctx
	b.seenMu.Unlock()
	go b.cleanupLoop(ctx)

	if err := b.tryAttach(ctx); err != nil {
		go b.retryAttachment(ctx)
		return err
	}
	return nil
}

func (b *RustMatchBridge) tryAttach(ctx context.Context) error {
	attempt, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	err := b.bus.SubscribeToRustMatches(attempt, b.handleStoredMatch)
	b.seenMu.Lock()
	defer b.seenMu.Unlock()
	if err != nil {
		b.status.State = "unavailable"
		b.status.AttachFailures++
		return fmt.Errorf("subscribing to rust match results: %w", err)
	}
	b.status.State = "verification_pending"
	b.logger.Info().Msg("Rust match receiver bound; verifying broker attachment")
	go b.observeBinding(ctx)
	return nil
}

// NATS manages reconnects for an attached subscription. Retry only an initial
// failed attachment, without competing workers or replaying old stream history.
func (b *RustMatchBridge) retryAttachment(ctx context.Context) {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if err := b.tryAttach(ctx); err == nil {
				return
			}
		}
	}
}

// One bounded local probe runs at a time. API callers read its cached result;
// they never trigger broker I/O, modify a consumer or replay stored records.
func (b *RustMatchBridge) observeBinding(ctx context.Context) {
	ticker := time.NewTicker(rustBindingCheckInterval)
	defer ticker.Stop()
	for ctx.Err() == nil {
		probe, cancel := context.WithTimeout(ctx, rustBindingCheckTimeout)
		verified := b.bus.verifyRustMatchBinding(probe)
		cancel()
		b.seenMu.Lock()
		if verified {
			b.lastVerified = time.Now()
			b.status.LastBindingVerified = b.lastVerified.UTC()
			b.status.State = "attached"
		} else {
			b.status.State = "attachment_unverified"
		}
		b.seenMu.Unlock()
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (b *RustMatchBridge) Status() RustMatchBridgeStatus {
	b.seenMu.Lock()
	defer b.seenMu.Unlock()
	status := b.status
	if b.ctx.Err() != nil {
		status.State = "stopped"
	} else if status.State == "attached" && time.Since(b.lastVerified) > rustBindingFreshness {
		status.State = "attachment_unverified"
	}
	return status
}

// handleMatchResult keeps direct in-process fixtures independent of a broker
// delivery. Runtime callbacks always supply the stored match stream sequence.
func (b *RustMatchBridge) handleMatchResult(data []byte) {
	_ = b.handleStoredMatch(data, 0)
}

func (b *RustMatchBridge) handleStoredMatch(data []byte, receipt uint64) deliveryDisposition {
	var result RustMatchResult
	if err := json.Unmarshal(data, &result); err != nil || strings.TrimSpace(result.EventID) == "" {
		b.seenMu.Lock()
		b.status.Rejected++
		b.seenMu.Unlock()
		b.logger.Warn().Msg("invalid stored Rust match")
		return deliveryTerm
	}
	if len(result.Matches) == 0 {
		return deliveryAck
	}
	id := uuid.NewSHA1(uuid.NameSpaceOID, []byte(fmt.Sprintf("1sec/rust-match/%d/%s", receipt, result.EventID))).String()
	b.seenMu.Lock()
	_, already := b.seen[id]
	ctx := b.ctx
	if already {
		b.status.Duplicates++
		b.seenMu.Unlock()
		return deliveryAck
	}
	b.seenMu.Unlock()
	var sensorEvent *SecurityEvent
	invalidSensor := false
	if len(result.SensorEvent) > 0 || strings.HasPrefix(result.EventID, "sensor-") {
		var err error
		wire := result.SensorEvent
		if len(wire) > 0 && wire[0] == '"' {
			var exact string
			if json.Unmarshal(wire, &exact) == nil {
				wire = []byte(exact)
			}
		}
		sensorEvent, err = UnmarshalSecurityEvent(wire)
		if err != nil || sensorEvent.ID != result.EventID || b.bus == nil || b.bus.sensors == nil || !b.bus.sensors.VerifyEvent(sensorEvent) {
			invalidSensor = true
		} else {
			// The signed event, not a result's free-form context, owns targets.
			result.Context = map[string]string{"source_ip": sensorEvent.SourceIP}
			for _, key := range []string{"user_id", "account_id", "session_id"} {
				if value, ok := sensorEvent.Details[key].(string); ok {
					result.Context[key] = value
				}
			}
		}
	}

	// Map Rust severity string to Go Severity
	severity := mapRustSeverity(result.HighestSeverity)

	// Build a descriptive title from the match categories
	categories := uniqueCategories(result.Matches)
	title := fmt.Sprintf("Rust engine detected: %s", strings.Join(categories, ", "))

	// Build description with pattern details
	var desc strings.Builder
	desc.WriteString(fmt.Sprintf("Rust sidecar matched %d pattern(s) on event %s (score: %.2f, %dμs).\n",
		len(result.Matches), result.EventID, result.AggregateScore, result.ProcessingTimeUs))
	for i, m := range result.Matches {
		if i >= 5 {
			desc.WriteString(fmt.Sprintf("... and %d more\n", len(result.Matches)-5))
			break
		}
		desc.WriteString(fmt.Sprintf("  - [%s] %s in field %q\n", m.Severity, m.PatternName, m.Field))
	}

	// Older sidecars do not carry the unsigned input's observation-only status.
	// A result without independently verified sensor evidence stays investigative.
	alert := &Alert{
		ObservationOnly: invalidSensor || sensorEvent == nil,
		ID:              id,
		Timestamp:       result.Timestamp,
		Module:          inferModule(result.Matches),
		Type:            "rust_pattern_match",
		Severity:        severity,
		Status:          AlertStatusOpen,
		Title:           title,
		Description:     desc.String(),
		EventIDs:        []string{result.EventID},
		Metadata: map[string]interface{}{
			"source":          "rust_sidecar",
			"aggregate_score": result.AggregateScore,
			"match_count":     len(result.Matches),
			"categories":      categories,
			"processing_us":   result.ProcessingTimeUs,
			"pattern_matches": result.Matches,
		},
	}
	if !invalidSensor && sensorEvent != nil {
		alert.Sensor, alert.sensorAuthority = sensorEvent.Sensor, sensorEvent.sensorAuthority
		alert.ObservationOnly = sensorEvent.ObservationOnly || FromAuditLog(sensorEvent)
	}

	if ip := net.ParseIP(result.Context["source_ip"]); ip != nil {
		alert.Metadata["source_ip"] = ip.String()
	}
	for _, key := range []string{"user_id", "account_id", "session_id"} {
		if value := result.Context[key]; value != "" && len(value) <= 256 {
			alert.Metadata[key] = value
		}
	}
	var replay *Alert
	alert.ExceptedBy = b.pipeline.exceptions.fitting(alert) // stored before the pipeline sees it
	if b.bus != nil {
		var err error
		replay, err = b.bus.publishRustAlert(ctx, alert)
		if err != nil {
			b.seenMu.Lock()
			b.status.Retries++
			b.status.LastProjectionRetry = time.Now().UTC()
			b.status.AlertStoreUnavailable = true
			b.seenMu.Unlock()
			b.logger.Warn().Err(err).Msg("Rust alert receipt not confirmed; retaining match for retry")
			return deliveryRetry
		}
		alert.alertStreamStored = true
	}

	// A broker receipt proves the durable projection; seen is specifically
	// the local admission claim, so a duplicate storage ack alone must not
	// cause a missing view or rerun actions.
	b.seenMu.Lock()
	if b.bus != nil {
		b.status.AlertStoreUnavailable = false
	}
	if _, duplicate := b.seen[id]; duplicate {
		b.status.Duplicates++
		b.seenMu.Unlock()
		return deliveryAck
	}
	b.recordReceiptLocked(id)
	if replay != nil {
		b.status.Duplicates++
	} else if b.bus != nil {
		b.status.Persisted++
		b.status.LastPersisted = time.Now().UTC()
	}
	b.seenMu.Unlock()

	if replay != nil {
		if b.pipeline.restoreStoredObservation(replay) {
			b.seenMu.Lock()
			b.status.RecoveredObservations++
			b.seenMu.Unlock()
		}
		return deliveryAck
	}

	b.pipeline.Process(alert)
	b.logger.Info().
		Str("alert_id", alert.ID).
		Str("event_id", result.EventID).
		Msg("Rust match handed off to alert pipeline")
	return deliveryAck
}

// The in-process replay cache must not outgrow the configured alert history.
// Durable restart deduplication belongs to the broker's receipt window.
func (b *RustMatchBridge) recordReceiptLocked(id string) {
	if len(b.seen) >= b.pipeline.maxStore {
		for key := range b.seen {
			delete(b.seen, key)
			break
		}
	}
	b.seen[id] = time.Now()
}

func (b *RustMatchBridge) cleanupLoop(ctx context.Context) {
	ticker := time.NewTicker(5 * time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			b.seenMu.Lock()
			cutoff := time.Now().Add(-10 * time.Minute)
			for id, ts := range b.seen {
				if ts.Before(cutoff) {
					delete(b.seen, id)
				}
			}
			b.seenMu.Unlock()
		}
	}
}

// mapRustSeverity converts the Rust severity string (lowercase) to Go Severity.
func mapRustSeverity(s string) Severity {
	switch strings.ToLower(s) {
	case "critical":
		return SeverityCritical
	case "high":
		return SeverityHigh
	case "medium":
		return SeverityMedium
	case "low":
		return SeverityLow
	default:
		return SeverityInfo
	}
}

// inferModule maps Rust pattern categories back to the most relevant Go module
// name so enforcement policies can match correctly.
func inferModule(matches []RustPatternMatch) string {
	categoryToModule := map[string]string{
		"sqli":               "injection_shield",
		"xss":                "injection_shield",
		"cmdi":               "injection_shield",
		"ldapi":              "injection_shield",
		"nosql_injection":    "injection_shield",
		"template_injection": "injection_shield",
		"path_traversal":     "injection_shield",
		"deserialization":    "injection_shield",
		"ssrf":               "network_guardian",
		"data_exfiltration":  "network_guardian",
		"ransomware":         "ransomware",
		"auth_bypass":        "auth_fortress",
		"credential_attack":  "auth_fortress",
		"prompt_injection":   "llm_firewall",
		"canary_token":       "supply_chain",
		// Agentic web access categories (2026)
		"markdown_injection":    "ai_containment",
		"agent_web_recon":       "ai_containment",
		"agent_payment_fraud":   "ai_containment",
		"x402_abuse":            "ai_containment",
		"llms_txt_poisoning":    "data_poisoning",
		"web_content_tampering": "data_poisoning",
		"agent_delegation":      "ai_containment",
	}

	// Use the highest-severity match's category to pick the module
	bestModule := "rust_engine"
	bestSev := SeverityInfo
	for _, m := range matches {
		sev := mapRustSeverity(m.Severity)
		if sev > bestSev {
			bestSev = sev
			if mod, ok := categoryToModule[m.Category]; ok {
				bestModule = mod
			}
		}
	}
	return bestModule
}

// uniqueCategories returns deduplicated category names from matches.
func uniqueCategories(matches []RustPatternMatch) []string {
	seen := make(map[string]bool)
	var cats []string
	for _, m := range matches {
		if !seen[m.Category] {
			seen[m.Category] = true
			cats = append(cats, m.Category)
		}
	}
	return cats
}
