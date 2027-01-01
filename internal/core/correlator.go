package core

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/rs/zerolog"
)

// ThreatCorrelator relates recent findings by address or reported identity.
// Correlation is advisory. Similar activity can have unrelated causes.
type ThreatCorrelator struct {
	activity    *activityJournal
	hunt        fileHunter
	pending     chan *Alert
	queueMu     sync.Mutex
	queueClosed bool
	workerDone  chan struct{}
	expired     atomic.Uint64
	dropped     atomic.Uint64
	distributed atomic.Uint64
	mu          sync.Mutex
	logger      zerolog.Logger
	pipeline    *AlertPipeline
	bus         *EventBus

	// sourceAlerts tracks recent alerts per source IP
	sourceAlerts map[string]*sourceAlertWindow
	// entityAlerts does the same per reported user, account, session or host.
	entityAlerts map[string]*sourceAlertWindow

	// Attack chain definitions — when these module combinations fire
	// for the same source, we generate a correlated alert
	chains []attackChain

	// Config
	windowDuration time.Duration // how long to track alerts per source
	minModules     int           // minimum distinct modules to trigger correlation
}

type sourceAlertWindow struct {
	entity    entity // zero for an address window
	fired     map[string]time.Time
	alerts    []*Alert
	receipts  [32]time.Time
	modules   map[string]int // module -> count
	firstSeen time.Time
	lastSeen  time.Time
}

type attackChain struct {
	Name               string
	Description        string
	Modules            []string // required modules (all must fire)
	Severity           Severity
	MitreIDs           []string
	MaxDuration        time.Duration
	RequiredTypes      map[string][]string
	RequirePrincipal   bool
	HostBound          bool // both steps happen on one machine, so its name can link them
	RecommendedActions []string
}

// NewThreatCorrelator creates a correlator that watches the alert pipeline.
func NewThreatCorrelator(logger zerolog.Logger, pipeline *AlertPipeline, bus *EventBus) *ThreatCorrelator {
	tc := &ThreatCorrelator{
		activity: newActivityJournal(), pending: make(chan *Alert, 512),
		logger:         logger.With().Str("component", "threat_correlator").Logger(),
		pipeline:       pipeline,
		bus:            bus,
		sourceAlerts:   make(map[string]*sourceAlertWindow),
		entityAlerts:   make(map[string]*sourceAlertWindow),
		windowDuration: 15 * time.Minute,
		minModules:     2,
	}
	tc.chains = tc.buildChainDefinitions()
	return tc
}

func (tc *ThreatCorrelator) buildChainDefinitions() []attackChain {
	return []attackChain{
		{
			Name:        "Full Kill Chain: Recon → Exploit → Exfil",
			Description: "Attacker performed reconnaissance (network), exploited a vulnerability (injection), and exfiltrated data (ransomware/network). This is a complete attack lifecycle.",
			Modules:     []string{"network_guardian", "injection_shield", "ransomware"},
			Severity:    SeverityCritical,
			MitreIDs:    []string{"TA0043", "TA0001", "TA0010"},
		},
		{
			Name:        "Credential Attack → Lateral Movement",
			Description: "Brute force or credential stuffing (auth) followed by lateral movement indicators (network). Attacker likely obtained valid credentials and is moving through the network.",
			Modules:     []string{"auth_fortress", "network_guardian"},
			Severity:    SeverityCritical,
			MitreIDs:    []string{"T1110", "TA0008"},
		},
		{
			Name:        "Injection → Persistence",
			HostBound:   true,
			Description: "Injection attack (SQLi/RCE) followed by runtime persistence indicators. Attacker exploited a vulnerability and is establishing persistence.",
			Modules:     []string{"injection_shield", "runtime_watcher"},
			Severity:    SeverityCritical,
			MitreIDs:    []string{"TA0001", "TA0003"},
		},
		{
			Name:        "Supply Chain → Runtime Compromise",
			HostBound:   true,
			Description: "Supply chain anomaly followed by suspicious runtime activity. A compromised dependency may be executing malicious code.",
			Modules:     []string{"supply_chain", "runtime_watcher"},
			Severity:    SeverityCritical,
			MitreIDs:    []string{"T1195", "TA0002"},
		},
		{
			Name:        "Auth Bypass → Data Destruction",
			HostBound:   true,
			Description: "Authentication attack followed by ransomware/wiper activity. Attacker gained access and is destroying data.",
			Modules:     []string{"auth_fortress", "ransomware"},
			Severity:    SeverityCritical,
			MitreIDs:    []string{"T1110", "T1486"},
		},
		{
			Name:        "API Abuse → Injection → Exfil",
			Description: "API abuse detected alongside injection attempts and data exfiltration. Coordinated API-layer attack.",
			Modules:     []string{"api_fortress", "injection_shield", "ransomware"},
			Severity:    SeverityCritical,
			MitreIDs:    []string{"T1190", "TA0010"},
		},
		{
			Name:        "IoT Compromise → Lateral Movement",
			Description: "IoT/OT device anomaly followed by network lateral movement. Compromised IoT device being used as pivot point.",
			Modules:     []string{"iot_shield", "network_guardian"},
			Severity:    SeverityCritical,
			MitreIDs:    []string{"T1200", "TA0008"},
		},
		{
			Name:        "LLM Prompt Injection → Agent Escape",
			Description: "LLM prompt injection detected alongside AI agent containment breach. Attacker is exploiting AI systems to escape sandboxes.",
			Modules:     []string{"llm_firewall", "ai_containment"},
			Severity:    SeverityCritical,
			MitreIDs:    []string{"T1059", "TA0004"},
		},
		{
			Name:        "Content Poisoning → Agent Goal Hijack → Unauthorized Payment",
			Description: "Poisoned web content (llms.txt/markdown) detected alongside agent containment breach and API abuse. An attacker poisoned agent-facing web content to redirect agent behavior and trigger unauthorized payments via x402 or similar protocols.",
			Modules:     []string{"data_poisoning", "ai_containment", "api_fortress"},
			Severity:    SeverityCritical,
			MitreIDs:    []string{"T1195", "T1059", "T1657"},
		},
		{
			Name:        "Markdown Injection → Agent Scope Escalation",
			Description: "Prompt injection via ingested markdown content followed by agent containment breach. Attacker embedded instructions in llms.txt or markdown endpoints to escalate agent privileges.",
			Modules:     []string{"llm_firewall", "ai_containment"},
			Severity:    SeverityCritical,
			MitreIDs:    []string{"T1059", "TA0004"},
		},
		{
			Name:        "Web Content Poisoning → Data Exfiltration",
			Description: "Web content integrity violation detected alongside network exfiltration indicators. Poisoned llms.txt or markdown content may have redirected an agent to exfiltrate data.",
			Modules:     []string{"data_poisoning", "network_guardian"},
			Severity:    SeverityCritical,
			MitreIDs:    []string{"T1195", "TA0010"},
		},
		{
			Name:        "AI Support Bot Jailbreak to Account Takeover Mutation",
			Description: "Prompt anomaly in an AI support flow followed by a sensitive email, password, or recovery mutation for the same user/session. This matches modern support-bot jailbreak account takeover tradecraft.",
			Modules:     []string{"llm_firewall", "identity_monitor"},
			Severity:    SeverityCritical,
			MitreIDs:    []string{"T1059", "T1098", "TA0006"},
			MaxDuration: 5 * time.Minute,
			RequiredTypes: map[string][]string{
				"llm_firewall":     {"llm_threat_detected"},
				"identity_monitor": {"account_mutation"},
			},
			RequirePrincipal: true,
			RecommendedActions: []string{
				"disable_user",
				"block_ip",
			},
		},
		{
			Name:        "Multi-Vector Assault",
			Description: "Three or more distinct security modules triggered by the same source. This indicates a sophisticated, multi-vector attack campaign.",
			Modules:     []string{}, // special case: any 3+ modules
			Severity:    SeverityCritical,
			MitreIDs:    []string{"TA0001", "TA0002", "TA0040"},
		},
	}
}

// linkedWhenLow names alerts that are harmless alone and matter in one exact
// chain, such as a password change right after an attack on the support bot.
var linkedWhenLow = map[string]bool{"account_mutation": true}

// Keep only fields used by IP correlation. No caller-owned map, slice or
// mutable alert state crosses a queue or remains in a source window.
func sourceSnapshot(a *Alert) *Alert {
	if a == nil || a.Module == "threat_correlator" || a.Type == "escalation" {
		return nil
	}
	ip, _ := a.Metadata["source_ip"].(string)
	if ip == "" && len(a.entities) == 0 {
		return nil
	}
	if a.Severity < SeverityMedium && !linkedWhenLow[a.Type] {
		return nil // two notes about ordinary work are not an attack
	}
	m := map[string]any{"source_ip": ip}
	if id, ok := a.Metadata["parent_event_id"].(string); ok {
		m["parent_event_id"] = id
	}
	for _, key := range []string{"user_id", "account_id", "session_id"} {
		if v, ok := a.Metadata[key].(string); ok {
			m[key] = v
		}
	}
	stamp := a.Timestamp
	if stamp.IsZero() {
		stamp = time.Now()
	}
	return &Alert{ID: a.ID, Module: a.Module, Type: a.Type, Severity: a.Severity, Timestamp: stamp, EventIDs: slices.Clone(a.EventIDs), Metadata: m, entities: a.entities, correlationTenant: a.correlationTenant}
}

func (w *sourceAlertWindow) prune(cutoff time.Time) {
	n := 0
	for i, a := range w.alerts {
		if !a.Timestamp.After(cutoff) || !w.receipts[i].After(cutoff) {
			w.removeModule(a)
			continue
		}
		w.alerts[n], w.receipts[n] = a, w.receipts[i]
		n++
	}
	clear(w.alerts[n:])
	w.alerts = w.alerts[:n]
	if n > 0 {
		w.firstSeen = w.receipts[0]
		w.lastSeen = w.receipts[n-1]
	}
}

// removeModule undoes the count made by admitAlert. Low alerts are not counted.
func (w *sourceAlertWindow) removeModule(a *Alert) {
	module := a.Module
	if a.Severity < SeverityMedium {
		return
	}
	if w.modules[module] <= 1 {
		delete(w.modules, module)
	} else {
		w.modules[module]--
	}
}

// submit links the input immediately. A single bounded worker preserves queue
// order without creating an unbounded number of goroutines under load.
func (tc *ThreatCorrelator) submit(alert *Alert) {
	if alert == nil {
		return
	}
	tc.activity.link(alert)
	alert = sourceSnapshot(alert)
	if alert == nil {
		return
	}
	tc.queueMu.Lock()
	defer tc.queueMu.Unlock()
	if tc.queueClosed {
		tc.dropped.Add(1)
		return
	}
	select {
	case tc.pending <- alert:
	default:
		tc.dropped.Add(1)
	}
}

func (tc *ThreatCorrelator) Ingest(alert *Alert) {
	if alert == nil {
		return
	}
	tc.activity.link(alert)
	if a := sourceSnapshot(alert); a != nil {
		tc.ingestSource(a)
	}
}
func (tc *ThreatCorrelator) ingestSource(alert *Alert) {
	if alert.correlationTenant == invalidTenant {
		return
	}
	prefix := ""
	if alert.correlationTenant != "" {
		prefix = "\x00" + alert.correlationTenant + "\x00"
	}
	tc.mu.Lock()
	now := time.Now()
	cutoff := now.Add(-tc.windowDuration)
	if !alert.Timestamp.After(cutoff) {
		tc.expired.Add(1)
		tc.mu.Unlock()
		return
	}
	var ready []func()
	// The address goes first: when it already links the alerts, the same chain
	// is not reported again for the user or host.
	if ip, _ := alert.Metadata["source_ip"].(string); ip != "" && !strings.ContainsRune(ip, 0) {
		window := admitAlert(tc.sourceAlerts, prefix+ip, alert, now, cutoff)
		window.entity = entity{kind: "source", value: ip}
		ready = tc.checkChains(entity{kind: "source", value: ip}, window)
	}
	identity := distributedIdentity(alert)
	for _, e := range alert.entities {
		window := admitAlert(tc.entityAlerts, prefix+e.key(), alert, now, cutoff)
		window.entity = e
		ready = append(ready, tc.checkChains(e, window)...)
		if e == identity {
			if publish := tc.prepareDistributed(e, window, alert, now, cutoff); publish != nil {
				ready = append(ready, publish)
			}
		}
	}
	tc.mu.Unlock()
	// Never hold the correlator lock during publication or nested callbacks.
	for _, publish := range ready {
		publish()
	}
}

// admitAlert adds an alert to one bounded window and returns that window.
func admitAlert(windows map[string]*sourceAlertWindow, key string, alert *Alert, now, cutoff time.Time) *sourceAlertWindow {
	window, exists := windows[key]
	if !exists || !window.lastSeen.After(cutoff) {
		if !exists && len(windows) >= 1024 {
			oldest := ""
			var last time.Time
			for k, w := range windows {
				if oldest == "" || w.lastSeen.Before(last) {
					oldest, last = k, w.lastSeen
				}
			}
			delete(windows, oldest)
		}
		window = &sourceAlertWindow{
			fired:     make(map[string]time.Time),
			modules:   make(map[string]int),
			firstSeen: now,
		}
		windows[key] = window
	}
	window.prune(cutoff)
	if len(window.alerts) == len(window.receipts) {
		window.removeModule(window.alerts[0])
		copy(window.alerts, window.alerts[1:])
		copy(window.receipts[:], window.receipts[1:])
		window.alerts = window.alerts[:len(window.alerts)-1]
	}
	window.receipts[len(window.alerts)] = now
	window.firstSeen = window.receipts[0]
	if window.fired == nil {
		window.fired = make(map[string]time.Time)
	}
	for chain, at := range window.fired {
		if at.Before(cutoff) {
			delete(window.fired, chain)
		}
	}

	window.alerts = append(window.alerts, alert)
	if alert.Severity >= SeverityMedium {
		window.modules[alert.Module]++
	}
	window.lastSeen = now
	return window
}

func (tc *ThreatCorrelator) checkChains(subject entity, window *sourceAlertWindow) []func() {
	var ready []func()
	moduleCount := len(window.modules)

	for _, chain := range tc.chains {
		if len(chain.RequiredTypes) == 0 && len(chain.Modules) > moduleCount {
			continue
		}
		// Unrelated activity on a busy server shares its name.
		if subject.kind == "host" && !chain.HostBound {
			continue
		}
		// Special case: multi-vector (any 3+ modules)
		if len(chain.Modules) == 0 && moduleCount >= 3 {
			if fn := tc.prepareChain(subject, window, chain); fn != nil {
				ready = append(ready, fn)
			}
			continue
		}

		if len(chain.Modules) == 0 {
			continue
		}
		if _, fired := window.fired[chain.Name]; !fired && tc.chainMatches(window, chain) {
			if fn := tc.prepareChain(subject, window, chain); fn != nil {
				ready = append(ready, fn)
			}
		}
	}
	return ready
}

func (tc *ThreatCorrelator) chainMatches(window *sourceAlertWindow, chain attackChain) bool {
	// Simple chains need only module presence. Avoid allocating per-alert
	// candidate lists for every rule on the common path.
	if len(chain.RequiredTypes) == 0 && chain.MaxDuration == 0 && !chain.RequirePrincipal {
		for _, m := range chain.Modules {
			if window.modules[m] == 0 {
				return false
			}
		}
		return true
	}
	var candidateSets [][]*Alert

	for _, reqModule := range chain.Modules {
		var moduleAlerts []*Alert
		for _, alert := range window.alerts {
			if alert.Module != reqModule {
				continue
			}
			if !alertTypeAllowed(alert, chain.RequiredTypes[reqModule]) {
				continue
			}
			moduleAlerts = append(moduleAlerts, alert)
		}
		if len(moduleAlerts) == 0 {
			return false
		}
		candidateSets = append(candidateSets, moduleAlerts)
	}

	if chain.MaxDuration == 0 && !chain.RequirePrincipal {
		return true
	}

	return candidateSelectionMatches(candidateSets, 0, nil, chain)
}

func candidateSelectionMatches(candidateSets [][]*Alert, idx int, selected []*Alert, chain attackChain) bool {
	if idx == len(candidateSets) {
		return selectedAlertsMeetConstraints(selected, chain)
	}
	for _, alert := range candidateSets[idx] {
		next := append(selected, alert)
		if candidateSelectionMatches(candidateSets, idx+1, next, chain) {
			return true
		}
	}
	return false
}

func selectedAlertsMeetConstraints(matched []*Alert, chain attackChain) bool {
	if chain.MaxDuration > 0 && len(matched) > 1 {
		first, last := matched[0].Timestamp, matched[0].Timestamp
		for _, alert := range matched[1:] {
			if alert.Timestamp.Before(first) {
				first = alert.Timestamp
			}
			if alert.Timestamp.After(last) {
				last = alert.Timestamp
			}
		}
		if last.Sub(first) > chain.MaxDuration {
			return false
		}
	}

	if chain.RequirePrincipal && !alertsSharePrincipal(matched) {
		return false
	}

	return true
}

func alertTypeAllowed(alert *Alert, allowed []string) bool {
	if len(allowed) == 0 {
		return true
	}
	for _, typ := range allowed {
		if alert.Type == typ {
			return true
		}
	}
	return false
}

func alertsSharePrincipal(alerts []*Alert) bool {
	if len(alerts) == 0 {
		return false
	}

	common := alertPrincipals(alerts[0])
	for _, alert := range alerts[1:] {
		next := alertPrincipals(alert)
		for principal := range common {
			if !next[principal] {
				delete(common, principal)
			}
		}
		if len(common) == 0 {
			return false
		}
	}
	return len(common) > 0
}

func alertPrincipals(alert *Alert) map[string]bool {
	principals := make(map[string]bool)
	for _, key := range []string{"user_id", "account_id", "session_id"} {
		if val, ok := alert.Metadata[key].(string); ok && strings.TrimSpace(val) != "" {
			principals[key+":"+strings.TrimSpace(val)] = true
		}
	}
	return principals
}

func (tc *ThreatCorrelator) prepareChain(subject entity, window *sourceAlertWindow, chain attackChain) func() {
	if window.fired == nil {
		window.fired = make(map[string]time.Time)
	}
	if _, exists := window.fired[chain.Name]; exists {
		return nil
	}
	window.fired[chain.Name] = time.Now()
	// Snapshots are shared between windows, so a chain already reported for one
	// link (say the address) is not repeated for another (say the user). The
	// address is the strongest link and the one a response can act on, so an
	// earlier report for a weaker link never hides it.
	reported := "reported:" + chain.Name
	for _, a := range window.alerts {
		if subject.kind != "source" && a.Metadata[reported] != nil {
			return nil
		}
	}
	for _, a := range window.alerts {
		if a.Metadata == nil {
			a.Metadata = map[string]any{}
		}
		a.Metadata[reported] = true
	}
	sourceIP, who, target := "", subject.label(), subject.kind
	if subject.kind == "source" {
		sourceIP, target = subject.value, subject.value
	}
	// Deduplicate: don't fire the same chain for the same source twice
	dedupeKey := fmt.Sprintf("correlated:%s:%s", target, chain.Name)
	for _, a := range window.alerts {
		if a.Type == dedupeKey {
			return nil
		}
	}

	// Collect all module names that fired
	var modules []string
	for _, a := range window.alerts {
		if !slices.Contains(modules, a.Module) {
			modules = append(modules, a.Module)
		}
	}
	slices.Sort(modules)

	// Collect all event IDs from constituent alerts
	var eventIDs, alertIDs []string
	for _, a := range window.alerts {
		eventIDs = append(eventIDs, a.EventIDs...)
		if a.ID != "" {
			alertIDs = append(alertIDs, a.ID)
		}
	}

	duration := window.lastSeen.Sub(window.firstSeen)

	event := NewSecurityEvent("threat_correlator", dedupeKey, chain.Severity,
		fmt.Sprintf("CORRELATED ATTACK CHAIN: %s — %d alerts from %d modules (%s) targeting %s over %s. %s",
			chain.Name, len(window.alerts), len(modules),
			strings.Join(modules, ", "), who, duration.Round(time.Second), chain.Description))
	event.SourceIP = sourceIP
	event.correlationTenant = window.alerts[0].correlationTenant // a window never mixes two
	host, user, both := strings.Cut(subject.value, "\x00")
	switch {
	case both:
		event = event.WithNames("host", host).WithNames("user", user)
	case subject.kind == "host" || subject.kind == "account" || subject.kind == "user":
		event = event.WithNames(subject.kind, subject.value)
	}
	event.ObservationOnly = true // A statistical aggregate is not a single sensor grant.
	event.Details["chain_name"] = chain.Name
	event.Details["linked_by"] = subject.kind
	event.Details["module_count"] = len(modules)
	event.Details["alert_count"] = len(window.alerts)
	event.Details["modules"] = modules
	event.Details["mitre_ids"] = chain.MitreIDs
	event.Details["window_duration"] = duration.String()
	event.Details["constituent_event_ids"] = eventIDs
	if len(chain.RecommendedActions) > 0 {
		event.Details["recommended_actions"] = chain.RecommendedActions
	}

	count := len(window.alerts)
	return func() {
		if tc.bus != nil {
			_ = tc.bus.PublishEvent(event)
		}

		alert := NewAlert(event,
			fmt.Sprintf("⚠ ATTACK CHAIN: %s", chain.Name),
			event.Summary)
		alert.Type = dedupeKey
		alert.Mitigations = []string{
			"Immediately isolate source IP " + sourceIP + " at the network level",
			"Review all " + fmt.Sprintf("%d", count) + " constituent alerts for full attack timeline",
			"Check for lateral movement from this source to other internal hosts",
			"Preserve forensic evidence across all affected modules",
			"Escalate to incident response — this is a multi-stage attack",
		}
		if sourceIP != "" {
			alert.Metadata["source_ip"] = sourceIP
		} else {
			alert.Mitigations[0] = "Check whether " + who + " is really the same person or machine in each alert; the name is reported, not verified"
			alert.Mitigations[2] = "Check for lateral movement from this user or host to other systems"
		}
		alert.Metadata["linked_by"] = subject.kind
		alert.Metadata["chain_name"] = chain.Name
		alert.Metadata["modules"] = modules
		alert.Metadata["needed_modules"] = chain.Modules
		alert.Metadata["mitre_ids"] = chain.MitreIDs
		alert.Metadata["related_alert_ids"] = alertIDs
		if len(chain.RecommendedActions) > 0 {
			alert.Metadata["recommended_actions"] = chain.RecommendedActions
			for _, action := range chain.RecommendedActions {
				switch action {
				case "disable_user":
					alert.Mitigations = append(alert.Mitigations, "Disable or lock the affected user account until ownership is verified")
				case "block_ip":
					if sourceIP != "" {
						alert.Mitigations = append(alert.Mitigations, "Block source IP "+sourceIP+" while account takeover triage is active")
					}
				}
			}
		}

		if tc.pipeline != nil {
			tc.pipeline.Process(alert)
		}

		tc.logger.Warn().
			Str("chain", chain.Name).
			Str("source_ip", sourceIP).
			Str("linked_by", subject.kind).
			Int("alerts", count).
			Int("modules", len(modules)).
			Msg("CORRELATED ATTACK CHAIN DETECTED")
	}
}

// stopAdmission serializes closing the queue with nonblocking submissions.
// The worker never owns this lock while calling the pipeline.
func (tc *ThreatCorrelator) stopAdmission() <-chan struct{} {
	tc.queueMu.Lock()
	defer tc.queueMu.Unlock()
	if !tc.queueClosed {
		tc.queueClosed = true
		close(tc.pending)
	}
	return tc.workerDone
}

// drain finishes accepted IP correlations before the engine closes the bus.
// No worker is started for synchronous Ingest users.
func (tc *ThreatCorrelator) drain(ctx context.Context) error {
	done := tc.stopAdmission()
	if done == nil {
		for range tc.pending {
			tc.dropped.Add(1)
		}
		return nil
	}
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (tc *ThreatCorrelator) Start(ctx context.Context) {
	tc.queueMu.Lock()
	if tc.queueClosed || tc.workerDone != nil {
		tc.queueMu.Unlock()
		return
	}
	tc.workerDone = make(chan struct{})
	tc.queueMu.Unlock()
	go tc.cleanupLoop(ctx)
	go func() {
		defer close(tc.workerDone)
		for {
			select {
			case <-ctx.Done():
				tc.stopAdmission()
				for range tc.pending {
					tc.dropped.Add(1)
				}
				return
			case a, ok := <-tc.pending:
				if !ok {
					return
				}
				if ctx.Err() != nil {
					tc.dropped.Add(1)
					continue
				}
				tc.ingestSource(a)
			}
		}
	}()
	tc.logger.Info().
		Dur("window", tc.windowDuration).
		Int("chains", len(tc.chains)).
		Msg("threat correlator started")
}

func (tc *ThreatCorrelator) cleanupLoop(ctx context.Context) {
	ticker := time.NewTicker(5 * time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			tc.mu.Lock()
			cutoff := time.Now().Add(-tc.windowDuration)
			for _, windows := range []map[string]*sourceAlertWindow{tc.sourceAlerts, tc.entityAlerts} {
				for key, window := range windows {
					if window.lastSeen.Before(cutoff) {
						delete(windows, key)
					}
				}
			}
			tc.mu.Unlock()
		}
	}
}

// CorrelatorStatus represents the current state of the threat correlator for API exposure.
type CorrelatorStatus struct {
	Hunter                FileHuntStatus `json:"file_hunt"`
	Activity              ActivityStatus `json:"activity"`
	DistributedAdvisories uint64         `json:"distributed_advisories"`
	SourceExpired         uint64         `json:"source_expired_on_arrival"`
	SourceQueueDrops      uint64         `json:"source_queue_drops"`
	SourceQueueDepth      int            `json:"source_queue_depth"`
	ActiveSources         int            `json:"active_sources"`
	// ActiveLinks counts tracked users, accounts, sessions and hosts by kind.
	ActiveLinks   map[string]int         `json:"active_links,omitempty"`
	WindowMinutes int                    `json:"window_minutes"`
	ChainCount    int                    `json:"chain_count"`
	Sources       []CorrelatorSourceInfo `json:"sources,omitempty"`
	Chains        []CorrelatorChainInfo  `json:"chains"`
}

// CorrelatorSourceInfo represents a tracked source IP.
type CorrelatorSourceInfo struct {
	IP         string         `json:"ip"`
	AlertCount int            `json:"alert_count"`
	Modules    map[string]int `json:"modules"`
	FirstSeen  time.Time      `json:"first_seen"`
	LastSeen   time.Time      `json:"last_seen"`
}

// CorrelatorChainInfo represents an attack chain definition.
type CorrelatorChainInfo struct {
	Name        string   `json:"name"`
	Description string   `json:"description"`
	Modules     []string `json:"modules"`
	Severity    string   `json:"severity"`
	MitreIDs    []string `json:"mitre_ids,omitempty"`
}

// Status returns the current correlator state.
func (tc *ThreatCorrelator) Status() CorrelatorStatus {
	activity := tc.activity.snapshot()
	hunter := tc.hunt.status()
	tc.activity.refreshHuntLinks(&hunter)
	tc.mu.Lock()
	defer tc.mu.Unlock()

	sources := make([]CorrelatorSourceInfo, 0, len(tc.sourceAlerts))
	cutoff := time.Now().Add(-tc.windowDuration)
	for _, window := range tc.sourceAlerts {
		ip := window.entity.value
		if !window.lastSeen.After(cutoff) {
			continue
		}
		window.prune(cutoff)
		if len(window.alerts) == 0 {
			continue
		}
		modules := make(map[string]int)
		for k, v := range window.modules {
			modules[k] = v
		}
		sources = append(sources, CorrelatorSourceInfo{
			IP:         ip,
			AlertCount: len(window.alerts),
			Modules:    modules,
			FirstSeen:  window.firstSeen,
			LastSeen:   window.lastSeen,
		})
	}

	chains := make([]CorrelatorChainInfo, 0, len(tc.chains))
	for _, c := range tc.chains {
		chains = append(chains, CorrelatorChainInfo{
			Name:        c.Name,
			Description: c.Description,
			Modules:     slices.Clone(c.Modules),
			Severity:    c.Severity.String(),
			MitreIDs:    slices.Clone(c.MitreIDs),
		})
	}

	links := map[string]int{}
	for _, window := range tc.entityAlerts {
		if window.lastSeen.After(cutoff) {
			links[window.entity.kind]++
		}
	}

	return CorrelatorStatus{
		DistributedAdvisories: tc.distributed.Load(),
		ActiveLinks:           links,
		Hunter:                hunter, Activity: activity,
		SourceExpired: tc.expired.Load(), SourceQueueDrops: tc.dropped.Load(), SourceQueueDepth: len(tc.pending),
		ActiveSources: len(sources),
		WindowMinutes: int(tc.windowDuration.Minutes()),
		ChainCount:    len(tc.chains),
		Sources:       sources,
		Chains:        chains,
	}
}
