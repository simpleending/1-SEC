package aiengine

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/rs/zerolog"
)

const ModuleName = "ai_analysis_engine"

// Engine is the cross-cutting AI Analysis Engine (Module 16).
// Its legacy Gemini path implements a two-tier LLM pipeline:
//
//	Tier 1: Gemini Flash Lite — fast triage, false positive filtering
//	Tier 2: Gemini Flash — deep threat classification, cross-module correlation
type Engine struct {
	core.InputMonitor
	correlationOnly bool
	logger          zerolog.Logger
	bus             *core.EventBus
	pipeline        *core.AlertPipeline
	cfg             *core.Config
	ctx             context.Context
	cancel          context.CancelFunc
	httpClient      *http.Client
	correlator      *EventCorrelator
	legacyKey       string
	legacyProject   legacyGeminiProject
	triageSkipped   atomic.Uint64

	local                   *localAdvisory
	localSelected           bool
	advisorySelectorInvalid bool
	localPurposesSelected   bool
	localPurposes           [2]*scopedLocalAdvisory
	purposeAdvisory         *purposeAdvisoryRuntime

	openRouterSource           OpenRouterCredentialSource
	openRouterSourceBound      bool
	openRouterHTTP             *http.Client
	openRouter                 *openRouterAdvisory
	openRouterSelected         bool
	openRouterStartStatus      OpenRouterAdvisoryStatus
	openRouterPurposes         *scopedOpenRouterRuntime
	openRouterPurposesSelected bool
	openRouterPurposeBindings  scopedOpenRouterBinding

	direct         *directAdvisoryRuntime
	directSelected bool
	directBindings directAdvisoryBindings

	explainer atomic.Pointer[AlertExplainer]

	// Config
	triageModel string
	deepModel   string
	enabled     bool
	triageQueue chan *core.SecurityEvent
	deepQueue   chan *analysisRequest
}

type analysisRequest struct {
	events      []*core.SecurityEvent
	triageScore float64
	category    string
}

func New() *Engine {
	return &Engine{httpClient: newLegacyGeminiHTTPClient()}
}

// NewCorrelationOnly creates an isolated local correlator for offline checks.
// It never inspects provider settings, loads credentials or starts provider workers.
func NewCorrelationOnly() *Engine { return &Engine{correlationOnly: true} }

// NewWithOpenRouterCredentialSource binds the dedicated advisory credential
// capability from a trusted host composition. No secret is read until after
// an explicit valid provider selection and an eligible advisory sample.
func NewWithOpenRouterCredentialSource(source OpenRouterCredentialSource) *Engine {
	e := New()
	e.openRouterSource = source
	e.openRouterSourceBound = true
	return e
}

// OpenRouterAdvisoryStatus reports local, nonsecret evidence only. It never
// contacts a provider or grants credentials, access, or response authority.
func (e *Engine) OpenRouterAdvisoryStatus() OpenRouterAdvisoryStatus {
	if e != nil && e.advisorySelectorInvalid {
		return OpenRouterAdvisoryStatus{State: "unavailable", Reason: "configuration_invalid"}
	}
	if e == nil || !e.openRouterSelected {
		return OpenRouterAdvisoryStatus{State: "not_configured", Reason: "no_openrouter_selection"}
	}
	if e.ctx != nil && e.ctx.Err() != nil {
		return OpenRouterAdvisoryStatus{State: "stopped", Reason: "engine_stopped"}
	}
	if e.openRouter == nil {
		return e.openRouterStartStatus
	}
	return e.openRouter.status()
}

// Explainer is nil when the module is off or its alert_explain settings are wrong.
func (e *Engine) Explainer() *AlertExplainer { return e.explainer.Load() }

// OpenRouterPurposeStatus reports scoped runtime evidence separately from
// the original advisory and from catalog-only setup. It performs no I/O.
func (e *Engine) OpenRouterPurposeStatus(purpose DirectAdvisoryPurpose) OpenRouterAdvisoryStatus {
	if e != nil && e.advisorySelectorInvalid {
		return OpenRouterAdvisoryStatus{State: "unavailable", Reason: "configuration_invalid"}
	}
	if e == nil || !e.openRouterPurposesSelected {
		return OpenRouterAdvisoryStatus{State: "not_configured", Reason: "no_scoped_openrouter_selection"}
	}
	var worker *scopedOpenRouterWorker
	if runtime := e.openRouterPurposes; runtime != nil {
		switch purpose {
		case DirectAdvisoryTriage:
			worker = runtime.triage
		case DirectAdvisoryDeep:
			worker = runtime.deep
		}
		// An omitted purpose is not made active by another purpose's worker.
		if worker == nil {
			return OpenRouterAdvisoryStatus{State: "not_configured", Reason: "purpose_not_selected"}
		}
	}
	if e.ctx != nil && e.ctx.Err() != nil {
		return OpenRouterAdvisoryStatus{State: "stopped", Reason: "engine_stopped"}
	}
	if e.openRouterPurposes == nil {
		return OpenRouterAdvisoryStatus{State: "unavailable", Reason: "configuration_invalid"}
	}
	return worker.status()
}

// DirectAdvisoryStatus reports bounded in-process evidence for the exact
// purpose. It is not a generic status payload or a permission decision.
func (e *Engine) DirectAdvisoryStatus(purpose DirectAdvisoryPurpose) DirectAdvisoryStatus {
	if e != nil && e.advisorySelectorInvalid {
		return DirectAdvisoryStatus{State: "unavailable", Reason: "configuration_invalid"}
	}
	if e == nil || !e.directSelected {
		return DirectAdvisoryStatus{State: "not_configured", Reason: "no_direct_selection"}
	}
	var worker *directAdvisoryWorker
	if runtime := e.direct; runtime != nil {
		switch purpose {
		case DirectAdvisoryTriage:
			worker = runtime.triage
		case DirectAdvisoryDeep:
			worker = runtime.deep
		}
		if worker == nil {
			return DirectAdvisoryStatus{State: "not_configured", Reason: "purpose_not_selected"}
		}
	}
	if e.ctx != nil && e.ctx.Err() != nil {
		return DirectAdvisoryStatus{State: "stopped", Reason: "engine_stopped"}
	}
	if e.direct == nil {
		return DirectAdvisoryStatus{State: "unavailable", Reason: "configuration_invalid"}
	}
	return worker.readStatus()
}

func (e *Engine) Name() string { return ModuleName }
func (e *Engine) Description() string {
	return "Optional AI advisory; rule-based detection runs independently"
}

// EventTypes returns nil — the AI engine receives all events for correlation.
func (e *Engine) EventTypes() []string { return nil }

func (e *Engine) Start(ctx context.Context, bus *core.EventBus, pipeline *core.AlertPipeline, cfg *core.Config) error {
	e.ctx, e.cancel = context.WithCancel(ctx)
	e.bus = bus
	e.pipeline = pipeline
	e.cfg = cfg
	e.logger = zerolog.New(zerolog.NewConsoleWriter()).With().Timestamp().Str("module", ModuleName).Logger()

	if e.correlationOnly {
		e.correlator = NewEventCorrelator()
		return nil
	}
	settings := cfg.GetModuleSettings(ModuleName)
	bindings := systemdBindings()
	bindings.dataDir = cfg.Bus.DataDir
	if x, err := newAlertExplainer(settings, core.ConfiguredSecretValues(cfg), bindings); err != nil {
		e.logger.Warn().Err(err).Msg("Explaining alerts is off: alert_explain has a wrong setting")
	} else {
		if x.key != nil && x.key.valid != nil {
			if problem := x.key.problem(); problem != "" {
				e.logger.Warn().Str("reason", problem).Msg("Explaining alerts waits for its key. " + explainMessage(problem, x))
			}
		}
		x.life = e.ctx
		e.explainer.Store(x)
	}
	selectorErr := ValidateAdvisorySelectors(settings)
	e.advisorySelectorInvalid = selectorErr != nil
	if e.advisorySelectorInvalid {
		e.enabled, e.legacyKey, e.localSelected, e.local = false, "", false, nil
		e.openRouterSelected, e.openRouter = false, nil
		e.openRouterPurposesSelected, e.openRouterPurposes = false, nil
		e.directSelected, e.direct = false, nil
		e.localPurposesSelected, e.purposeAdvisory = false, nil
		e.localPurposes = [2]*scopedLocalAdvisory{}
		if pipeline != nil {
			e.logger = pipeline.Logger().With().Str("module", ModuleName).Logger()
		}
		e.logger.Warn().Err(selectorErr).Msg("AI advisory disabled; rule-based detection continues")
		return nil
	}
	scoped, scopedErr := parsePurposeAdvisorySettings(settings)
	e.openRouterPurposesSelected, e.openRouterPurposes = scoped.routerSelected, nil
	e.directSelected, e.direct = scoped.directSelected, nil
	e.localPurposesSelected, e.localPurposes = scoped.localSelected, [2]*scopedLocalAdvisory{}
	e.purposeAdvisory = nil
	if scoped.selected() {
		e.enabled, e.legacyKey, e.localSelected, e.local = false, "", false, nil
		e.openRouterSelected, e.openRouter = false, nil
		if pipeline != nil {
			e.logger = pipeline.Logger().With().Str("module", ModuleName).Logger()
		}
		if scopedErr != nil {
			e.logger.Warn().Err(scopedErr).Msg("Scoped AI advisory disabled; no provider fallback")
			return nil
		}
		e.startPurposeAdvisory(scoped)
		return nil
	}
	router, selected, routerErr := ValidateOpenRouterAdvisorySettings(settings)
	e.openRouterSelected, e.openRouter = selected, nil
	if e.openRouterSelected {
		// Never fall through to legacy Gemini or the loopback advisory when
		// OpenRouter was selected, including malformed or unavailable routes.
		e.enabled, e.legacyKey, e.localSelected, e.local = false, "", false, nil
		if pipeline != nil {
			e.logger = pipeline.Logger().With().Str("module", ModuleName).Logger()
		}
		if routerErr != nil {
			e.openRouterStartStatus = OpenRouterAdvisoryStatus{State: "unavailable", Reason: "configuration_invalid"}
			e.logger.Warn().Err(routerErr).Msg("OpenRouter advisory disabled; no provider fallback")
			return nil
		}
		source := e.openRouterSource
		if !e.openRouterSourceBound {
			source = systemdOpenRouterCredentialSource()
		}
		if source == nil {
			e.openRouterStartStatus = OpenRouterAdvisoryStatus{State: "unavailable", Reason: "credential_source_unavailable"}
			e.logger.Warn().Msg("OpenRouter advisory has no authorized host credential source; no provider fallback")
			return nil
		}
		e.openRouter = newOpenRouterAdvisory(router, source, e.openRouterHTTP, nil)
		go e.openRouter.work(e.ctx, e.logger)
		e.logger.Info().Msg("OpenRouter advisory configured; credentials and runtime not yet verified")
		return nil
	}
	local, capability, err := inspectLocalAdvisory(settings)
	e.localSelected, e.local = capability.selected(), nil
	if e.localSelected {
		// This explicit selector does not load Gemini keys or start legacy
		// workers, even if the local settings or runtime are unavailable.
		e.enabled, e.legacyKey = false, ""
		if pipeline != nil {
			e.logger = pipeline.Logger().With().Str("module", ModuleName).Logger()
		}
		if err != nil {
			e.logger.Warn().Err(err).Msg("Local AI advisory disabled; no cloud fallback")
			return nil
		}
		e.local = newLocalAdvisory(local)
		runtimeLog := e.logger.With().Str("local_runtime", capability.runtime).Bool("experimental", capability.experimental).Logger()
		go e.local.work(e.ctx, runtimeLog)
		runtimeLog.Info().Msg("Local AI advisory configured; runtime not probed")
		return nil
	}

	e.correlator = NewEventCorrelator()
	e.enabled, e.legacyKey = false, ""
	if enabled, _ := settings[legacyGeminiSelector].(bool); !enabled {
		if legacyGeminiKeyConfigured(settings) {
			e.logger.Warn().Msg("Legacy Gemini credentials are inactive; review external metadata sharing and set ai_analysis_engine.settings.legacy_gemini: true to opt in")
		}
		return nil
	}

	key, err := loadLegacyGeminiKey(settings)
	if err != nil {
		e.logger.Warn().Err(err).Msg("AI advisory remains inactive; rule-based detection continues")
		return nil
	}
	e.enabled, e.legacyKey = true, key
	e.triageModel = getStringSetting(settings, "triage_model", legacyGeminiTriage)
	e.deepModel = getStringSetting(settings, "deep_model", legacyGeminiDeep)
	e.triageQueue = make(chan *core.SecurityEvent, 1000)
	e.deepQueue = make(chan *analysisRequest, 100)

	// Google serves one request at a time for this project, so one worker does
	// all of it. More workers could only throw events away.
	e.legacyProject.limit = getIntSetting(settings, "max_requests_per_hour", legacyGeminiHourly)
	go e.adviceWorker()

	// Start correlation loop
	go e.correlationLoop()

	e.logger.Info().
		Str("triage_model", e.triageModel).
		Str("deep_model", e.deepModel).
		Int("max_requests_per_hour", e.legacyProject.limit).
		Msg("AI analysis engine started with Gemini API")

	return nil
}

func (e *Engine) Stop() error {
	if e.cancel != nil {
		e.cancel()
	}
	return nil
}

func (e *Engine) HandleEvent(event *core.SecurityEvent) error {
	if e.advisorySelectorInvalid {
		return nil
	}
	if e.openRouterPurposesSelected || e.directSelected || e.localPurposesSelected {
		if r := e.purposeAdvisory; r != nil {
			r.ingress.offer(e.ctx, event, r.dispatch[0], r.dispatch[1])
		}
		return nil
	}
	if e.openRouterSelected {
		if e.openRouter != nil {
			e.openRouter.offer(e.ctx, event)
		}
		return nil
	}
	if e.localSelected {
		if e.local != nil {
			e.local.offer(e.ctx, event)
		}
		return nil
	}
	// Only process events with Medium severity or above for AI analysis
	if event.Severity < core.SeverityMedium {
		return nil
	}

	// Track for correlation regardless of API availability
	state := core.ReportedFields(event, "tenant_id")
	if event.SourceIP == "" && event.DestIP == "" {
		state = core.InputMissing
	}
	if _, ok := core.AdvisoryScope(event); !ok {
		state = core.InputInconsistent
	}
	e.RecordInput(state)
	e.correlator.Track(event)

	if !e.enabled {
		return nil
	}

	e.offerTriage(event)
	return nil
}

// offerTriage never blocks. When the queue is full the oldest event makes room,
// because advice on a new event is worth more.
func (e *Engine) offerTriage(event *core.SecurityEvent) {
	for {
		select {
		case e.triageQueue <- event:
			return
		default:
		}
		select {
		case <-e.triageQueue:
			if e.triageSkipped.Add(1)%1000 == 1 {
				e.logger.Warn().Msg("AI advice cannot keep up; the oldest waiting events are skipped. Detection rules are not affected.")
			}
		default:
		}
	}
}

// offerDeep reports whether the request was queued.
func (e *Engine) offerDeep(req *analysisRequest) bool {
	select {
	case e.deepQueue <- req:
		return true
	default:
		e.logger.Warn().Msg("deep analysis queue is full; the request is skipped. Detection rules are not affected.")
		return false
	}
}

// adviceWorker takes work only when a request may be sent, so waiting events
// are not spent on a refusal. Deep analysis goes first.
func (e *Engine) adviceWorker() {
	for e.legacyProject.wait(e.ctx) {
		select {
		case req := <-e.deepQueue:
			e.analyse(req)
			continue
		default:
		}
		select {
		case <-e.ctx.Done():
			return
		case req := <-e.deepQueue:
			e.analyse(req)
		case event := <-e.triageQueue:
			e.triage(event)
		}
	}
}

// triage runs Tier 1 analysis using Gemini Flash Lite.
// Fast, cheap pre-filter that discards false positives and scores threats.
func (e *Engine) triage(event *core.SecurityEvent) {
	score, category, err := e.runTriage(event)
	if err != nil {
		e.logger.Debug().Err(err).Str("event_id", event.ID).Msg("triage failed")
		return
	}
	// If triage says it's interesting (score >= 0.6), send to deep analysis
	if score >= 0.6 {
		e.offerDeep(&analysisRequest{events: e.correlator.GetCorrelated(event), triageScore: score, category: category})
	}
}

// analyse runs Tier 2 analysis using Gemini Flash.
// Full threat classification with cross-module correlation context.
func (e *Engine) analyse(req *analysisRequest) {
	result, err := e.runDeepAnalysis(req)
	if err != nil {
		e.logger.Debug().Err(err).Msg("deep analysis failed")
		return
	}
	threatLevel := *result.ThreatLevel // runDeepAnalysis requires the field.
	if threatLevel < 0.7 {
		return
	}
	severity := core.SeverityHigh
	if threatLevel >= 0.9 {
		severity = core.SeverityCritical
	}

	eventIDs := make([]string, len(req.events))
	for i, ev := range req.events {
		eventIDs[i] = ev.ID
	}

	newEvent := core.NewSecurityEvent(ModuleName, "ai_threat_classification", severity, result.Summary)
	newEvent.ObservationOnly = true
	newEvent.Details["threat_level"] = threatLevel
	newEvent.Details["classification"] = result.Classification
	newEvent.Details["correlated_events"] = len(req.events)
	newEvent.Details["triage_score"] = req.triageScore
	newEvent.Details["attack_chain"] = *result.AttackChain
	newEvent.Details["recommendations"] = result.Recommendations

	if e.bus != nil {
		_ = e.bus.PublishEvent(newEvent)
	}

	alert := core.NewAlert(newEvent,
		fmt.Sprintf("AI Analysis: %s", result.Classification),
		result.Summary)
	alert.Mitigations = result.Recommendations
	alert.EventIDs = eventIDs

	if e.pipeline != nil {
		e.pipeline.Process(alert)
	}
}

// correlationLoop periodically checks for correlated event patterns.
func (e *Engine) correlationLoop() {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	var reported reportedPatterns

	for {
		select {
		case <-e.ctx.Done():
			return
		case <-ticker.C:
			for _, pattern := range reported.news(e.correlator.DetectPatterns(), time.Now()) {
				if !e.enabled {
					// Even without API, raise alerts for obvious correlation patterns
					if pattern.Confidence >= 0.8 {
						newEvent := core.NewSecurityEvent(ModuleName, "correlation_detected", core.SeverityHigh,
							fmt.Sprintf("Cross-module correlation: %s (%d events from %d modules)",
								pattern.Description, pattern.EventCount, pattern.ModuleCount))
						newEvent.ObservationOnly = true
						newEvent.Details["pattern_type"] = pattern.Type
						newEvent.Details["modules"] = pattern.Modules
						newEvent.Details["event_count"] = pattern.EventCount
						newEvent.Details["confidence"] = pattern.Confidence

						if e.bus != nil {
							_ = e.bus.PublishEvent(newEvent)
						}

						alert := core.NewAlert(newEvent,
							"Cross-Module Threat Correlation",
							pattern.Description)
						if e.pipeline != nil {
							e.pipeline.Process(alert)
						}
					}
					continue
				}

				// Send high-confidence patterns to deep analysis
				if pattern.Confidence >= 0.6 {
					e.offerDeep(&analysisRequest{events: pattern.Events, triageScore: pattern.Confidence, category: pattern.Type})
				}
			}
		}
	}
}

// reportedPatterns remembers what was reported for each source.
type reportedPatterns map[patternSource]reportedPattern

type reportedPattern struct {
	at      time.Time
	last    *core.SecurityEvent
	modules int
}

// news keeps the patterns worth another report: a new source, one more module,
// or new events ten minutes after the last report.
func (r *reportedPatterns) news(patterns []CorrelationPattern, now time.Time) []CorrelationPattern {
	next := make(reportedPatterns, len(patterns))
	var out []CorrelationPattern
	for _, p := range patterns {
		last := p.Events[len(p.Events)-1]
		old, seen := (*r)[p.source]
		if !seen || p.ModuleCount > old.modules || last != old.last && now.Sub(old.at) >= 10*time.Minute {
			old = reportedPattern{at: now, last: last, modules: p.ModuleCount}
			out = append(out, p)
		}
		next[p.source] = old
	}
	*r = next
	return out
}

type triageResult struct {
	Score           *float64 `json:"score"`
	Category        string   `json:"category"`
	IsFalsePositive *bool    `json:"is_false_positive"`
}

type deepAnalysisResult struct {
	ThreatLevel     *float64 `json:"threat_level"`
	Classification  string   `json:"classification"`
	Summary         string   `json:"summary"`
	AttackChain     *string  `json:"attack_chain"`
	Recommendations []string `json:"recommendations"`
}

func (e *Engine) runTriage(event *core.SecurityEvent) (float64, string, error) {
	eventJSON, err := aiEventMetadata(event)
	if err != nil {
		return 0, "", fmt.Errorf("marshaling event: %w", err)
	}

	prompt := fmt.Sprintf(`You are a cybersecurity threat triage system. Analyze this security event and respond with ONLY a JSON object (no markdown, no explanation).

Event:
%s

Respond with:
{"score": 0.0-1.0, "category": "string", "is_false_positive": bool}

Where score is threat likelihood (0=benign, 1=critical threat), category is the attack type (e.g. "sql_injection", "brute_force", "data_exfiltration", "lateral_movement", "privilege_escalation", "ransomware", "deepfake", "prompt_injection", "supply_chain", "unknown"), and is_false_positive indicates if this is likely a false alarm.`, string(eventJSON))

	respText, err := e.callGemini(e.triageModel, prompt, 256, legacyGeminiTriageSchema)
	if err != nil {
		return 0, "", err
	}

	var result triageResult
	if json.Unmarshal([]byte(respText), &result) != nil ||
		result.Score == nil || *result.Score < 0 || *result.Score > 1 ||
		result.IsFalsePositive == nil || strings.TrimSpace(result.Category) == "" {
		return 0, "", legacyGeminiBadReply
	}
	if *result.IsFalsePositive {
		return 0, result.Category, nil
	}
	return *result.Score, result.Category, nil
}

func (e *Engine) runDeepAnalysis(req *analysisRequest) (*deepAnalysisResult, error) {
	eventsData := make([]json.RawMessage, 0, len(req.events))
	for _, ev := range req.events {
		data, err := aiEventMetadata(ev)
		if err != nil {
			continue
		}
		eventsData = append(eventsData, data)
	}

	eventsJSON, err := json.Marshal(eventsData)
	if err != nil {
		return nil, fmt.Errorf("marshaling events: %w", err)
	}

	prompt := fmt.Sprintf(`You are an advanced cybersecurity threat analyst. Analyze these correlated security events and provide a deep threat assessment. Respond with ONLY a JSON object (no markdown).

Triage category: %s
Triage score: %.2f
Number of correlated events: %d

Events:
%s

Respond with:
{"threat_level": 0.0-1.0, "classification": "attack type", "summary": "2-3 sentence analysis", "attack_chain": "description of the attack progression if applicable", "recommendations": ["action1", "action2", "action3"]}

Be specific about the attack type, affected systems, and recommended mitigations.`, req.category, req.triageScore, len(req.events), string(eventsJSON))

	respText, err := e.callGemini(e.deepModel, prompt, 1024, legacyGeminiDeepSchema)
	if err != nil {
		return nil, err
	}

	var result deepAnalysisResult
	if json.Unmarshal([]byte(respText), &result) != nil ||
		result.ThreatLevel == nil || *result.ThreatLevel < 0 || *result.ThreatLevel > 1 ||
		strings.TrimSpace(result.Classification) == "" || strings.TrimSpace(result.Summary) == "" ||
		result.AttackChain == nil || result.Recommendations == nil {
		return nil, legacyGeminiBadReply
	}

	return &result, nil
}

// EventCorrelator tracks events across modules and detects attack patterns.
type EventCorrelator struct {
	mu     sync.RWMutex
	events []*core.SecurityEvent
	maxAge time.Duration
	maxLen int
}

type CorrelationPattern struct {
	Type        string
	Description string
	Confidence  float64
	Events      []*core.SecurityEvent
	Modules     []string
	EventCount  int
	ModuleCount int

	source patternSource
}

type patternSource struct {
	scope core.ReportScope
	ip    string
}

// maxCorrelated bounds the events in one report or request.
const maxCorrelated = 50

func newestEvents(events []*core.SecurityEvent) []*core.SecurityEvent {
	return events[max(0, len(events)-maxCorrelated):]
}

func NewEventCorrelator() *EventCorrelator {
	return &EventCorrelator{
		events: make([]*core.SecurityEvent, 0, 5000),
		maxAge: 10 * time.Minute,
		maxLen: 5000,
	}
}

func (c *EventCorrelator) Track(event *core.SecurityEvent) {
	c.mu.Lock()
	defer c.mu.Unlock()

	c.events = append(c.events, event)

	// Trim old events
	if len(c.events) > c.maxLen {
		c.events = c.events[len(c.events)-c.maxLen:]
	}
}

// Read-only advice may include local observations. Preserve the authority
// of every individual record and never use a correlation as a grant.
func correlationScope(e *core.SecurityEvent) (core.ReportScope, bool) {
	scope, ok := core.AdvisoryScope(e)
	scope.ObservationOnly = false
	return scope, ok
}

// GetCorrelated joins only within one reported tenant and sensor scope.
func (c *EventCorrelator) GetCorrelated(event *core.SecurityEvent) []*core.SecurityEvent {
	c.mu.RLock()
	defer c.mu.RUnlock()

	var correlated []*core.SecurityEvent
	window := 5 * time.Minute
	scope, valid := correlationScope(event)
	if !valid {
		return []*core.SecurityEvent{event}
	}

	for _, ev := range c.events {
		other, ok := correlationScope(ev)
		if !ok || scope != other || ev.ID == event.ID {
			continue
		}
		timeDiff := event.Timestamp.Sub(ev.Timestamp)
		if timeDiff < 0 {
			timeDiff = -timeDiff
		}
		if timeDiff > window {
			continue
		}

		// Correlate by source IP
		if event.SourceIP != "" && ev.SourceIP == event.SourceIP {
			correlated = append(correlated, ev)
			continue
		}

		// Correlate by destination IP
		if event.DestIP != "" && ev.DestIP == event.DestIP {
			correlated = append(correlated, ev)
			continue
		}
	}

	// Always include the original event
	correlated = append(correlated, event)

	return newestEvents(correlated)
}

// DetectPatterns looks for multi-module attack patterns in the event window.
func (c *EventCorrelator) DetectPatterns() []CorrelationPattern {
	c.mu.Lock()
	// Prune old events
	cutoff := time.Now().Add(-c.maxAge)
	fresh := make([]*core.SecurityEvent, 0, len(c.events))
	for _, ev := range c.events {
		if ev.Timestamp.After(cutoff) {
			fresh = append(fresh, ev)
		}
	}
	c.events = fresh
	c.mu.Unlock()

	c.mu.RLock()
	defer c.mu.RUnlock()

	if len(c.events) < 3 {
		return nil
	}

	// Group events by source IP
	byIP := make(map[patternSource][]*core.SecurityEvent)
	for _, ev := range c.events {
		if ev.SourceIP != "" {
			if scope, ok := correlationScope(ev); ok {
				key := patternSource{scope, ev.SourceIP}
				byIP[key] = append(byIP[key], ev)
			}
		}
	}

	var patterns []CorrelationPattern

	for key, events := range byIP {
		ip := key.ip
		if len(events) < 3 {
			continue
		}

		modules := make(map[string]bool)
		for _, ev := range events {
			modules[ev.Module] = true
		}

		// Multi-module activity from same IP is suspicious
		if len(modules) >= 2 {
			moduleList := make([]string, 0, len(modules))
			for m := range modules {
				moduleList = append(moduleList, m)
			}
			slices.Sort(moduleList)

			confidence := float64(len(modules)) / 5.0
			if confidence > 1.0 {
				confidence = 1.0
			}

			// Higher confidence if high-severity events are involved
			hasHighSeverity := false
			for _, ev := range events {
				if ev.Severity >= core.SeverityHigh {
					hasHighSeverity = true
					break
				}
			}
			if hasHighSeverity {
				confidence += 0.2
				if confidence > 1.0 {
					confidence = 1.0
				}
			}

			patternType := "multi_vector_attack"
			desc := fmt.Sprintf("Source IP %s triggered alerts across %d modules (%s) with %d events in the last %s",
				ip, len(modules), strings.Join(moduleList, ", "), len(events), c.maxAge)

			patterns = append(patterns, CorrelationPattern{
				Type:        patternType,
				Description: desc,
				Confidence:  confidence,
				Events:      newestEvents(events),
				source:      key,
				Modules:     moduleList,
				EventCount:  len(events),
				ModuleCount: len(modules),
			})
		}
	}

	return patterns
}

// Helper functions

func getStringSetting(settings map[string]interface{}, key, defaultVal string) string {
	if val, ok := settings[key]; ok {
		if s, ok := val.(string); ok {
			return s
		}
	}
	return defaultVal
}

func getIntSetting(settings map[string]interface{}, key string, defaultVal int) int {
	if val, ok := settings[key]; ok {
		switch v := val.(type) {
		case int:
			return v
		case float64:
			return int(v)
		}
	}
	return defaultVal
}
