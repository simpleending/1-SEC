package api

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/1sec-project/1sec/internal/collect"
	"github.com/1sec-project/1sec/internal/core"
	"github.com/1sec-project/1sec/internal/ingest"
	"github.com/1sec-project/1sec/internal/modules/aicontainment"
	"github.com/1sec-project/1sec/internal/modules/aiengine"

	"crypto/rand"
	"encoding/hex"
	"github.com/1sec-project/1sec/internal/modules/network"
	"github.com/1sec-project/1sec/internal/modules/tokenvault"
	"github.com/google/uuid"
	"github.com/rs/zerolog"
)

// Server is the 1SEC REST API server.
type Server struct {
	exposureRoute     operatorExplanationRoute
	exposureEpoch     string
	exposureImport    sync.Mutex
	engine            *core.Engine
	collectors        *collect.Manager
	server            *http.Server
	logger            zerolog.Logger
	shutdownRequested chan error
	lines             *ingest.LineReader
	shutdownOnce      sync.Once
	door              atomic.Pointer[door]
}

// NewServer creates a new API server.
func NewServer(engine *core.Engine) *Server {
	return NewServerWithCollectors(engine, nil)
}

// NewServerWithCollectors wires the embedded collectors into the readiness probe.
func NewServerWithCollectors(engine *core.Engine, collectors *collect.Manager) *Server {
	s := &Server{
		engine:            engine,
		collectors:        collectors,
		logger:            engine.Logger.With().Str("component", "api_server").Logger(),
		shutdownRequested: make(chan error, 1),
		lines:             ingest.NewLineReader(engine.Logger),
	}

	if engine.Config != nil && engine.Exposure != nil && engine.Config.Modules[aiengine.ModuleName].Enabled {
		cfg := engine.Config.Exposure
		settings := map[string]any{}
		for k, v := range engine.Config.GetModuleSettings(aiengine.ModuleName) {
			if k != "exposure_explain" {
				settings[k] = v
			}
		}
		settings["exposure_explain"] = cfg.Explanation
		if route := aiengine.NewExposureRoute(settings, cfg.Tenant); route != nil {
			var b [16]byte
			if _, e := rand.Read(b[:]); e == nil {
				s.exposureRoute = route
				s.exposureEpoch = hex.EncodeToString(b[:])
			}
		}
	}
	engine.SetLiveParts(s.liveParts)
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/ui-access", s.handleDashboardAccess)

	// ── Read-only endpoints (safe for dashboards) ───────────────────
	mux.HandleFunc("/api/v1/status", s.handleStatus)
	for k, handler := range map[string]http.HandlerFunc{"": s.handleExposure, "/findings": s.handleExposurePage, "/components": s.handleExposurePage, "/explain": s.handleExposureExplain, "/decisions": s.handleExposureDecision, "/inventory": s.handleExposureImport, "/advisories": s.handleExposureImport} {
		mux.HandleFunc(exposurePath+k, s.protectExposure(handler))
	}
	mux.HandleFunc("/api/v1/modules", s.handleModules)
	mux.HandleFunc("/api/v1/apis", s.handleAPIRoutes)
	mux.HandleFunc("/api/v1/alerts", s.handleAlerts)
	mux.HandleFunc("/api/v1/alerts/", s.handleAlertByID)
	mux.HandleFunc("/api/v1/config", s.handleConfig)
	mux.HandleFunc("/api/v1/logs", s.handleLogs)
	mux.HandleFunc("/api/v1/live", s.handleLive)
	mux.HandleFunc("/api/v1/correlator", s.handleCorrelator)
	mux.HandleFunc("/api/v1/people", s.handlePeople)
	mux.HandleFunc("/api/v1/computers", s.handleComputers)
	mux.HandleFunc("/api/v1/threats", s.handleThreats)
	mux.HandleFunc("/api/v1/rust", s.handleRustStatus)
	mux.HandleFunc("/api/v1/enforce/status", s.handleEnforceStatus)
	mux.HandleFunc("/api/v1/enforce/policies", s.handleEnforcePolicies)
	mux.HandleFunc("/api/v1/enforce/history", s.handleEnforceHistory)
	mux.HandleFunc("/api/v1/enforce/approvals/pending", s.handleEnforceApprovalsPending)
	mux.HandleFunc("/api/v1/enforce/approvals/history", s.handleEnforceApprovalsHistory)
	mux.HandleFunc("/api/v1/enforce/approvals/stats", s.handleEnforceApprovalsStats)
	mux.HandleFunc("/api/v1/enforce/webhooks/stats", s.handleEnforceWebhookStats)
	mux.HandleFunc("/api/v1/enforce/webhooks/dead-letters", s.handleEnforceWebhookDeadLetters)
	mux.HandleFunc("/api/v1/enforce/config", s.handleEnforceConfig)
	mux.HandleFunc("/api/v1/enforce/batching/stats", s.handleEnforceBatching)
	mux.HandleFunc("/api/v1/enforce/escalations/stats", s.handleEscalationStatus)
	mux.HandleFunc(blockListPath, s.handleBlockList)
	mux.HandleFunc("/api/v1/enforce/chains", s.handleEnforceChains)
	mux.HandleFunc("/api/v1/enforce/chains/records", s.handleEnforceChainRecords)
	mux.HandleFunc("/api/v1/metrics", s.handleMetrics)
	mux.HandleFunc(prometheusPath, s.handlePrometheus)
	mux.HandleFunc("/api/v1/event-schemas", s.handleEventSchemas)
	mux.HandleFunc(openAPIPath, s.handleOpenAPI)
	mux.HandleFunc("/api/v1/archive/status", s.handleArchiveStatus)
	mux.HandleFunc("/api/v1/audit/status", s.handleAuditStatus)
	mux.HandleFunc("/api/v1/escalation/status", s.handleEscalationStatus)
	mux.HandleFunc("/api/v1/token-vault/status", s.handleTokenVaultStatus)
	mux.HandleFunc("/health", s.handleHealth)
	mux.HandleFunc("/live", s.handleLiveness)

	// ── Mutating endpoints (require write scope) ────────────────────
	mux.HandleFunc("/api/v1/alerts/clear", s.handleAlertsClear)
	mux.HandleFunc("/api/v1/alerts/reviews", s.handleAlertReviews)
	mux.HandleFunc(exceptionsPath, s.handleAlertExceptions)
	mux.HandleFunc(incidentsPath, s.handleIncidents)
	mux.HandleFunc(incidentsPath+"/", s.handleIncidentByID)
	mux.HandleFunc(exceptionsPath+"/", s.handleAlertExceptionByID)
	mux.HandleFunc("/api/v1/events", s.handleEvents)
	mux.HandleFunc(linesPath, s.handleLines)
	mux.HandleFunc(chatCheckPath, s.handleChatCheck)
	mux.HandleFunc(askPath, s.handleAsk)
	mux.HandleFunc(liteLLMPath, s.handleLiteLLM)
	mux.HandleFunc("/api/v1/sensors", s.handleSensors)
	mux.HandleFunc("/api/v1/sensors/", s.handleSensorAction)
	mux.HandleFunc("/api/v1/operators", s.handleOperators)
	mux.HandleFunc("/api/v1/operators/me", s.handleOperatorMe)
	mux.HandleFunc("/api/v1/operators/", s.handleOperatorAction)
	mux.HandleFunc("/api/v1/access/holds", s.handleGatewayHolds)
	mux.HandleFunc("/api/v1/agents", s.handleAgents)
	mux.HandleFunc(agentCallPath, s.handleAgentCall)
	mux.HandleFunc("/api/v1/agents/pause", s.handleAgentPause)
	mux.HandleFunc("/api/v1/agents/resume", s.handleAgentResume)
	mux.HandleFunc("/api/v1/devices", s.handleDevices)
	mux.HandleFunc("/api/v1/devices/accept", s.handleDeviceContacts)
	mux.HandleFunc("/api/v1/devices/forget", s.handleDeviceContacts)
	mux.HandleFunc("/api/v1/access/check", s.handleManagementAccessCheck)
	mux.HandleFunc("/api/v1/enforce/policies/", s.handleEnforcePolicyAction)
	mux.HandleFunc("/api/v1/enforce/dry-run/", s.handleEnforceDryRun)
	mux.HandleFunc("/api/v1/enforce/test/", s.handleEnforceTest)
	mux.HandleFunc("/api/v1/enforce/approve/", s.handleEnforceApprove)
	mux.HandleFunc("/api/v1/enforce/reject/", s.handleEnforceReject)
	mux.HandleFunc("/api/v1/enforce/rollback/", s.handleEnforceRollback)
	mux.HandleFunc(blockPath, s.handleEnforceBlock)
	mux.HandleFunc("/api/v1/enforce/webhooks/retry/", s.handleEnforceWebhookRetry)
	mux.HandleFunc("/api/v1/passwords/check", s.handlePasswordCheck)
	mux.HandleFunc("/api/v1/token-vault/exchange", s.handleTokenVaultExchange)
	mux.HandleFunc("/api/v1/shutdown", s.handleShutdown)
	mux.HandleFunc("/api/v1/config/reload", s.handleConfigReload)

	// Build middleware chain: CORS -> logging -> rate limit -> auth -> handler
	checked := s.auditReceiverMiddleware(s.auditDenials(s.operatorAuthMiddleware(s.auditMutation(mux), authMiddleware(s.auditMutation(mux), engine.Config, s.logger, engine.Sensors))))
	handler := corsMiddleware(
		loggingMiddleware(
			ownRates(checked, rateLimitMiddleware(
				blockListPassword(checked),
				100, // 100 requests per second per IP
			)),
			s.logger,
		),
		engine.Config.Server.CORSOrigins,
	)

	s.server = &http.Server{
		Addr:         net.JoinHostPort(strings.Trim(engine.Config.Server.Host, "[]"), strconv.Itoa(engine.Config.Server.Port)),
		Handler:      responsePolicy(handler),
		ReadTimeout:  15 * time.Second,
		WriteTimeout: 15 * time.Second,
		IdleTimeout:  60 * time.Second,
	}

	return s
}

// Start begins serving the API.
func (s *Server) Start() error {
	s.logger.Info().Str("addr", s.server.Addr).Msg("API server starting")
	if s.engine.Config.AuthEnabled() {
		s.logger.Info().
			Bool("named_operators", s.engine.Config.Operators.Enabled).
			Bool("require_named", s.engine.Config.Operators.RequireNamed).
			Int("write_keys", len(s.engine.Config.Server.APIKeys)).
			Int("read_only_keys", len(s.engine.Config.Server.ReadOnlyKeys)).
			Msg("API authentication enabled")
	} else if s.engine.Config.OpenReadAllowed() {
		s.logger.Warn().Msg("API running in open read mode - mutating endpoints are blocked; set api_keys/read_only_keys before exposing beyond trusted local access")
	} else {
		s.logger.Warn().Msg("API has no keys and is bound to a non-loopback host - only /health is accessible until api_keys/read_only_keys are configured or allow_unauthenticated_read is enabled")
	}
	tlsEnabled := s.engine.Config.Server.TLSCert != "" || s.engine.Config.Server.TLSKey != ""
	if tlsEnabled {
		cert, err := tls.LoadX509KeyPair(s.engine.Config.Server.TLSCert, s.engine.Config.Server.TLSKey)
		if err != nil {
			return fmt.Errorf("loading API TLS key pair: %w", err)
		}
		s.server.TLSConfig = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	}
	gate, err := newDoor(s.engine, s.logger, s.requestShutdown)
	if err != nil {
		return err
	}
	listener, err := net.Listen("tcp", s.server.Addr)
	if err != nil {
		return fmt.Errorf("listening for API requests: %w", err)
	}
	if gate != nil {
		if err := gate.start(); err != nil {
			_ = listener.Close()
			return err
		}
		s.door.Store(gate)
	}
	go func() {
		var serveErr error
		if tlsEnabled {
			serveErr = s.server.ServeTLS(listener, "", "")
		} else {
			serveErr = s.server.Serve(listener)
		}
		if serveErr != http.ErrServerClosed {
			s.requestShutdown(fmt.Errorf("serving API requests: %w", serveErr))
		}
	}()
	return nil
}

// ShutdownRequested reports an authorized stop or an API serving error.
func (s *Server) ShutdownRequested() <-chan error { return s.shutdownRequested }

func (s *Server) requestShutdown(err error) {
	s.shutdownOnce.Do(func() {
		s.shutdownRequested <- err
		close(s.shutdownRequested)
	})
}

// Stop gracefully shuts down the API server.
func (s *Server) Stop() error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return errors.Join(s.door.Load().stop(), s.server.Shutdown(ctx))
}

func (s *Server) handleLiveness(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "alive"})
}

// Health is readiness; liveness must not restart a process merely because its
// archive storage or broker is temporarily unavailable.
func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed")
		return
	}

	checks := make(map[string]interface{})
	healthy := true
	if s.engine.Config.Audit.Enabled {
		ready := s.engine.Audit != nil && s.engine.Audit.Status().Ready
		checks["durable_audit_ready"] = ready
		if !ready {
			healthy = false
		}
	}
	if s.engine.Config.AuditReceiver.Enabled {
		ready := s.engine.AuditReceiver != nil && s.engine.AuditReceiver.Ready()
		checks["audit_receiver_ready"] = ready
		if !ready {
			healthy = false
		}
	}
	if s.engine.Config.Operators.Enabled {
		ready := s.engine.Operators != nil && s.engine.Operators.Ready()
		checks["operator_identity_ready"] = ready
		if !ready {
			healthy = false
		}
	}
	if s.engine.Config.Sensors.Enabled {
		ready := s.engine.Sensors != nil && s.engine.Sensors.Ready()
		checks["sensor_identity_ready"] = ready
		if !ready {
			healthy = false
		}
	}

	if cfg := s.engine.Config.Collectors; cfg.Enabled {
		expected := 0
		for _, source := range cfg.Sources {
			if source.Type == "github" {
				expected++
			}
		}
		if expected > 0 {
			// This external feed is not a service-routing dependency. Keep
			// accepting unrelated telemetry while making its blind spots visible.
			checks["github_workflow_polls"] = s.collectors.GitHubPollHealth(expected)
		}
	}

	// An unstarted/disconnected event bus cannot provide defensive coverage.
	if s.engine.Bus != nil {
		busOK := s.engine.Bus.IsConnected()
		checks["bus_connected"] = busOK
		if !busOK {
			healthy = false
		}
		if err := s.engine.Bus.StorageError(); err != nil {
			checks["event_store"] = "failed" // anybody may ask; the log says why
			healthy = false
		}
	} else {
		checks["bus_connected"] = false
		healthy = false
	}

	// Check modules registered
	moduleCount := s.engine.Registry.ActiveCount()
	checks["modules_running"] = moduleCount
	expected := 0
	for _, mod := range s.engine.Registry.All() {
		if s.engine.Config.IsModuleEnabled(mod.Name()) {
			expected++
		}
	}
	checks["modules_expected"] = expected
	if moduleCount != expected {
		healthy = false
	}
	if stuck := s.engine.Registry.Stuck(); len(stuck) > 0 {
		checks["modules_stuck"] = stuck
		healthy = false
	}

	// Check archiver if enabled
	if s.engine.Config.Archive.Enabled {
		if s.engine.Archiver != nil && s.engine.Archiver.Ready() {
			checks["archiver"] = "running"
		} else {
			checks["archiver"] = "failed"
			healthy = false
		}
	}
	if s.engine.Config.RustEngine.Enabled {
		rust := s.rustRuntimeHealth()
		if rust.Supervisor.ProcessRunning {
			checks["rust_process"] = "running"
		} else {
			checks["rust_process"] = "not_running"
		}
		checks["rust_readiness"] = rust.Readiness
		if rust.Readiness != "receiver_attached" {
			healthy = false
		}
	}

	// Check enforcement if enabled
	if s.engine.Config.Enforcement != nil && s.engine.Config.Enforcement.Enabled {
		if s.engine.ResponseEngine != nil {
			checks["enforcement"] = "running"
		} else {
			checks["enforcement"] = "failed"
			healthy = false
		}
	}

	status := "healthy"
	httpStatus := http.StatusOK
	if !healthy {
		status = "degraded"
		httpStatus = http.StatusServiceUnavailable
	}

	checks["status"] = status
	checks["timestamp"] = time.Now().UTC()

	writeJSON(w, httpStatus, checks)
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed")
		return
	}

	modules := make([]map[string]interface{}, 0)
	for _, mod := range s.engine.Registry.All() {
		modInfo := map[string]interface{}{
			"name":        mod.Name(),
			"description": mod.Description(),
			"enabled":     s.engine.Config.IsModuleEnabled(mod.Name()),
		}
		if types := mod.EventTypes(); len(types) > 0 {
			modInfo["event_types"] = types
		} else {
			modInfo["event_types"] = "all"
		}
		addInputSummary(modInfo, mod)
		modInfo["activity"] = s.engine.Registry.Activity(mod.Name())
		modules = append(modules, modInfo)
	}

	rustEngineStatus := "disabled"
	if s.engine.Config.RustEngine.Enabled {
		if s.engine.RustSidecar != nil && s.engine.RustSidecar.Running() {
			rustEngineStatus = "running"
		} else {
			rustEngineStatus = "enabled_not_running"
		}
	}

	enforcementInfo := map[string]interface{}{
		"enabled":  false,
		"dry_run":  false,
		"preset":   "",
		"blocking": s.engine.Blocking(),
	}
	if s.engine.Config.Enforcement != nil && s.engine.Config.Enforcement.Enabled {
		enforcementInfo["enabled"] = true
		enforcementInfo["dry_run"] = s.engine.Config.Enforcement.GetDryRun()
		enforcementInfo["preset"] = s.engine.Config.Enforcement.Preset
	}

	cloudStatus := "disabled"
	if s.engine.Config.Cloud.Enabled && s.engine.Config.Cloud.APIKey != "" {
		cloudStatus = "reporting"
	}

	var alertWebhooks any
	if s.engine.AlertWebhooks != nil {
		alertWebhooks = s.engine.AlertWebhooks.Stats()
	}
	reply := map[string]interface{}{
		"alert_webhooks":   alertWebhooks,
		"alert_exceptions": s.engine.Pipeline.Exceptions().Status(),
		"incidents":        s.engine.Incidents.Status(),
		"custom_rules":     s.engine.RulesStatus(),
		"version":          core.Version,
		"status":           "running",
		"uptime_secs":      int64(s.engine.Uptime().Seconds()),
		"bus_connected":    s.engine.Bus != nil && s.engine.Bus.IsConnected(),
		"modules_total":    s.engine.Registry.Count(),
		"gateway_holds":    s.holdSummary(),
		"file_readers":     s.collectors.FileEvidence(),
		"remote_sources":   s.collectors.RemotePolls(),
		"alerts_total":     s.engine.Pipeline.Count(),
		"alerts_open":      s.engine.Pipeline.OpenAlerts(),
		"rust_engine":      rustEngineStatus,
		"enforcement":      enforcementInfo,
		"cloud":            cloudStatus,
		"modules":          modules,
		"timestamp":        time.Now().UTC(),

		"file_source_coverage": s.collectors.SourceCoverage(s.engine.Config.Collectors, time.Now()),
	}
	if s.engine.AlertOutputs != nil {
		reply["alert_outputs"] = s.engine.AlertOutputs.Stats()
	}
	if s.engine.People != nil {
		reply["people_high_risk"] = s.engine.People.Look()
	}
	if s.engine.Computers != nil {
		reply["computers_high_risk"] = s.engine.Computers.Look()
	}
	if door := s.door.Load().status(); door != nil {
		reply["web_door"] = door
	}
	if x := s.explainer(); x != nil {
		reply["alert_explain"] = x.Counts()
	}
	if logs := s.collectors.WindowsLogs(); logs != nil {
		reply["windows_logs"] = logs
	}
	if watch := s.engine.SourceWatchStatus(); watch != nil {
		reply["source_watch"] = watch
	}
	if alive := s.engine.AliveStatus(); alive != nil {
		reply["alive_call"] = alive
	}
	reply["last_stop_unclean"] = s.engine.UncleanStop()
	if hostCheck := s.engine.HostCheckStatus(); hostCheck != nil {
		reply["host_check"] = hostCheck
	}
	if aws := s.collectors.AWSPosture(); aws != nil {
		reply["aws_posture"] = aws
	}
	if clusters := s.collectors.ClusterPosture(); clusters != nil {
		reply["cluster_posture"] = clusters
	}
	writeJSON(w, http.StatusOK, reply)
}

// handleAPIRoutes lists the routes of the protected application that answered.
func (s *Server) handleAPIRoutes(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed")
		return
	}
	for _, mod := range s.engine.Registry.All() {
		if reporter, ok := mod.(core.APIRouteReporter); ok && s.engine.Config.IsModuleEnabled(mod.Name()) {
			writeJSON(w, http.StatusOK, reporter.APIRoutes())
			return
		}
	}
	writeError(w, http.StatusNotFound, "not_found", "the module api_fortress is off")
}

func addInputSummary(info map[string]interface{}, mod core.Module) {
	if reporter, ok := mod.(core.InputReporter); ok {
		info["input_summary"] = reporter.InputSummary()
	}
}

func (s *Server) handleModules(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed")
		return
	}

	modules := make([]map[string]interface{}, 0)
	for _, mod := range s.engine.Registry.All() {
		modInfo := map[string]interface{}{
			"name":        mod.Name(),
			"description": mod.Description(),
			"enabled":     s.engine.Config.IsModuleEnabled(mod.Name()),
		}
		addInputSummary(modInfo, mod)
		modInfo["activity"] = s.engine.Registry.Activity(mod.Name())
		if reporter, ok := mod.(core.EvidenceReporter); ok && s.engine.Config.IsModuleEnabled(mod.Name()) {
			modInfo["evidence"] = reporter.Evidence()
		}
		modules = append(modules, modInfo)
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"modules": modules,
		"total":   len(modules),
	})
}

func (s *Server) handleAlerts(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed")
		return
	}

	if isAlertSearch(r) {
		s.searchAlerts(w, r)
		return
	}
	limitStr := r.URL.Query().Get("limit")
	limit := 100
	if limitStr != "" {
		if l, err := strconv.Atoi(limitStr); err == nil && l > 0 {
			limit = l
		}
	}

	severityStr := r.URL.Query().Get("min_severity")
	minSeverity := core.SeverityInfo
	switch severityStr {
	case "LOW":
		minSeverity = core.SeverityLow
	case "MEDIUM":
		minSeverity = core.SeverityMedium
	case "HIGH":
		minSeverity = core.SeverityHigh
	case "CRITICAL":
		minSeverity = core.SeverityCritical
	}

	alerts := s.engine.Pipeline.GetAlerts(minSeverity, limit)
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"alerts": alerts,
		"total":  len(alerts),
	})
}

func (s *Server) handleConfig(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed")
		return
	}
	writeJSON(w, http.StatusOK, core.RedactConfig(s.engine.Config))
}

func (s *Server) handleIngestEvent(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed")
		return
	}

	var event core.SecurityEvent
	principal, sensorRequest := r.Context().Value(sensorContextKey{}).(core.SensorInfo)
	if s.engine.Config.Sensors.RequireSensorIngest && !sensorRequest {
		writeError(w, http.StatusForbidden, "sensor_required", "this engine requires individual sensor credentials for HTTP events")
		return
	}
	maxBody := int64(1 << 20)
	if sensorRequest {
		maxBody = 64 << 10
	}
	// Limit body size to 1MB to prevent memory abuse
	r.Body = http.MaxBytesReader(w, r.Body, maxBody)
	decoder := json.NewDecoder(r.Body)
	if err := decoder.Decode(&event); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid event JSON: " + err.Error()})
		return
	}
	if decoder.Decode(new(interface{})) != io.EOF {
		writeError(w, http.StatusBadRequest, "invalid_event", "expected exactly one event")
		return
	}

	if event.ID == "" {
		event.ID = "ext-" + uuid.NewString()
	}
	reportedEventTime := event.Timestamp // capture before the existing HTTP fallback
	if event.Timestamp.IsZero() {
		event.Timestamp = time.Now().UTC()
	}
	if event.Source == "" {
		event.Source = "external"
	}
	delete(event.Details, "audit_record") // only our own log readers may say this
	delete(event.Details, core.WebDoorMark)

	// Reject events with no type — they can't be routed to any module
	if event.Type == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "event 'type' is required"})
		return
	}
	if sensorRequest {
		if err := s.engine.Sensors.BindEvent(principal, &event); err != nil {
			writeError(w, http.StatusForbidden, "sensor_scope", "event is outside the active sensor grant")
			return
		}
	} else if event.Sensor != nil || strings.HasPrefix(event.Source, "sensor/") || strings.HasPrefix(event.ID, "sensor-") {
		writeError(w, http.StatusForbidden, "sensor_required", "sensor provenance requires an individual sensor credential")
		return
	}

	// Validate event against canonical schema — warn on missing required keys
	// but still accept the event (graceful degradation).
	if missing := core.ValidateEvent(&event); len(missing) > 0 {
		s.logger.Warn().
			Str("event_type", event.Type).
			Strs("missing_keys", missing).
			Msg("event missing recommended Details keys — detection quality may be reduced")
	}

	if err := s.engine.Bus.PublishEvent(&event); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to publish event"})
		return
	}

	if sensorRequest {
		s.engine.Sensors.ObserveBrokerAck(&event, reportedEventTime)
	}
	if sensorRequest && s.engine.Exposure != nil && (event.Type == "firmware_check" || event.Type == "firmware_update") {
		s.engine.Exposure.ObserveFirmware(principal.ID, event.Details)
	}
	writeJSON(w, http.StatusAccepted, map[string]string{
		"status":   "accepted",
		"event_id": event.ID,
	})
}

func (s *Server) handleShutdown(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{
		"status":  "shutting_down",
		"message": "1SEC engine is shutting down gracefully",
	})
	s.logger.Info().Msg("shutdown requested via API")
	s.requestShutdown(nil)
}

// handleConfigReload reports that configuration activation requires restart.
func (s *Server) handleConfigReload(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed")
		return
	}

	configPath := s.engine.GetConfigPath()
	changes, err := core.ReloadConfig(s.engine, configPath, s.logger)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]interface{}{
			"error":   "reload failed",
			"details": err.Error(),
		})
		return
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"status":  "reloaded",
		"changes": changes,
	})
}

// handleAlertByID handles GET/PATCH on /api/v1/alerts/{id}
func (s *Server) handleAlertByID(w http.ResponseWriter, r *http.Request) {
	// Extract alert ID from path: /api/v1/alerts/{id}
	path := strings.TrimPrefix(r.URL.Path, "/api/v1/alerts/")
	alertID := strings.TrimSuffix(path, "/")
	if id, ok := strings.CutSuffix(alertID, explainSuffix); ok {
		s.handleAlertExplain(w, r, id)
		return
	}
	if alertID == "" {
		writeError(w, http.StatusBadRequest, "alert_id_required", "an alert ID is required")
		return
	}

	switch r.Method {
	case http.MethodGet:
		alert := s.engine.Pipeline.GetAlertByID(alertID)
		if alert == nil {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "alert not found"})
			return
		}
		if s.engine.Reviews != nil {
			writeJSON(w, http.StatusOK, reviewedAlert{alert, s.engine.Reviews.For(alertID)})
			return
		}
		writeJSON(w, http.StatusOK, alert)

	case http.MethodPatch:
		var body struct {
			Status string `json:"status"`
			Note   string `json:"note"`
		}
		limited := io.LimitReader(r.Body, 1<<16) // 64KB limit for status updates
		if err := json.NewDecoder(limited).Decode(&body); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON: " + err.Error()})
			return
		}
		status, ok := core.ParseAlertStatus(body.Status)
		if !ok {
			writeJSON(w, http.StatusBadRequest, map[string]string{
				"error": "invalid status — use OPEN, ACKNOWLEDGED, RESOLVED, or FALSE_POSITIVE",
			})
			return
		}
		if code, err := s.saveReview(r, alertID, status, body.Note); err != nil {
			writeJSON(w, code, map[string]string{"error": err.Error()})
			return
		}
		alert, found := s.engine.Pipeline.UpdateAlertStatus(alertID, status)
		if !found {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "alert not found"})
			return
		}
		writeJSON(w, http.StatusOK, alert)

	case http.MethodDelete:
		deleted := s.engine.Pipeline.DeleteAlert(alertID)
		if !deleted {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "alert not found"})
			return
		}
		if s.engine.Escalation != nil {
			s.engine.Escalation.Acknowledge(alertID)
		}
		writeJSON(w, http.StatusOK, map[string]string{"status": "deleted", "id": alertID})

	default:
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed")
	}
}

// handleAlertsClear handles POST /api/v1/alerts/clear
func (s *Server) handleAlertsClear(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed")
		return
	}
	count := s.engine.Pipeline.ClearAlerts()
	if s.engine.Escalation != nil {
		s.engine.Escalation.Clear()
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"status":  "cleared",
		"cleared": count,
	})
}

// handleLogs streams recent log entries. The engine logs are captured in a ring buffer.
func (s *Server) handleLogs(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed")
		return
	}

	limitStr := r.URL.Query().Get("limit")
	limit := 100
	if limitStr != "" {
		if l, err := strconv.Atoi(limitStr); err == nil && l > 0 {
			limit = l
		}
	}

	entries := core.RedactLogEntries(s.engine.GetLogEntries(limit), s.engine.Config)
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"logs":  entries,
		"total": len(entries),
	})
}

// handleLive returns the picture an opted-in hosted dashboard also shows.
func (s *Server) handleLive(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, s.engine.LiveView(true))
}

// liveParts reports engine parts that the core package cannot see.
func (s *Server) liveParts() map[string]any {
	parts := map[string]any{"token vault": "off"}
	if s.engine.Config != nil {
		coverage := s.collectors.SourceCoverage(s.engine.Config.Collectors, time.Now())
		parts["file sources"] = map[string]any{"state": coverage.State, "expected": coverage.Expected, "sources": coverage.Rows}
	}
	if polls := s.collectors.RemotePolls(); len(polls) > 0 {
		parts["remote sources"] = polls
	}
	if logs := s.collectors.WindowsLogs(); logs != nil {
		parts["windows logs"] = logs
	}
	if s.engine.Correlator != nil {
		status := s.engine.Correlator.Status()
		parts["correlation"] = map[string]any{"active_sources": status.ActiveSources, "active_links": status.ActiveLinks, "attack_chains_known": status.ChainCount}
	}
	parts["workload holds"] = map[string]any{"active": len(s.holdSummary())}
	if vault := s.getTokenVault(); vault != nil {
		parts["token vault"] = map[string]any{"configured": vault.IsConfigured()}
	}
	return parts
}

func (s *Server) handleCorrelator(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed")
		return
	}
	if s.engine.Correlator == nil {
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"status": "not_started",
		})
		return
	}
	writeJSON(w, http.StatusOK, s.engine.Correlator.Status())
}

func (s *Server) handleThreats(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed")
		return
	}

	// Find the network_guardian module and get its IP reputation data
	var threats []network.IPThreatInfo
	for _, mod := range s.engine.Registry.All() {
		if mod.Name() == "network_guardian" {
			if g, ok := mod.(*network.Guardian); ok {
				rep := g.GetIPReputation()
				if rep != nil {
					threats = rep.AllThreats()
				}
			}
			break
		}
	}

	if threats == nil {
		threats = []network.IPThreatInfo{}
	}

	blocked := 0
	for _, t := range threats {
		if t.Blocked {
			blocked++
		}
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"threats":       threats,
		"total":         len(threats),
		"blocked_count": blocked,
	})
}

// Report observable links, not implied scan coverage. Process liveness and
// untested native capture are distinct from an attached result receiver.
type rustRuntimeHealth struct {
	Supervisor          core.RustSidecarStatus     `json:"supervisor"`
	Delivery            core.RustMatchBridgeStatus `json:"delivery"`
	Readiness           string                     `json:"readiness"`
	CaptureRequested    bool                       `json:"capture_requested"`
	CaptureVerification string                     `json:"capture_verification"`
}

func describeRustRuntime(enabled, captureRequested, busConnected bool, process core.RustSidecarStatus, delivery core.RustMatchBridgeStatus) rustRuntimeHealth {
	state := rustRuntimeHealth{
		Supervisor: process, Delivery: delivery, CaptureVerification: "not_requested",
	}
	if !enabled {
		state.Supervisor.State = core.RustSidecarDisabled
		state.Delivery.State = "disabled"
		state.Readiness = "disabled"
		return state
	}
	if state.Supervisor.State == "" {
		state.Supervisor.State = core.RustSidecarUnavailable
	}
	if state.Delivery.State == "" {
		state.Delivery.State = "not_started"
	}
	if captureRequested {
		state.CaptureRequested = true
		state.CaptureVerification = "unverified"
	}
	switch {
	case !process.ProcessRunning || process.State != core.RustSidecarRunning:
		state.Readiness = "process_not_ready"
	case !busConnected:
		state.Readiness = "broker_unavailable"
	case delivery.State == "verification_pending" || delivery.State == "attachment_unverified":
		state.Readiness = "match_receiver_unverified"
	case delivery.State != "attached":
		state.Readiness = "match_receiver_unavailable"
	case delivery.AlertStoreUnavailable:
		state.Readiness = "alert_store_degraded"
	default:
		state.Readiness = "receiver_attached"
	}
	return state
}

func (s *Server) rustRuntimeHealth() rustRuntimeHealth {
	var process core.RustSidecarStatus
	var delivery core.RustMatchBridgeStatus
	if s.engine.RustSidecar != nil {
		process = s.engine.RustSidecar.Status()
	}
	if s.engine.RustMatchBridge != nil {
		delivery = s.engine.RustMatchBridge.Status()
	}
	cfg := s.engine.Config.RustEngine
	return describeRustRuntime(cfg.Enabled, cfg.Capture.Enabled,
		s.engine.Bus != nil && s.engine.Bus.IsConnected(), process, delivery)
}

func (s *Server) handleRustStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed")
		return
	}

	runtime := s.rustRuntimeHealth()
	status := map[string]interface{}{
		"enabled": s.engine.Config.RustEngine.Enabled,
		"runtime": runtime,
	}

	if !s.engine.Config.RustEngine.Enabled {
		status["status"] = "disabled"
	} else if runtime.Supervisor.ProcessRunning {
		status["status"] = "running"
		status["binary"] = s.engine.Config.RustEngine.Binary
		status["workers"] = s.engine.Config.RustEngine.Workers
		status["buffer_size"] = s.engine.Config.RustEngine.BufferSize
		status["aho_corasick"] = s.engine.Config.RustEngine.AhoCorasickPrefilter
		status["capture_enabled"] = s.engine.Config.RustEngine.Capture.Enabled
		if s.engine.Config.RustEngine.Capture.Enabled {
			status["capture_interface"] = s.engine.Config.RustEngine.Capture.Interface
		}
	} else {
		status["status"] = "stopped"
	}

	writeJSON(w, http.StatusOK, status)
}

// ---------------------------------------------------------------------------
// Metrics & Schema endpoints
// ---------------------------------------------------------------------------

// handleMetrics returns bus + routing metrics for observability.
func (s *Server) handleMetrics(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed")
		return
	}

	var busMetrics map[string]int64
	if s.engine.Bus != nil {
		busMetrics = s.engine.Bus.GetMetrics()
	} else {
		busMetrics = map[string]int64{}
	}
	routingMetrics := s.engine.Registry.GetMetrics()

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"bus":     busMetrics,
		"routing": routingMetrics,
	})
}

// handleEventSchemas returns the canonical event type spec so adapters and
// users know exactly what Details keys each event type expects.
func (s *Server) handleEventSchemas(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed")
		return
	}

	// Optional filter by category
	category := r.URL.Query().Get("category")
	schemas := core.CanonicalEventSchemas()

	if category != "" {
		filtered := make([]core.EventSchema, 0)
		for _, s := range schemas {
			if s.Category == category {
				filtered = append(filtered, s)
			}
		}
		schemas = filtered
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"version": core.Version,
		"schemas": schemas,
		"total":   len(schemas),
	})
}

// handleArchiveStatus returns cold archiver metrics.
func (s *Server) handleArchiveStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed")
		return
	}

	if s.engine.Archiver == nil {
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"enabled": false,
			"status":  "disabled",
		})
		return
	}

	writeJSON(w, http.StatusOK, s.engine.Archiver.Status())
}

// handleEscalationStatus returns escalation manager state.
func (s *Server) handleEscalationStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed")
		return
	}

	if s.engine.Escalation == nil {
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"enabled": false,
			"status":  "disabled",
		})
		return
	}

	writeJSON(w, http.StatusOK, s.engine.Escalation.Stats())
}

// ---------------------------------------------------------------------------
// Middleware
// ---------------------------------------------------------------------------

func writeJSON(w http.ResponseWriter, status int, data interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(data)
}

// writeError writes a structured JSON error response. Replaces http.Error()
// calls so all error responses are consistent JSON with error code.
func writeError(w http.ResponseWriter, status int, code, message string) {
	writeJSON(w, status, map[string]interface{}{
		"error":  message,
		"code":   code,
		"status": status,
	})
}

// decodeJSONBody accepts one complete JSON value within a 64 KiB request body.
func decodeJSONBody(w http.ResponseWriter, r *http.Request, dst interface{}) error {
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	decoder := json.NewDecoder(r.Body)
	if err := decoder.Decode(dst); err != nil {
		return err
	}
	if err := decoder.Decode(new(json.RawMessage)); err != io.EOF {
		return fmt.Errorf("expected exactly one JSON value within 64 KiB")
	}
	return nil
}

// mutatingPaths lists URL path prefixes that require write-scope API keys.
var mutatingPaths = map[string]bool{
	"/api/v1/access/check":            true,
	"/api/v1/events":                  true,
	linesPath:                         true,
	chatCheckPath:                     true,
	askPath:                           true,
	liteLLMPath:                       true,
	"/api/v1/alerts/clear":            true,
	"/api/v1/shutdown":                true,
	"/api/v1/config/reload":           true,
	"/api/v1/enforce/policies/":       true,
	"/api/v1/enforce/dry-run/":        true,
	"/api/v1/enforce/test/":           true,
	"/api/v1/enforce/approve/":        true,
	"/api/v1/enforce/reject/":         true,
	"/api/v1/enforce/rollback/":       true,
	blockPath:                         true,
	"/api/v1/enforce/webhooks/retry/": true,
	"/api/v1/passwords/check":         true,
	"/api/v1/token-vault/exchange":    true,
	"/api/v1/agents/":                 true,
}

// isMutatingPath returns true if the request path requires write scope.
func isMutatingPath(path, method string) bool {
	if path == "/api/v1/access/holds" {
		return method != http.MethodGet
	}
	if path == "/api/v1/operators" || strings.HasPrefix(path, "/api/v1/operators/") {
		return path != "/api/v1/operators/me"
	}
	if (path == "/api/v1/sensors" || strings.HasPrefix(path, "/api/v1/sensors/")) && method != http.MethodGet && method != http.MethodHead {
		return true
	}
	if path == exceptionsPath || strings.HasPrefix(path, exceptionsPath+"/") || path == incidentsPath || strings.HasPrefix(path, incidentsPath+"/") {
		return method != http.MethodGet
	}
	// DELETE and PATCH on alerts are mutating
	if strings.HasPrefix(path, "/api/v1/alerts/") && (method == http.MethodDelete || method == http.MethodPatch) {
		return true
	}
	// Asking a model costs money and time, and shares what an alert says.
	if isExplainPath(path) {
		return true
	}
	// POST to enforce/config is mutating, GET is not
	if path == "/api/v1/enforce/config" && method == http.MethodPost {
		return true
	}
	for prefix := range mutatingPaths {
		if strings.HasPrefix(path, prefix) {
			return true
		}
	}
	return false
}

// authMiddleware enforces API key authentication on all endpoints except /health.
// Keys are read from config (server.api_keys / server.read_only_keys) or env (ONESEC_API_KEY).
// If no keys are configured, mutating endpoints are blocked (safe open mode).
// Write-scope keys (api_keys) can access everything. Read-only keys are blocked from mutating endpoints.
// openReadHost stops web pages from reading an API that needs no key: a page can
// point its own domain name at this computer (DNS rebinding), and the browser
// then treats the API as part of that page. Addresses, names without a dot and
// local names cannot be used for that.
func openReadHost(hostport string, cfg *core.Config) bool {
	host := hostport
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		host = h
	}
	host = strings.TrimSuffix(strings.ToLower(strings.Trim(host, "[]")), ".")
	if net.ParseIP(host) != nil || !strings.Contains(host, ".") || strings.EqualFold(host, strings.Trim(cfg.Server.Host, "[]")) {
		return true
	}
	for _, local := range []string{".localhost", ".local", ".lan", ".internal", ".home.arpa"} {
		if strings.HasSuffix(host, local) {
			return true
		}
	}
	if name, err := os.Hostname(); err == nil && strings.EqualFold(host, name) {
		return true
	}
	return slices.ContainsFunc(cfg.Server.CORSOrigins, func(origin string) bool {
		u, err := url.Parse(origin)
		return err == nil && u.Hostname() != "" && strings.EqualFold(u.Hostname(), host)
	})
}

func authMiddleware(next http.Handler, cfg *core.Config, logger zerolog.Logger, registries ...*core.SensorRegistry) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Always allow health checks without auth
		if r.URL.Path == "/health" || r.URL.Path == "/live" {
			next.ServeHTTP(w, r)
			return
		}
		key := requestAPIKey(r)
		if strings.HasPrefix(key, core.AuditTokenPrefix) {
			writeError(w, http.StatusForbidden, "audit_scope", "audit credentials only permit collector ingestion")
			return
		}
		if strings.HasPrefix(key, core.SensorTokenPrefix) {
			if !sensorTransportAllowed(r) {
				writeError(w, http.StatusForbidden, "tls_required", "sensor credentials require TLS or a loopback proxy")
				return
			}
			if r.Method != http.MethodPost || r.URL.Path != "/api/v1/events" || len(registries) == 0 || registries[0] == nil {
				writeError(w, http.StatusForbidden, "sensor_scope", "sensor credentials only permit event submission")
				return
			}
			info, ok := registries[0].Authenticate(key)
			if !ok {
				writeError(w, http.StatusForbidden, "invalid_sensor", "invalid or inactive sensor credential")
				return
			}
			next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), sensorContextKey{}, info)))
			return
		}

		// If no API keys configured, allow read-only access but block mutating endpoints
		if !cfg.AuthEnabled() {
			if !cfg.OpenReadAllowed() {
				logger.Warn().Str("path", r.URL.Path).Str("ip", r.RemoteAddr).Msg("blocked unauthenticated request on non-loopback API bind")
				writeJSON(w, http.StatusForbidden, map[string]string{
					"error": "unauthenticated read access is disabled on non-loopback binds - configure api_keys/read_only_keys or set server.allow_unauthenticated_read",
				})
				return
			}
			if !cfg.Server.AllowUnauthenticatedRead && !openReadHost(r.Host, cfg) {
				writeError(w, http.StatusForbidden, "unknown_host", "reads without a key are answered only for local names; configure read_only_keys, or add this address to server.cors_origins")
				return
			}
			if isMutatingPath(r.URL.Path, r.Method) && cfg.ValidateAPIKey(key) != "write" {
				logger.Warn().Str("path", r.URL.Path).Str("ip", r.RemoteAddr).Msg("blocked mutating request in open mode — configure api_keys to enable")
				writeJSON(w, http.StatusForbidden, map[string]string{
					"error": "mutating endpoints are disabled in open mode — configure api_keys in config or set ONESEC_API_KEY env var",
				})
				return
			}
			next.ServeHTTP(w, r)
			return
		}

		// A shared API key must not cross an untrusted plaintext hop. Configured
		// loopback binds are local by construction; a non-loopback bind can still
		// accept requests from a same-host proxy or from direct TLS clients.
		if key != "" && !cfg.Server.AllowInsecureLegacyAPIKeys && !cfg.ServerHostIsLoopback() && !sensorTransportAllowed(r) {
			writeError(w, http.StatusForbidden, "tls_required", "shared API credentials require TLS or a loopback proxy")
			return
		}

		// Extract key from Authorization header: "Bearer <key>"
		authHeader := r.Header.Get("Authorization")
		key = ""
		if authHeader == "" {
			// Also check X-API-Key header as fallback
			key = r.Header.Get("X-API-Key")
			if key == "" {
				writeJSON(w, http.StatusUnauthorized, map[string]string{
					"error": "missing authentication — provide Authorization: Bearer <key> or X-API-Key header",
				})
				return
			}
		} else {
			key = authHeader
			if strings.HasPrefix(authHeader, "Bearer ") {
				key = authHeader[7:]
			}
		}

		scope := cfg.ValidateAPIKey(key)
		if scope == "" {
			logger.Warn().Str("path", r.URL.Path).Str("ip", r.RemoteAddr).Msg("invalid API key")
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "invalid API key"})
			return
		}

		// Enforce write scope for mutating endpoints
		if scope == "read" && isMutatingPath(r.URL.Path, r.Method) {
			writeJSON(w, http.StatusForbidden, map[string]string{
				"error": "read-only API key cannot access mutating endpoints — use a full-access key",
			})
			return
		}

		next.ServeHTTP(w, r)
	})
}

// rateLimitMiddleware implements a simple per-IP token bucket rate limiter.
type ipLimiter struct {
	mu         sync.Mutex
	buckets    map[string]*tokenBucket
	rate       int
	maxBuckets int // cap to prevent memory exhaustion under DDoS
}

type tokenBucket struct {
	tokens    float64
	maxTokens float64
	lastTime  time.Time
}

func (b *tokenBucket) allow(rate float64) bool {
	now := time.Now()
	elapsed := now.Sub(b.lastTime).Seconds()
	b.lastTime = now
	b.tokens += elapsed * rate
	if b.tokens > b.maxTokens {
		b.tokens = b.maxTokens
	}
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

func rateLimitMiddleware(next http.Handler, requestsPerSecond int) http.Handler {
	limiter := &ipLimiter{
		buckets:    make(map[string]*tokenBucket),
		rate:       requestsPerSecond,
		maxBuckets: 100000, // cap at 100K IPs to prevent memory exhaustion
	}

	// Cleanup stale buckets every 5 minutes.
	go func() {
		ticker := time.NewTicker(5 * time.Minute)
		defer ticker.Stop()
		for range ticker.C {
			limiter.mu.Lock()
			cutoff := time.Now().Add(-10 * time.Minute)
			for ip, bucket := range limiter.buckets {
				if bucket.lastTime.Before(cutoff) {
					delete(limiter.buckets, ip)
				}
			}
			limiter.mu.Unlock()
		}
	}()

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Skip rate limiting for health checks
		if r.URL.Path == "/health" || r.URL.Path == "/live" {
			next.ServeHTTP(w, r)
			return
		}

		ip := r.RemoteAddr
		if idx := strings.LastIndex(ip, ":"); idx != -1 {
			ip = ip[:idx]
		}

		limiter.mu.Lock()
		bucket, exists := limiter.buckets[ip]
		if !exists {
			// Evict oldest entries if at capacity
			if len(limiter.buckets) >= limiter.maxBuckets {
				oldest := ""
				oldestTime := time.Now()
				for k, b := range limiter.buckets {
					if b.lastTime.Before(oldestTime) {
						oldest = k
						oldestTime = b.lastTime
					}
				}
				if oldest != "" {
					delete(limiter.buckets, oldest)
				}
			}
			bucket = &tokenBucket{
				tokens:    float64(requestsPerSecond),
				maxTokens: float64(requestsPerSecond * 2), // burst = 2x rate
				lastTime:  time.Now(),
			}
			limiter.buckets[ip] = bucket
		}
		allowed := bucket.allow(float64(requestsPerSecond))
		limiter.mu.Unlock()

		if !allowed {
			w.Header().Set("Retry-After", "1")
			writeJSON(w, http.StatusTooManyRequests, map[string]string{
				"error": "rate limit exceeded — try again shortly",
			})
			return
		}

		next.ServeHTTP(w, r)
	})
}

func corsMiddleware(next http.Handler, allowedOrigins []string) http.Handler {
	// Warn at middleware creation time if wildcard is configured
	for _, o := range allowedOrigins {
		if o == "*" {
			// Log will be visible in server startup output
			fmt.Fprintf(os.Stderr, "⚠ WARNING: CORS wildcard '*' configured — any origin can make cross-origin requests. Use specific domains in production.\n")
			break
		}
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin := r.Header.Get("Origin")

		// If no origins configured, deny cross-origin requests (secure default)
		if len(allowedOrigins) == 0 {
			next.ServeHTTP(w, r)
			return
		}

		allowed := ""
		for _, o := range allowedOrigins {
			if o == "*" || o == origin {
				allowed = origin
				if o == "*" {
					allowed = "*"
				}
				break
			}
		}
		if allowed == "" {
			// Origin not in allow list — skip CORS headers
			next.ServeHTTP(w, r)
			return
		}
		w.Header().Set("Access-Control-Allow-Origin", allowed)
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization, X-API-Key")
		if allowedOrigins[0] != "*" {
			w.Header().Set("Vary", "Origin")
		}
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// ---------------------------------------------------------------------------
// Token Vault handlers
// ---------------------------------------------------------------------------

func (s *Server) getTokenVault() *tokenvault.TokenVault {
	mod, ok := s.engine.Registry.Get("ai_containment")
	if !ok {
		return nil
	}
	c, ok := mod.(*aicontainment.Containment)
	if !ok {
		return nil
	}
	return c.TokenVault()
}

func (s *Server) handleTokenVaultStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed")
		return
	}

	tv := s.getTokenVault()
	if tv == nil {
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"enabled": false,
			"message": "Token Vault is not enabled. Set token_vault.enabled: true in config.",
		})
		return
	}

	status := tv.GetStatus()
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"enabled": true,
		"status":  status,
	})
}

func (s *Server) handleTokenVaultExchange(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed")
		return
	}

	tv := s.getTokenVault()
	if tv == nil {
		writeError(w, http.StatusServiceUnavailable, "not_enabled", "Token Vault is not enabled — set token_vault.enabled: true")
		return
	}

	if !tv.IsConfigured() {
		writeError(w, http.StatusServiceUnavailable, "not_configured", "Auth0 Token Vault credentials not configured")
		return
	}

	var req struct {
		SubjectToken     string `json:"subject_token"`
		SubjectTokenType string `json:"subject_token_type"`
		Connection       string `json:"connection"`
		LoginHint        string `json:"login_hint,omitempty"`
	}
	if err := decodeJSONBody(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_body", "invalid JSON body")
		return
	}

	if req.SubjectToken == "" || req.Connection == "" {
		writeError(w, http.StatusBadRequest, "missing_params", "subject_token and connection are required")
		return
	}

	// Default to refresh token type if not specified
	if req.SubjectTokenType == "" {
		req.SubjectTokenType = tokenvault.SubjectTokenTypeRefreshToken
	}

	// Validate subject_token_type
	switch req.SubjectTokenType {
	case tokenvault.SubjectTokenTypeRefreshToken, tokenvault.SubjectTokenTypeAccessToken:
		// valid
	default:
		writeError(w, http.StatusBadRequest, "invalid_token_type",
			"subject_token_type must be urn:ietf:params:oauth:token-type:refresh_token or urn:ietf:params:oauth:token-type:access_token")
		return
	}

	resp, err := tv.ExchangeToken(req.SubjectToken, req.SubjectTokenType, req.Connection, req.LoginHint)
	if err != nil {
		if resp != nil && resp.Error != "" {
			// Auth0 returned a structured error
			writeJSON(w, http.StatusBadRequest, map[string]interface{}{
				"error":             resp.Error,
				"error_description": resp.ErrorDesc,
			})
			return
		}
		writeError(w, http.StatusBadGateway, "exchange_failed", err.Error())
		return
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"access_token": resp.AccessToken,
		"token_type":   resp.TokenType,
		"expires_in":   resp.ExpiresIn,
		"scope":        resp.Scope,
	})
}

func loggingMiddleware(next http.Handler, logger zerolog.Logger) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		next.ServeHTTP(w, r)
		logger.Debug().
			Str("method", r.Method).
			Str("path", r.URL.Path).
			Dur("duration", time.Since(start)).
			Msg("request")
	})
}
