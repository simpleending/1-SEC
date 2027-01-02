package injection

import (
	"context"
	"fmt"
	"regexp"
	"sync"
	"time"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/1sec-project/1sec/internal/outcome"
	"github.com/rs/zerolog"
)

const ModuleName = "injection_shield"

// Pattern represents a compiled detection pattern.
type Pattern struct {
	Name     string
	Category string
	Regex    *regexp.Regexp
	Severity core.Severity
}

// Shield is the Injection Shield module.
type Shield struct {
	partly *core.ManyWatch // senders already told about a long field
	core.InputMonitor
	logger       zerolog.Logger
	bus          *core.EventBus
	pipeline     *core.AlertPipeline
	patterns     []Pattern
	mu           sync.RWMutex
	ctx          context.Context
	cancel       context.CancelFunc
	stats        Stats
	fileSentinel *FileSentinel
	outcomes     *outcome.Tracker
	shells       *shellWatch
	door         core.DoorMemory
	exceptions   *core.WebExceptions
	probes       *probeWatch
	scans        *scanWatch
}

// Stats tracks detection statistics.
type Stats struct {
	mu             sync.Mutex
	TotalScanned   int64
	SQLiDetected   int64
	XSSDetected    int64
	CMDiDetected   int64
	SSRFDetected   int64
	LDAPiDetected  int64
	TemplDetected  int64
	NoSQLDetected  int64
	PathDetected   int64
	UploadDetected int64
	DeserDetected  int64
	CanaryDetected int64
}

func New() *Shield {
	return &Shield{}
}

func (s *Shield) Name() string { return ModuleName }
func (s *Shield) Description() string {
	return "Detects SQL injection, XSS, command injection, SSRF, LDAP injection, template injection, NoSQL injection, and path traversal attacks"
}
func (s *Shield) EventTypes() []string {
	return []string{
		"http_request", "api_request", "query", "graphql_request",
		"file_upload", "scan",
		"http_response", "api_response", // outcome reports only
	}
}

func (s *Shield) Start(ctx context.Context, bus *core.EventBus, pipeline *core.AlertPipeline, cfg *core.Config) error {
	outcomes, err := outcome.FromSettings(ModuleName, cfg.GetModuleSettings(ModuleName))
	if err != nil {
		return err
	}
	s.outcomes = outcomes
	s.ctx, s.cancel = context.WithCancel(ctx)
	s.bus = bus
	s.pipeline = pipeline
	// Use a child logger from the pipeline's logger context so we inherit
	// the engine's configured log level, format, and ring buffer writer.
	if pipeline != nil {
		s.logger = pipeline.Logger().With().Str("module", ModuleName).Logger()
	} else {
		s.logger = zerolog.Nop().With().Str("module", ModuleName).Logger()
	}
	s.patterns = compilePatterns()
	if s.exceptions, err = core.ReadWebExceptions(cfg.GetModuleSettings(ModuleName), s.ruleNames(), true); err != nil {
		s.cancel()
		return fmt.Errorf("injection_shield: %w", err)
	}
	if s.probes, err = newProbeWatch(cfg.GetModuleSettings(ModuleName)); err != nil {
		s.cancel()
		return fmt.Errorf("injection_shield: %w", err)
	}
	if notice := s.exceptions.Notice(); notice != "" {
		s.logger.Warn().Msg(notice)
	}
	s.partly = core.NewManyWatch(1, time.Hour, false)
	s.fileSentinel = &FileSentinel{}
	s.shells = newShellWatch()
	s.scans = newScanWatch()
	return nil
}

func (s *Shield) Stop() error {
	if s.cancel != nil {
		s.cancel()
	}
	return nil
}

func (s *Shield) HandleEvent(event *core.SecurityEvent) error {
	switch event.Type {
	case "http_request", "api_request", "query", "graphql_request", "scan":
		if event.Type == "http_request" || event.Type == "api_request" {
			s.checkScriptCall(event)
			s.checkProbing(event)
			s.analyzeEvent(event, s.checkFormFiles(event))
			break
		}
		s.analyzeEvent(event, nil)
	case "file_upload":
		s.checkScriptUpload(event)
		s.analyzeFileUpload(event)
	case "http_response", "api_response":
		s.handleOutcome(event)
	}
	return nil
}
