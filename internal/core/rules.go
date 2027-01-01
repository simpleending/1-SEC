package core

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/1sec-project/1sec/internal/sigma"
	lru "github.com/hashicorp/golang-lru/v2"
	"github.com/rs/zerolog"
)

// RulesConfig names the operator's own detection rules in Sigma format.
type RulesConfig struct {
	Paths   []string `yaml:"paths,omitempty"`   // files and folders
	Disable []string `yaml:"disable,omitempty"` // rule IDs to leave out
}

const (
	customRulesModule  = "custom_rules"
	maxRuleAlerts      = 30 // for each rule in a minute
	maxRuleText        = 64 << 10
	maxShownRuleValues = 200
	maxShownRefused    = 50
)

// RulesStatus shows what is loaded, what was refused and what each did.
type RulesStatus struct {
	Loaded       int             `json:"loaded"`
	Disabled     int             `json:"disabled,omitempty"`
	RefusedCount int             `json:"refused_count"`
	Refused      []sigma.Refused `json:"refused,omitempty"` // the first 50
	Checked      uint64          `json:"events_checked"`
	Matches      uint64          `json:"matches"`
	HeldBack     uint64          `json:"alerts_held_back"`
	Failed       uint64          `json:"checks_failed,omitempty"`
	// WithoutEvents counts rules for a kind of event that has not arrived yet.
	WithoutEvents int `json:"rules_without_events"`
}

// CustomRules checks events against the operator's own rules.
type CustomRules struct {
	set      *sigma.Set
	pipeline *AlertPipeline
	logger   zerolog.Logger
	local    *lru.Cache[string, struct{}] // process starts already checked with their command line

	mu     sync.Mutex
	status RulesStatus
	seen   map[sigma.LogSource]bool
	minute time.Time
	used   map[*sigma.Rule]int
}

// LoadCustomRules reads the rules. It returns nil when none are set.
func LoadCustomRules(cfg RulesConfig, pipeline *AlertPipeline, logger zerolog.Logger) (*CustomRules, error) {
	if len(cfg.Paths) == 0 {
		return nil, nil
	}
	set, refused, err := sigma.Load(cfg.Paths, cfg.Disable)
	if err != nil {
		return nil, fmt.Errorf("rules.paths: %w", err)
	}
	c := &CustomRules{set: set, pipeline: pipeline, logger: logger.With().Str("component", customRulesModule).Logger(), seen: map[sigma.LogSource]bool{}}
	c.local, _ = lru.New[string, struct{}](8192)
	c.status = RulesStatus{Loaded: set.Len(), Disabled: set.Skipped, RefusedCount: len(refused), Refused: refused[:min(len(refused), maxShownRefused)]}
	for i, r := range refused {
		if i == maxShownRefused {
			break
		}
		c.logger.Warn().Str("file", r.File).Str("rule", r.Rule).Str("reason", r.Reason).Msg("custom rule refused")
	}
	c.logger.Info().Int("loaded", set.Len()).Int("refused", len(refused)).Msg("custom rules read")
	return c, nil
}

func (r RulesConfig) validate() error {
	for _, path := range r.Paths {
		if _, err := os.Stat(path); err != nil {
			return fmt.Errorf("rules.paths: %w", err)
		}
	}
	if len(r.Paths) == 0 && len(r.Disable) > 0 {
		return errors.New("rules.disable needs rules.paths")
	}
	return nil
}

// CheckLocal checks an event whose full command line never reaches the bus.
// The stored copy has the same ID and is then left out.
func (p *AlertPipeline) CheckLocal(event *SecurityEvent) {
	if p == nil || p.rules == nil {
		return
	}
	p.rules.Check(event)
	p.rules.local.Add(event.ID, struct{}{})
}

// Check raises one alert for each rule that fits the event.
func (c *CustomRules) Check(event *SecurityEvent) {
	if c == nil || c.local.Contains(event.ID) {
		return
	}
	defer func() {
		if r := recover(); r != nil {
			c.logger.Error().Interface("panic", r).Str("event_id", event.ID).Msg("a custom rule failed")
			c.mu.Lock()
			c.status.Failed++
			c.mu.Unlock()
		}
	}()
	view := RuleEvent(event)
	at := event.Timestamp
	if now := time.Now(); at.After(now) {
		at = now // a sender whose clock runs ahead must not keep a counting rule quiet
	}
	matched := c.set.Match(view, at)
	c.mu.Lock()
	c.status.Checked++
	c.status.Matches += uint64(len(matched))
	if len(c.seen) < 1024 {
		for _, s := range view.Sources {
			c.seen[s] = true
		}
	}
	now := time.Now()
	if c.used == nil || now.Sub(c.minute) >= time.Minute || now.Before(c.minute) {
		c.minute, c.used = now, map[*sigma.Rule]int{}
	}
	matched = slices.DeleteFunc(matched, func(rule *sigma.Rule) bool {
		if c.used[rule]++; c.used[rule] > maxRuleAlerts {
			c.status.HeldBack++
			if c.used[rule] == maxRuleAlerts+1 {
				c.logger.Warn().Str("rule", rule.Title).Int("limit", maxRuleAlerts).Msg("custom rule passed its limit for this minute; further alerts are only counted")
			}
			return true
		}
		return false
	})
	c.mu.Unlock()
	for _, rule := range matched {
		c.pipeline.Process(ruleAlert(rule, event, view))
	}
}

// Status returns a copy for the API.
func (c *CustomRules) Status() *RulesStatus {
	if c == nil {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	s := c.status
	have := &sigma.Event{}
	for source := range c.seen {
		have.Sources = append(have.Sources, source)
	}
	for _, source := range c.set.Sources() {
		if !have.From(source.LogSource) {
			s.WithoutEvents += source.Rules
		}
	}
	return &s
}

func ruleAlert(rule *sigma.Rule, event *SecurityEvent, view *sigma.Event) *Alert {
	copied := *event
	copied.Module, copied.Type = customRulesModule, "custom_rule_match"
	copied.ObservationOnly = true // a rule can report, never block
	copied.Severity = exposureSeverity(rule.Level)
	text := PlainText(rule.Description, 600)
	if text == "" {
		text = "An event fits this rule."
	}
	alert := NewAlert(&copied, PlainText(rule.Title, 200), text)
	alert.Metadata["rule_level"], alert.Metadata["event_type"], alert.Metadata["event_source"] = rule.Level, event.Type, event.Source
	if rule.ID != "" {
		alert.Metadata["rule_id"] = rule.ID
	}
	var techniques []string
	for _, tag := range rule.Tags {
		if t, found := strings.CutPrefix(strings.ToLower(tag), "attack.t"); found && len(techniques) < 20 {
			techniques = append(techniques, "T"+t)
		}
	}
	if len(techniques) > 0 {
		alert.Metadata["techniques"] = strings.Join(techniques, ", ")
	}
	for key, names := range map[string][]string{"process_name": {"Image"}, "command_line": {"CommandLine"}, "user": {"User"}, "path": {"TargetFilename"}, "destination": {"DestinationIp", "DestinationHostname"}} {
		for _, name := range names {
			values := view.Lookup(name)
			if len(values) == 0 {
				continue
			}
			value := fmt.Sprint(values[0])
			switch key {
			case "command_line":
				value = RedactCommandLine(value)
			case "process_name":
				value = value[strings.LastIndexAny(value, `/\`)+1:]
			}
			alert.Metadata[key] = PlainText(value, maxShownRuleValues)
			break
		}
	}
	if len(rule.FalsePositives) > 0 {
		alert.Mitigations = []string{"The author of the rule names these harmless causes: " + PlainText(strings.Join(rule.FalsePositives, "; "), 300)}
	}
	return alert
}

// PlainText keeps readable text on one line and shortens it. It drops the signs
// that turn the direction of text around: they can show exe.gpj as jpg.exe.
func PlainText(text string, limit int) string {
	text = strings.Join(strings.FieldsFunc(strings.ToValidUTF8(text, ""), func(r rune) bool {
		return unicode.IsControl(r) || r == ' ' || r == '\u2028' || r == '\u2029'
	}), " ")
	text = strings.Map(func(r rune) rune {
		if unicode.Is(unicode.Bidi_Control, r) {
			return -1
		}
		return r
	}, text)
	if runes := []rune(text); len(runes) > limit {
		return string(runes[:limit]) + "..."
	}
	return text
}

// ruleCategories links 1-SEC's kinds of events to the names Sigma uses.
var ruleCategories = map[string]string{
	"process_start": "process_creation", "process_exec": "process_creation", "process_execution": "process_creation",
	"network_connection": "network_connection", "dns_query": "dns_query",
	"file_created": "file_event", "file_deleted": "file_delete",
	"driver_load": "driver_load", "registry_run_key": "registry_set",
	"http_request": "webserver", "http_response": "webserver",
}

// ruleFields links the usual Sigma field names to 1-SEC's own.
var ruleFields = map[string][]string{
	"Image": {"executable_path"}, "CommandLine": {"command_line"}, "ParentImage": {"parent_path"},
	"ParentCommandLine": {"parent_command_line"}, "CurrentDirectory": {"working_folder"}, "User": {"user", "username"},
	"OriginalFileName": {"original_file_name"}, "IntegrityLevel": {"integrity_level"}, "Hashes": {"hash"},
	"ProcessId": {"process_id", "pid"}, "ParentProcessId": {"parent_process_id"},
	"TargetFilename": {"path"}, "ImageLoaded": {"path"}, "TargetObject": {"path"}, "Details": {"command"},
	"DestinationIp": {"dest_ip"}, "DestinationPort": {"dest_port"}, "DestinationHostname": {"domain"}, "SourceIp": {"source_ip"}, "SourcePort": {"source_port", "src_port"},
	"src_ip": {"source_ip"}, "dst_ip": {"dest_ip"}, "dst_port": {"dest_port"}, // the names of the category firewall

	"QueryName": {"domain"}, "query": {"domain"}, "Computer": {"host_id", "hostname"},
	"cs-method": {"method"}, "cs-uri": {"url", "path"}, "cs-uri-stem": {"path"}, "cs-uri-query": {"query", "url", "path"},
	"sc-status": {"status_code"}, "cs-user-agent": {"user_agent"}, "c-useragent": {"user_agent"}, "cs-referer": {"referer"}, "c-uri": {"url", "path"}, "c-ip": {"source_ip"},
}

// RuleEvent shows an event the way Sigma rules expect it.
func RuleEvent(event *SecurityEvent) *sigma.Event {
	var record map[string]any
	if len(event.RawData) > 0 && event.RawData[0] == '{' {
		_ = json.Unmarshal(event.RawData, &record)
	}
	detail := func(key string) []any {
		switch v := event.Details[key].(type) {
		case nil:
			switch {
			case key == "source_ip" && event.SourceIP != "":
				return []any{event.SourceIP}
			case key == "dest_ip" && event.DestIP != "":
				return []any{event.DestIP}
			case key == "user_agent" && event.UserAgent != "":
				return []any{event.UserAgent}
			}
			return nil
		case string:
			if v == "" {
				return nil
			}
			return []any{v}
		case []any:
			return v
		case []string:
			out := make([]any, len(v))
			for i := range v {
				out[i] = v[i]
			}
			return out
		default:
			return []any{v}
		}
	}
	first := func(key string) string {
		if v := detail(key); len(v) > 0 {
			return fmt.Sprint(v[0])
		}
		return ""
	}
	product := ruleProduct(event, first("executable_path"))
	view := &sigma.Event{Sources: ruleSources(event, record, product)}
	view.Lookup = func(name string) []any {
		if v := rawField(record, name); v != nil {
			return v
		}
		for _, key := range ruleFields[name] {
			if v := detail(key); len(v) > 0 {
				return v
			}
		}
		// Without the path, the name still answers rules that look at its end.
		if base := map[string]string{"Image": "process_name", "ParentImage": "parent_process"}[name]; base != "" {
			if v := first(base); v != "" {
				if strings.ContainsAny(v, `/\`) {
					return []any{v}
				}
				if product == "windows" {
					return []any{`\` + v}
				}
				return []any{"/" + v}
			}
		}
		return detail(name)
	}
	view.Text = []string{cutText(event.Summary), cutText(string(event.RawData))}
	for _, v := range event.Details {
		if s, isText := v.(string); isText && len(view.Text) < 200 {
			view.Text = append(view.Text, cutText(s))
		}
	}
	return view
}

func cutText(s string) string { return s[:min(len(s), maxRuleText)] }

// rawField finds a name, or a path of names joined with dots, in the original
// record. Winlogbeat keeps the Windows fields one level down.
func rawField(record map[string]any, name string) []any {
	if record == nil {
		return nil
	}
	log, _ := record["winlog"].(map[string]any)
	data, _ := log["event_data"].(map[string]any)
	if name == "EventID" && log["event_id"] != nil {
		return []any{log["event_id"]}
	}
	for _, level := range []map[string]any{data, record} {
		var at any = level
		if v, found := level[name]; found {
			at = v
		} else {
			for part := range strings.SplitSeq(name, ".") {
				m, _ := at.(map[string]any)
				at = m[part]
			}
		}
		switch v := at.(type) {
		case nil, map[string]any:
		case []any:
			return v
		default:
			return []any{v}
		}
	}
	return nil
}

// LogKind names what sort of log a collected event came from. The source holds
// the tag, which the operator chooses.
const LogKind = "log_kind"

// syslogProgram is the program in the header of a syslog line, not a name that
// somebody put into the message.
var syslogProgram = regexp.MustCompile(`^(?:<\d+>\d*\s*)?(?:(?:[A-Z][a-z]{2}\s+\d+\s+[\d:.]+|\d{4}-\S+)\s+\S+\s+)?([\w./-]+)(?:\[\d+\])?:\s`)

func logKind(event *SecurityEvent) string {
	if kind, _ := event.Details[LogKind].(string); kind != "" {
		return kind
	}
	if kind, _ := event.Details["reported_by"].(string); kind != "" {
		return kind
	}
	return strings.TrimPrefix(event.Source, "collector:")
}

func ruleProduct(event *SecurityEvent, path string) string {
	switch {
	case event.Source == "process_poll": // the built-in monitor of this computer
		return map[string]string{"darwin": "macos"}[runtime.GOOS] + map[string]string{"linux": "linux", "windows": "windows"}[runtime.GOOS]
	case event.Details["sysmon_event_id"] != nil, len(path) > 2 && path[1] == ':':
		return "windows"
	case strings.HasPrefix(path, "/Applications/"), strings.HasPrefix(path, "/System/Library/"), strings.HasPrefix(path, "/Library/"):
		return "macos"
	}
	switch logKind(event) {
	case "falco", "tetragon", "auth", "journald":
		return "linux"
	}
	return ""
}

func ruleSources(event *SecurityEvent, record map[string]any, product string) []sigma.LogSource {
	sources := []sigma.LogSource{{Product: "1sec", Service: event.Type}}
	if category := ruleCategories[event.Type]; category != "" {
		sources = append(sources, sigma.LogSource{Category: category, Product: product})
	}
	if event.Details["firewall"] != nil {
		sources = append(sources, sigma.LogSource{Category: "firewall"})
	}
	switch logKind(event) {
	case "nginx":
		sources = append(sources, sigma.LogSource{Category: "webserver", Service: "nginx"})
	case "auth", "journald":
		if m := syslogProgram.FindSubmatch(event.RawData); m != nil {
			service := strings.ToLower(string(m[1]))
			if IsSSHLogProgram(service) {
				service = "sshd"
			}
			sources = append(sources, sigma.LogSource{Product: "linux", Service: service})
		}
		sources = append(sources, sigma.LogSource{Product: "linux", Service: "auth"})
	}
	text := func(key string) string { s, _ := record[key].(string); return s }
	switch {
	case text("eventSource") != "" && text("eventName") != "":
		sources = append(sources, sigma.LogSource{Product: "aws", Service: "cloudtrail"})
	case strings.HasPrefix(text("apiVersion"), "audit.k8s.io/"):
		sources = append(sources, sigma.LogSource{Category: "application", Product: "kubernetes", Service: "audit"})
	case text("operationName") != "" && text("resourceId") != "":
		for _, service := range []string{"activitylogs", "auditlogs", "signinlogs"} {
			sources = append(sources, sigma.LogSource{Product: "azure", Service: service})
		}
	case rawField(record, "protoPayload.methodName") != nil:
		sources = append(sources, sigma.LogSource{Product: "gcp", Service: "gcp.audit"})
	}
	if id := rawField(record, "EventID"); id != nil {
		channel := strings.ToLower(fmt.Sprint(append(rawField(record, "Channel"), append(rawField(record, "winlog.channel"), "")...)[0]))
		service := map[string]string{"microsoft-windows-sysmon/operational": "sysmon", "microsoft-windows-powershell/operational": "powershell", "windows powershell": "powershell-classic"}[channel]
		if service == "" {
			service = channel // security, system and application
		}
		if service != "" {
			sources = append(sources, sigma.LogSource{Product: "windows", Service: service})
		}
	}
	return sources
}
