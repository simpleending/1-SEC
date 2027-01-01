package collect

// Readers for the JSON files that Falco, Tetragon, Sysmon (through Winlogbeat or
// NXLog), Wazuh and osquery already write. The tool stays optional: it runs on
// its own and this reader only follows its output file. Every event is a report
// by that tool, so it can alert but never triggers a local response by itself.

import (
	"context"
	"encoding/json"
	"math"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/rs/zerolog"
)

const (
	maxEndpointField = 4096
	maxOsqueryRows   = 1000
)

type endpointCollector struct {
	kind, path, tag string
	parse           func(record) ([]*core.SecurityEvent, bool)
	stop            func()
}

var endpointParsers = map[string]func(record) ([]*core.SecurityEvent, bool){
	"falco": parseFalco, "tetragon": parseTetragon, "sysmon": parseSysmon, "wazuh": parseWazuh, "osquery": parseOsquery,
}

// NewEndpointCollector returns nil for an unknown kind.
func NewEndpointCollector(kind, path, tag string) Collector {
	parse := endpointParsers[kind]
	if parse == nil {
		return nil
	}
	if tag == "" {
		tag = kind
	}
	return &endpointCollector{kind: kind, path: path, tag: tag, parse: parse}
}

func (c *endpointCollector) Name() string { return c.kind + ":" + c.path }

func (c *endpointCollector) Start(ctx context.Context, bus *core.EventBus, logger zerolog.Logger) error {
	stop, err := tailFileWithReceipts(ctx, c.path, c.tag, func(line string) bool {
		events, ok := c.read(line)
		for _, event := range events {
			ok = publishCollectedEvent(bus, event, logger) && ok
		}
		return ok
	}, nil, logger)
	c.stop = stop
	return err
}

func (c *endpointCollector) Stop() error {
	if c.stop != nil {
		c.stop()
	}
	return nil
}

// read reports false when the line is not a record this reader understands. A
// known record with nothing to check returns no events and true.
func (c *endpointCollector) read(line string) ([]*core.SecurityEvent, bool) {
	var raw record
	if json.Unmarshal([]byte(line), &raw) != nil || raw == nil {
		return nil, false
	}
	events, ok := c.parse(raw)
	for _, event := range events {
		event.Source = "collector:" + c.tag
		event.ObservationOnly = true
		event.Details["reported_by"] = c.kind
	}
	return events, ok
}

type record map[string]any

// at follows nested objects.
func (r record) at(path ...string) record {
	for _, key := range path {
		next, _ := r[key].(map[string]any)
		r = next
	}
	return r
}

// text returns the first usable value. Numbers become plain decimals.
func (r record) text(keys ...string) string {
	for _, key := range keys {
		var s string
		switch v := r[key].(type) {
		case string:
			s = v
		case float64:
			if v == math.Trunc(v) && math.Abs(v) < 1<<53 {
				s = strconv.FormatInt(int64(v), 10)
			}
		}
		if s != "" && s != "-" && s != "<NA>" {
			if len(s) > maxEndpointField {
				s = strings.ToValidUTF8(s[:maxEndpointField], "")
			}
			return strings.ToValidUTF8(s, "\uFFFD")
		}
	}
	return ""
}

func (r record) list(key string) []string {
	var out []string
	items, _ := r[key].([]any)
	for _, item := range items {
		if s, ok := item.(string); ok && len(out) < 16 && len(s) <= 128 && utf8.ValidString(s) {
			out = append(out, s)
		}
	}
	return out
}

// endpointEvent keeps only fields that have a value.
func endpointEvent(kind string, severity core.Severity, summary string, fields ...string) *core.SecurityEvent {
	event := core.NewSecurityEvent("", kind, severity, summary)
	for i := 0; i+1 < len(fields); i += 2 {
		if fields[i+1] != "" {
			event.Details[fields[i]] = fields[i+1]
		}
	}
	return event
}

// finding is another tool's own verdict. It keeps that tool's rule name and
// level; it is not a second, independent detection.
func finding(severity core.Severity, rule, level string, fields ...string) *core.SecurityEvent {
	return endpointEvent("external_finding", severity, rule, append(fields, "rule", rule, "vendor_level", level)...)
}

func ipOnly(s string) string {
	addr, err := netip.ParseAddr(strings.Trim(s, "[]"))
	if err != nil {
		return ""
	}
	return addr.Unmap().String()
}

func network(event *core.SecurityEvent, source, dest string) *core.SecurityEvent {
	event.SourceIP, event.DestIP = ipOnly(source), ipOnly(dest)
	return event
}

func baseName(path string) string { return path[strings.LastIndexAny(path, `/\`)+1:] }

// --- Falco (json_output: true) ---

func parseFalco(r record) ([]*core.SecurityEvent, bool) {
	rule, level := r.text("rule"), r.text("priority")
	if rule == "" || level == "" {
		return nil, false
	}
	severity := core.SeverityMedium
	switch strings.ToLower(level) {
	case "emergency", "alert", "critical":
		severity = core.SeverityCritical
	case "error":
		severity = core.SeverityHigh
	case "warning":
	case "notice":
		severity = core.SeverityLow
	case "informational", "info", "debug":
		severity = core.SeverityInfo
	default:
		return nil, false
	}
	f := r.at("output_fields")
	event := finding(severity, rule, level,
		"process_name", f.text("proc.name"), "command_line", f.text("proc.cmdline"), "parent_process", f.text("proc.pname"),
		"pid", f.text("proc.pid"), "user", f.text("user.name"), "path", f.text("fs.path.name", "fd.name"),
		"container_id", f.text("container.id"), "host_id", r.text("hostname"), "techniques", strings.Join(r.list("tags"), ", "))
	return []*core.SecurityEvent{network(event, f.text("fd.cip"), f.text("fd.sip"))}, true
}

// --- Tetragon (JSON export) ---

func parseTetragon(r record) ([]*core.SecurityEvent, bool) {
	host := r.text("node_name")
	process := func(event record) []string {
		p, parent := event.at("process"), event.at("parent")
		return []string{"process_name", baseName(p.text("binary")), "executable_path", p.text("binary"),
			"command_line", strings.TrimSpace(p.text("binary") + " " + p.text("arguments")), "parent_process", baseName(parent.text("binary")),
			"pid", p.text("pid"), "user_uid", p.text("uid"), "container_id", p.at("pod", "container").text("id"),
			"pod", p.at("pod").text("name"), "namespace", p.at("pod").text("namespace"), "host_id", host}
	}
	if e := r.at("process_exec"); e != nil {
		if e.at("process").text("binary") == "" {
			return nil, false
		}
		return []*core.SecurityEvent{endpointEvent("process_exec", core.SeverityInfo, "process started", process(e)...)}, true
	}
	if e := r.at("process_exit"); e != nil {
		return nil, true
	}
	for _, kind := range []string{"process_kprobe", "process_tracepoint", "process_lsm", "process_uprobe", "process_usdt"} {
		e := r.at(kind)
		if e == nil {
			continue
		}
		policy := e.text("policy_name")
		call := e.text("function_name", "event", "symbol", "name")
		stopped := e.text("action") == "KPROBE_ACTION_SIGKILL" || e.text("action") == "KPROBE_ACTION_OVERRIDE"
		var events []*core.SecurityEvent
		args, _ := e["args"].([]any)
		for _, arg := range args {
			a, _ := arg.(map[string]any)
			if sock := record(a).at("sock_arg"); sock != nil {
				event := endpointEvent("network_connection", core.SeverityInfo, "connection reported by "+call,
					append(process(e), "dest_port", sock.text("dport"), "protocol", strings.ToLower(strings.TrimPrefix(sock.text("protocol"), "IPPROTO_")))...)
				events = append(events, network(event, sock.text("saddr"), sock.text("daddr")))
				break
			}
		}
		// A tracing policy is written by the operator: a match is their rule. One
		// that only watches connections is not, until it stops one.
		if policy == "" || len(events) > 0 && !stopped {
			return events, true
		}
		path := ""
		for _, arg := range args {
			a, _ := arg.(map[string]any)
			if path = record(a).at("file_arg").text("path"); path == "" {
				path = record(a).at("path_arg").text("path")
			}
			if path != "" {
				break
			}
		}
		severity := core.SeverityMedium
		if stopped {
			severity = core.SeverityHigh // the policy stopped the call
		}
		events = append(events, finding(severity, policy, e.text("action"), append(process(e), "path", path, "action", call)...))
		// Reading the memory of a build agent is how build secrets are taken, so
		// the build checks get it too.
		p, parent := e.at("process"), e.at("parent")
		if line := p.text("binary") + " " + p.text("arguments"); processMemory.MatchString(path) && buildAgent.MatchString(line+" "+parent.text("binary")+" "+policy) {
			events = append(events, endpointEvent("cicd_event", core.SeverityInfo, "memory of a build process read",
				"action", "read_process_memory", "pipeline_name", p.at("pod").text("name"), "build_log", line+" reads "+path, "host_id", host))
		}
		return events, true
	}
	return nil, false
}

var (
	processMemory = regexp.MustCompile(`^/proc/\d+/mem$`)
	buildAgent    = regexp.MustCompile(`(?i)runner\.(worker|listener)|actions[-_]runner|/home/runner/|gitlab-runner|buildkite-agent|jenkins|\b(ci|build)[-_ ](runner|agent)`)
)

// --- Sysmon ---

func parseSysmon(r record) ([]*core.SecurityEvent, bool) {
	// Winlogbeat nests the fields; NXLog writes them at the top level.
	d, id, host := r.at("winlog", "event_data"), r.at("winlog").text("event_id"), r.at("winlog").text("computer_name")
	provider := r.at("winlog").text("provider_name")
	if d == nil {
		d, id, host, provider = r, r.text("EventID"), r.text("Hostname"), r.text("SourceName")
	}
	if id == "" {
		id = r.at("event").text("code")
	}
	if provider != "Microsoft-Windows-Sysmon" || id == "" {
		return nil, false
	}
	image := d.text("Image")
	common := func(more ...string) []string {
		return append(more, "process_name", baseName(image), "executable_path", image, "pid", d.text("ProcessId"),
			"user", d.text("User"), "host_id", host, "sysmon_event_id", id)
	}
	one := func(kind, summary string, more ...string) ([]*core.SecurityEvent, bool) {
		return []*core.SecurityEvent{endpointEvent(kind, core.SeverityInfo, summary, common(more...)...)}, true
	}
	injection := func(technique string) ([]*core.SecurityEvent, bool) {
		return one("memory_injection", technique+" reported by Sysmon", "technique", technique,
			"source_process", baseName(d.text("SourceImage")), "target_process", baseName(d.text("TargetImage")), "target_pid", d.text("TargetProcessId"))
	}
	switch id {
	case "10":
		// Programs open each other all day. Only reading the memory of the
		// sign-in service, where the passwords are, is worth passing on.
		source, target := d.text("SourceImage"), d.text("TargetImage")
		if !strings.EqualFold(baseName(target), "lsass.exe") || !readsMemory(d.text("GrantedAccess")) || windowsItself(source, d.text("CallTrace")) {
			return nil, true
		}
		return one("credential_access", "memory of lsass.exe opened", "technique", "lsass_access", "target", target,
			"process_name", baseName(source), "executable_path", source, "pid", d.text("SourceProcessId"),
			"user", d.text("SourceUser"), "granted_access", d.text("GrantedAccess"), "installed_program", installed(source, d.text("CallTrace")))
	case "1":
		if image == "" {
			return nil, false
		}
		return one("process_start", "process started", "command_line", d.text("CommandLine"),
			"parent_process", baseName(d.text("ParentImage")), "parent_path", d.text("ParentImage"), "parent_command_line", d.text("ParentCommandLine"),
			"original_file_name", d.text("OriginalFileName"), "integrity_level", d.text("IntegrityLevel"), "working_folder", d.text("CurrentDirectory"),
			"hash", sha256Of(d.text("Hashes")))
	case "3":
		events, ok := one("network_connection", "network connection", "dest_port", d.text("DestinationPort"), "protocol", d.text("Protocol"))
		network(events[0], d.text("SourceIp"), d.text("DestinationIp"))
		return events, ok
	case "6":
		loaded := d.text("ImageLoaded")
		if loaded == "" {
			return nil, false
		}
		return one("driver_load", "driver loaded", "driver_name", baseName(loaded), "path", loaded,
			"hash", sha256Of(d.text("Hashes")), "signed", d.text("Signed"), "signature", d.text("Signature"))
	case "8":
		// Normal software also creates remote threads, so this is a lead.
		return injection("CreateRemoteThread")
	case "25":
		return injection("process tampering")
	case "11", "23", "26":
		target := d.text("TargetFilename")
		if target == "" {
			return nil, false
		}
		if id == "11" {
			return one("file_created", "file created", "path", target)
		}
		return one("file_deleted", "file deleted", "path", target)
	case "13":
		key := d.text("TargetObject")
		if strings.Contains(strings.ToLower(key), `\currentversion\run`) {
			return one("registry_run_key", "run key changed", "name", baseName(key), "path", key, "command", d.text("Details"))
		}
	case "19", "20", "21":
		return one("wmi_subscription", "WMI subscription changed", "name", d.text("Name", "Consumer"), "command", d.text("Destination", "Query"))
	case "22":
		name := d.text("QueryName")
		if name == "" {
			return nil, false
		}
		return one("dns_query", "DNS query", "domain", name, "query_status", d.text("QueryStatus"))
	}
	kind, fields := sysmonLead(id, d)
	if kind == "" {
		return nil, true
	}
	events, ok := one(kind, strings.ReplaceAll(kind, "_", " ")+" reported by Sysmon", fields...)
	if kind == "external_finding" {
		events[0].Severity, events[0].Details["reported_by"] = core.SeverityMedium, "Sysmon"
	}
	return events, ok
}

// readsMemory reports access rights that let a program copy the memory, itself
// or through a copy of the process. A mask that cannot be read counts.
func readsMemory(mask string) bool {
	rights, err := strconv.ParseUint(strings.TrimPrefix(strings.ToLower(strings.TrimSpace(mask)), "0x"), 16, 32)
	return err != nil || rights&(0x10|0x80) != 0
}

// windowsItself needs two things: a system program in a folder that only an
// administrator can write to, and no call from code outside its own files.
func windowsItself(source, callTrace string) bool {
	trace := strings.ToLower(callTrace)
	if strings.Contains(trace, "unknown") || strings.Contains(trace, "dbgcore") || strings.Contains(trace, "dbghelp") {
		return false
	}
	path := strings.ToLower(source)
	if strings.Contains(path, `..`) {
		return false
	}
	switch name := baseName(path); name {
	case "wininit.exe", "csrss.exe", "services.exe", "lsm.exe", "winlogon.exe", "svchost.exe":
		return path == `c:\windows\system32\`+name
	case "wmiprvse.exe":
		return path == `c:\windows\system32\wbem\`+name
	case "msmpeng.exe":
		return strings.HasPrefix(path, `c:\programdata\microsoft\windows defender\platform\`) || path == `c:\program files\windows defender\`+name
	}
	return false
}

// installed reports a program in the folder for installed programs whose own
// files made the call, as virus scanners from other makers do.
func installed(source, callTrace string) string {
	path, trace := strings.ToLower(source), strings.ToLower(callTrace)
	if trace == "" || strings.Contains(trace, "unknown") || strings.Contains(trace, "dbgcore") || strings.Contains(trace, "dbghelp") || strings.Contains(path, `..`) ||
		!strings.HasPrefix(path, `c:\program files\`) && !strings.HasPrefix(path, `c:\program files (x86)\`) {
		return ""
	}
	return "true"
}

func sha256Of(hashes string) string {
	for part := range strings.SplitSeq(hashes, ",") {
		if v, ok := strings.CutPrefix(strings.TrimSpace(part), "SHA256="); ok {
			return strings.ToLower(v)
		}
	}
	return ""
}

// --- Wazuh (alerts.json) ---

func parseWazuh(r record) ([]*core.SecurityEvent, bool) {
	rule, agent, fim := r.at("rule"), r.at("agent"), r.at("syscheck")
	level, err := strconv.Atoi(rule.text("level"))
	name := rule.text("description")
	if err != nil || level < 0 || level > 16 || name == "" {
		return nil, false
	}
	// Wazuh calls 12 and above high importance and 15 and above severe attacks.
	severity := core.SeverityInfo
	switch {
	case level >= 15:
		severity = core.SeverityCritical
	case level >= 12:
		severity = core.SeverityHigh
	case level >= 7:
		severity = core.SeverityMedium
	case level >= 4:
		severity = core.SeverityLow
	}
	host := agent.text("name")
	data := r.at("data")
	event := finding(severity, name, rule.text("level"), "rule_id", rule.text("id"),
		"techniques", strings.Join(rule.at("mitre").list("id"), ", "), "path", fim.text("path"),
		"user", data.text("dstuser", "srcuser"), "host_id", host)
	events := []*core.SecurityEvent{network(event, data.text("srcip"), data.text("dstip"))}

	if path := fim.text("path"); path != "" {
		kind := map[string]string{"added": "file_created", "modified": "file_modified", "deleted": "file_deleted"}[fim.text("event")]
		if kind != "" {
			events = append(events, endpointEvent(kind, core.SeverityInfo, "file "+fim.text("event"), "path", path,
				"hash", fim.text("sha256_after"), "old_hash", fim.text("sha256_before"),
				"process_name", baseName(fim.at("audit", "process").text("name")), "user", fim.at("audit", "user").text("name"), "host_id", host))
		}
	}
	return events, true
}

// --- osquery (results log) ---

func parseOsquery(r record) ([]*core.SecurityEvent, bool) {
	query, host := r.text("name"), r.text("hostIdentifier", "hostname")
	if query == "" {
		return nil, false
	}
	var rows []any
	switch {
	case r.at("columns") != nil:
		if r.text("action") == "removed" {
			return nil, true // the row is gone; nothing new to check
		}
		rows = []any{r["columns"]}
	case r.at("diffResults") != nil:
		rows, _ = r.at("diffResults")["added"].([]any)
	case r["snapshot"] != nil:
		rows, _ = r["snapshot"].([]any)
	default:
		return nil, false
	}
	complete := len(rows) <= maxOsqueryRows
	var events []*core.SecurityEvent
	for _, row := range rows[:min(len(rows), maxOsqueryRows)] {
		columns, _ := row.(map[string]any)
		if event := osqueryRow(columns, query, host); event != nil {
			events = append(events, event)
		}
	}
	// Too many rows is reported as a line that was not fully read.
	return events, complete
}

// osqueryRow recognizes a row by its columns, because a query name is free text.
func osqueryRow(c record, query, host string) *core.SecurityEvent {
	add := func(kind, summary string, fields ...string) *core.SecurityEvent {
		return endpointEvent(kind, core.SeverityInfo, summary, append(fields, "query", query, "host_id", host)...)
	}
	path := c.text("path")
	switch {
	case c.text("target_path") != "" && c.text("action") != "": // file_events
		kind := map[string]string{"CREATED": "file_created", "UPDATED": "file_modified", "DELETED": "file_deleted", "MOVED_TO": "file_created", "MOVED_FROM": "file_deleted"}[strings.ToUpper(c.text("action"))]
		if kind == "" {
			return nil
		}
		return add(kind, "file "+strings.ToLower(c.text("action")), "path", c.text("target_path"), "hash", c.text("sha256"))
	case c.text("remote_address") != "": // process_open_sockets, socket_events
		if ipOnly(c.text("remote_address")) == "" || c.text("remote_port") == "0" {
			return nil
		}
		return network(add("network_connection", "open connection", "pid", c.text("pid"), "process_name", baseName(path), "dest_port", c.text("remote_port")),
			c.text("local_address"), c.text("remote_address"))
	case c.text("cmdline") != "" && c.text("pid") != "": // processes, process_events
		name := c.text("name")
		if name == "" {
			name = baseName(path)
		}
		if name == "" {
			name = baseName(strings.Fields(c.text("cmdline") + " ?")[0])
		}
		return add("process_start", "process reported", "process_name", name, "executable_path", path,
			"command_line", c.text("cmdline"), "pid", c.text("pid"), "user_uid", c.text("uid"))
	case c.text("command") != "" && (c.text("minute") != "" || c.text("event") != ""): // crontab
		return add("cron_job", "cron job reported", "name", path, "command", c.text("command"), "path", path)
	case c.text("source") != "" && c.text("name") != "" && c.text("args") != "": // startup_items
		return add("startup_item", "startup item reported", "name", c.text("name"), "path", path, "command", strings.TrimSpace(path+" "+c.text("args")))
	case c.text("image") != "" && c.text("signed") != "" && c.text("service_key") != "": // drivers
		return add("driver_load", "driver reported", "driver_name", baseName(c.text("image")), "path", c.text("image"), "signed", c.text("signed"))
	}
	return nil
}
