package collect

import (
	"cmp"
	"crypto/sha256"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"

	lru "github.com/hashicorp/golang-lru/v2"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/1sec-project/1sec/internal/psscript"
)

const (
	windowsOldAfter  = 10 * time.Minute // an older record is shown, but must not block an address now
	windowsRepeat    = 24 * time.Hour   // the same service, task or script again is counted, not told
	maxScriptWindow  = 256 << 10        // text of one script that is checked at once
	scriptOverlap    = 8 << 10
	maxOpenScripts   = 64
	scriptWait       = 10 * time.Second // for the other parts of a script
	threatWait       = 20 * time.Second // for what Defender did with a find
	auditWait        = 10 * time.Second // for the end of a change of the audit policy
	sameTask         = time.Minute      // between two records about one change of a task
	taskWait         = 5 * time.Second  // for the other record, which has the command
	stopWait         = 15 * time.Second // for a record that Windows shuts down
	shutdownTakes    = 5 * time.Minute
	maxWaiting       = 256
	maxTaskActions   = 8
	maxTaskFile      = 256 << 10
	sharesPerMinute  = 3000
	maxWindowsDetail = 4096
)

// windowsRecord is one record of a log, whatever wrote it.
type windowsRecord struct {
	id     int
	number int64
	at     time.Time
	event  windowsEvent
	data   map[string]string
}

func decodeWindowsRecord(text string) *windowsRecord {
	w, ok := readWindowsEvent(text)
	if !ok || w.System.EventRecordID == 0 && w.System.EventID == 0 {
		return nil // the number of the kind alone can be 0
	}
	r := &windowsRecord{id: w.System.EventID, number: w.System.EventRecordID, event: w, data: w.fields()}
	if at, err := time.Parse(time.RFC3339Nano, w.System.TimeCreated.SystemTime); err == nil {
		r.at = at.UTC()
	}
	return r
}

// get returns the first field with a value.
func (r *windowsRecord) get(names ...string) string {
	for _, name := range names {
		if v := r.data[name]; v != "" && v != "-" {
			return v
		}
	}
	return ""
}

func (r *windowsRecord) from(provider string) bool {
	return strings.EqualFold(r.event.System.Provider.Name, provider)
}

type openScript struct {
	parts       map[int]string
	total, next int
	text        string // the window that waits for its check
	first       time.Time
	record      *windowsRecord
	status      *WindowsLogStatus
	cut         bool
	rule        psscript.Rule // the most serious find so far
	excerpt     string
	others      []string // what else was found
	sum         [32]byte // of the text with the find
}

type foundThreat struct {
	event *core.SecurityEvent
	until time.Time
	after bool // it was told before Defender said what it did
}

type auditChange struct {
	event *core.SecurityEvent
	until time.Time
	off   []string
}

// waitingEvent is told when its time is over, unless another record explains it.
type waitingEvent struct {
	event     *core.SecurityEvent
	at, until time.Time
}

type windowsParser struct {
	tag    string
	groups map[string]bool
	// Another source reads the sign-ins, so Remote Desktop must not repeat them.
	signInsKnown bool
	signIns      *WindowsSignInCollector
	sessions     *lru.Cache[string, string]    // address of a session, by its number
	seen         *lru.Cache[string, time.Time] // what was told
	clean        *lru.Cache[[32]byte, bool]    // scripts without a find
	created      *lru.Cache[string, time.Time] // new accounts
	files        *lru.Cache[string, time.Time] // on shares; so many that they would push the rest out
	tasks        *lru.Cache[string, time.Time] // when the command of a task was told
	names        *lru.Cache[string, string]    // of accounts, by their SID

	scripts map[string]*openScript
	threats map[string]*foundThreat
	audit   map[string]*auditChange
	unnamed map[string]waitingEvent // tasks whose command is not known yet
	stopped []waitingEvent          // Sysmon stopped
	downs   []time.Time             // Windows was told to shut down

	controller bool // this computer hands out tickets, so it is a domain controller

	minute   time.Time
	shares   int
	readTask func(name string) (string, error) // tests replace it
	address  func() string
	nameOf   func(sid string) string
}

func newWindowsParser(tag string, groups []string) *windowsParser {
	p := &windowsParser{tag: tag, groups: map[string]bool{}, signIns: NewWindowsSignInCollector("", tag), scripts: map[string]*openScript{},
		threats: map[string]*foundThreat{}, audit: map[string]*auditChange{}, unnamed: map[string]waitingEvent{}, readTask: readTaskFile, address: ownAddress,
		nameOf: accountName}
	for _, group := range groups {
		p.groups[group] = true
	}
	p.sessions, _ = lru.New[string, string](8192)
	p.seen, _ = lru.New[string, time.Time](8192)
	p.clean, _ = lru.New[[32]byte, bool](8192)
	p.created, _ = lru.New[string, time.Time](1024)
	p.files, _ = lru.New[string, time.Time](8192)
	p.tasks, _ = lru.New[string, time.Time](1024)
	p.names, _ = lru.New[string, string](1024)
	return p
}

// event starts an event that only reports: it never starts a response on this
// computer by itself.
func (p *windowsParser) event(r *windowsRecord, kind, summary string, fields ...string) *core.SecurityEvent {
	for i := 1; i < len(fields); i += 2 {
		if limit := maxWindowsDetail; len(fields[i]) > limit && fields[i-1] != "command_line" && fields[i-1] != "command" {
			fields[i] = strings.ToValidUTF8(fields[i][:limit], "")
		}
	}
	event := endpointEvent(kind, core.SeverityInfo, summary, fields...)
	event.Source, event.ObservationOnly = "collector:"+p.tag, true
	event.Details["reported_by"] = "windows"
	event.Details["windows_event_id"] = strconv.Itoa(r.id)
	if host := r.event.System.Computer; host != "" {
		event.Details["host_id"] = host
	}
	return event
}

// again reports whether the same thing was seen within the last day, and
// remembers it.
func (p *windowsParser) again(now time.Time, key string) bool {
	key = strings.ToLower(key)
	at, known := p.seen.Get(key)
	if known && now.Sub(at) < windowsRepeat && !now.Before(at) {
		return true
	}
	p.seen.Add(key, now)
	return false
}

// parse returns the events of one record. Most records need none.
func (p *windowsParser) parse(r *windowsRecord, now time.Time, status *WindowsLogStatus, count func(func())) []*core.SecurityEvent {
	events := p.events(r, now, status, count)
	out := events[:0]
	for _, event := range events {
		if event == nil {
			continue
		}
		p.stamp(event, r.at, now)
		out = append(out, event)
	}
	return out
}

func (p *windowsParser) stamp(event *core.SecurityEvent, at, now time.Time) {
	if at.IsZero() {
		return
	}
	event.Timestamp = at
	if now.Sub(at) > windowsOldAfter {
		event.ObservationOnly = true
		event.Details["logged_at"] = at.Format(time.RFC3339)
	}
}

func (p *windowsParser) events(r *windowsRecord, now time.Time, status *WindowsLogStatus, count func(func())) []*core.SecurityEvent {
	one := func(event *core.SecurityEvent) []*core.SecurityEvent { return []*core.SecurityEvent{event} }
	repeated := func(key string) bool {
		if !p.again(now, key) {
			return false
		}
		count(func() { status.Repeated++ })
		return true
	}
	switch r.event.System.Channel {
	case sysmonLog:
		return p.sysmon(r, now)
	case powershellLog, pwshLog:
		return p.script(r, now, status, count)
	case defenderLog:
		return p.defender(r, now)
	case rdpLog:
		return p.remoteDesktop(r, now)
	case taskLog:
		return p.taskFromFile(r, now, repeated)
	case applicationLog:
		return one(p.sqlServer(r))
	case systemLog:
		if shutsDown(r) {
			p.downs = append(p.downs[max(len(p.downs)-15, 0):], r.at)
			return nil
		}
		switch {
		case r.id == 7045 && r.from("Service Control Manager"):
			return one(p.service(r, r.get("ServiceName"), r.get("ImagePath"), r.get("ServiceType"), r.get("StartType"), r.get("AccountName"), repeated))
		case r.id == 104 && r.from("Microsoft-Windows-Eventlog"):
			return one(p.cleared(r, cmp.Or(r.get("Channel"), "a log without a name")))
		}
		return nil
	}
	switch r.id {
	case windowsSignedIn, windowsRefused:
		if session := r.data["TargetLogonId"]; r.id == windowsSignedIn && session != "" {
			if address := windowsAddress(r.data["IpAddress"]); address != "" || slices.Contains(localSessions, r.data["LogonType"]) {
				p.sessions.Add(session, address)
			}
			p.name(r.get("TargetUserSid"), r.get("TargetUserName"))
		}
		if p.groups["signins"] {
			return one(p.signIns.signIn(&r.event, r.data))
		}
	case 4688:
		if core.StartRecordTaken(r.at) { // the process check has this record already
			count(func() { status.Repeated++ })
			return nil
		}
		program := r.get("NewProcessName")
		user := cmp.Or(r.get("TargetUserName"), r.get("SubjectUserName"))
		if program == "" {
			return nil
		}
		return one(p.event(r, "process_start", "process started", "process_name", baseName(program), "executable_path", program,
			"command_line", r.get("CommandLine"), "parent_process", baseName(r.get("ParentProcessName")), "parent_path", r.get("ParentProcessName"),
			"pid", decimal(r.get("NewProcessId")), "parent_process_id", decimal(r.get("ProcessId")), "user", user))
	case 4697:
		return one(p.service(r, r.get("ServiceName"), r.get("ServiceFileName"), r.get("ServiceType"), r.get("ServiceStartType"), r.get("ServiceAccount"), repeated))
	case 4698:
		return p.task(r, now, r.get("TaskName"), r.get("TaskContent"), "created", r.get("SubjectUserName"), repeated)
	case 4702:
		return p.task(r, now, r.get("TaskName"), r.get("TaskContentNew"), "updated", r.get("SubjectUserName"), repeated)
	case 1102:
		if r.from("Microsoft-Windows-Eventlog") {
			return one(p.cleared(r, securityLog))
		}
	case 4719:
		p.auditPolicy(r, now)
	case 4720, 4722, 4724, 4725, 4726, 4728, 4732, 4738, 4740, 4756, 4767:
		return one(p.account(r, now))
	case 4768, 4769, 4771:
		p.controller = true
		return one(p.kerberos(r))
	case 4776:
		return one(p.passwordCheck(r))
	case 4662:
		return one(p.directory(r))
	case 5145:
		return p.share(r, now, status, count)
	}
	return nil
}

// decimal turns the hexadecimal process number of the Security log into the
// form that everything else uses.
func decimal(text string) string {
	if n, err := strconv.ParseUint(text, 0, 32); err == nil {
		return strconv.FormatUint(n, 10)
	}
	return ""
}

// --- Services ---

func (p *windowsParser) service(r *windowsRecord, name, command, kind, start, account string, repeated func(string) bool) *core.SecurityEvent {
	if name == "" || repeated("service|"+name+"|"+command) {
		return nil
	}
	if isDriver(kind, command) {
		return p.event(r, "driver_load", "driver installed", "driver_name", baseName(command), "path", plainWindowsPath(command),
			"action", "installed", "service_name", name)
	}
	return p.event(r, "windows_service", "service installed", "name", name, "command", command, "action", "created", "start_type", start,
		"service_type", kind, "user", account)
}

// A path without blanks or in quotes, so that a command cannot pass as a driver
// with a second word at its end.
var driverFile = regexp.MustCompile(`(?i)^(\\\?\?\\)?([^\s"]+|"[^"]+")\.sys$|^"[^"]+\.sys"$`)

// isDriver goes by the type that Windows writes. The System log has it as words,
// in the language of Windows, so there the file can have to decide.
func isDriver(kind, command string) bool {
	if number, err := strconv.ParseUint(kind, 0, 32); err == nil {
		return number&0xb != 0
	}
	kind = strings.ToLower(kind)
	return strings.Contains(kind, "driver") || !strings.Contains(kind, "service") && driverFile.MatchString(strings.TrimSpace(command))
}

var nativePrefix = regexp.MustCompile(`(?i)^"?(\\\?\?\\|\\systemroot\\|%systemroot%\\|system32\\)`)

// plainWindowsPath writes the kernel's forms of a path as people know them.
func plainWindowsPath(path string) string {
	return nativePrefix.ReplaceAllStringFunc(path, func(prefix string) string {
		switch strings.ToLower(strings.Trim(prefix, `"`)) {
		case `\??\`:
			return ""
		case `system32\`:
			return `C:\Windows\System32\`
		}
		return `C:\Windows\`
	})
}

// --- Scheduled tasks ---

type windowsTask struct {
	Actions struct {
		Exec []struct {
			Command          string
			Arguments        string
			WorkingDirectory string
		}
		ComHandler []struct {
			ClassID string `xml:"ClassId"`
		}
	}
	Settings struct{ Hidden string }
}

func readTaskXML(text string) (task windowsTask, err error) {
	decoder := xml.NewDecoder(strings.NewReader(text))
	// The text says UTF-16, but it was converted when the record was written.
	decoder.CharsetReader = func(_ string, in io.Reader) (io.Reader, error) { return in, nil }
	err = decoder.Decode(&task)
	return task, err
}

func (p *windowsParser) task(r *windowsRecord, now time.Time, name, content, action, user string, repeated func(string) bool) []*core.SecurityEvent {
	if name == "" {
		return nil
	}
	task, err := readTaskXML(content)
	key := strings.ToLower(name)
	if err != nil {
		told, known := p.tasks.Get(key)
		if known && r.at.Sub(told).Abs() < sameTask || repeated("task|"+name+"|unknown") {
			return nil
		}
		event := p.event(r, "scheduled_task", "scheduled task "+action, "name", name, "action", action, "user", user, "command_unknown", "true")
		if len(p.unnamed) >= maxWaiting {
			return []*core.SecurityEvent{event}
		}
		p.stamp(event, r.at, now)
		p.unnamed[key] = waitingEvent{event, r.at, now.Add(taskWait)}
		return nil
	}
	p.tasks.Add(key, r.at)
	if waiting, ok := p.unnamed[key]; ok && r.at.Sub(waiting.at).Abs() < sameTask {
		delete(p.unnamed, key) // this record says what it starts
		p.seen.Remove("task|" + key + "|unknown")
	}
	var events []*core.SecurityEvent
	for i, exec := range task.Actions.Exec {
		command := strings.TrimSpace(strings.TrimSpace(exec.Command) + " " + strings.TrimSpace(exec.Arguments))
		if i == maxTaskActions-1 { // the rest in one piece, so that nothing is lost
			for _, more := range task.Actions.Exec[i+1:] {
				command += " && " + more.Command + " " + more.Arguments
			}
		}
		folder := strings.TrimSpace(exec.WorkingDirectory)
		if i >= maxTaskActions || repeated(strings.TrimSuffix("task|"+name+"|"+command+"|"+folder, "|")) {
			continue
		}
		if len(command) > maxCommand {
			command = command[:maxCommand]
		}
		events = append(events, p.event(r, "scheduled_task", "scheduled task "+action, "name", name, "command", command, "action", action, "user", user,
			"hidden", hiddenTask(task.Settings.Hidden), "working_directory", folder))
	}
	for _, handler := range task.Actions.ComHandler {
		if !repeated("task|" + name + "|" + handler.ClassID) {
			events = append(events, p.event(r, "scheduled_task", "scheduled task "+action, "name", name, "com_handler", handler.ClassID, "action", action, "user", user))
			break
		}
	}
	return events
}

const maxCommand = 32 << 10 // the longest command line of Windows

func hiddenTask(text string) string {
	if strings.EqualFold(strings.TrimSpace(text), "true") {
		return "true"
	}
	return ""
}

// taskFromFile handles the log of the Task Scheduler. It names the task only, so
// the command comes from the file of the task.
func (p *windowsParser) taskFromFile(r *windowsRecord, now time.Time, repeated func(string) bool) []*core.SecurityEvent {
	name := r.get("TaskName")
	content, err := "", errors.New("no name")
	if name != "" {
		content, err = p.readTask(name)
	}
	if err != nil {
		content = ""
	}
	action := map[int]string{106: "created", 140: "updated"}[r.id]
	if action == "" {
		return nil
	}
	return p.task(r, now, name, content, action, r.get("UserContext", "UserName"), repeated)
}

func readTaskFile(name string) (string, error) {
	root := os.Getenv("SystemRoot")
	if root == "" || !strings.HasPrefix(name, `\`) || strings.Contains(name, "..") || strings.ContainsAny(name, `:%/*?"<>|`) {
		return "", errors.New("not the name of a task")
	}
	file, err := os.Open(filepath.Join(root, "System32", "Tasks") + name) // #nosec G703 -- the name was checked above
	if err != nil {
		return "", err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, maxTaskFile+1))
	if err != nil || len(data) > maxTaskFile {
		return "", errors.New("the file of the task cannot be read or is too large")
	}
	if len(data) >= 2 && data[0] == 0xff && data[1] == 0xfe {
		units := make([]uint16, 0, len(data)/2)
		for i := 2; i+1 < len(data); i += 2 {
			units = append(units, uint16(data[i])|uint16(data[i+1])<<8)
		}
		return string(utf16.Decode(units)), nil
	}
	return string(data), nil
}

// --- Logs and the audit policy ---

// turnedOff tells that somebody switched a log off while it was read.
func (p *windowsParser) turnedOff(log string, now time.Time) *core.SecurityEvent {
	r := &windowsRecord{at: now}
	r.event.System.Computer, _ = os.Hostname()
	event := p.event(r, "protection_change", "log turned off", "change", "the log "+log+" was turned off", "product", "Windows", "log", log)
	delete(event.Details, "windows_event_id")
	p.stamp(event, now, now)
	return event
}

func (p *windowsParser) cleared(r *windowsRecord, log string) *core.SecurityEvent {
	saved := ""
	if r.get("BackupPath") != "" {
		saved = "true"
	}
	return p.event(r, "log_cleared", "log cleared", "log", log, "user", r.get("SubjectUserName"), "saved_first", saved)
}

// auditNames are the parts that matter most for detection.
var auditNames = map[string]string{
	"0cce9215": "sign-ins", "0cce922b": "process starts", "0cce9227": "scheduled tasks", "0cce9211": "new services",
	"0cce922f": "changes of the audit policy", "0cce9235": "user accounts", "0cce9237": "groups", "0cce9240": "Kerberos tickets",
	"0cce9242": "Kerberos sign-ins", "0cce923b": "directory access", "0cce9244": "file shares", "0cce923f": "checked passwords",
	"0cce921b": "sign-ins with special rights", "0cce923c": "directory changes",
}

// auditPolicy collects a change of the audit policy. Group policy often switches
// a part off and on again within a second, which is no change.
func (p *windowsParser) auditPolicy(r *windowsRecord, now time.Time) {
	part := strings.ToLower(strings.Trim(r.get("SubcategoryGuid"), "{}"))
	name := cmp.Or(auditNames[part[:min(len(part), 8)]], "part "+cmp.Or(part, "without a number"))
	change := r.get("AuditPolicyChanges")
	user := r.get("SubjectUserName")
	waiting := p.audit[user]
	off := strings.Contains(change, "%%8448") || strings.Contains(change, "%%8450") // success or failure removed
	if waiting == nil {
		if !off || len(p.audit) >= maxWaiting {
			return
		}
		waiting = &auditChange{event: p.event(r, "audit_policy_change", "auditing was reduced", "user", user)}
		p.stamp(waiting.event, r.at, now)
		p.audit[user] = waiting
	}
	waiting.until = now.Add(auditWait)
	waiting.off = slices.DeleteFunc(waiting.off, func(s string) bool { return s == name })
	if off && len(waiting.off) < 64 {
		waiting.off = append(waiting.off, name)
	}
}

// --- Accounts ---

// The rights that an account gained, from the numbers in ntsam.h.
const (
	accountNoPassword    = 0x4
	accountReversible    = 0x800
	accountDelegation    = 0x2000
	accountNoPreAuth     = 0x10000
	accountActsForOthers = 0x40000
)

// windowsGroups gives the built-in groups their English names. Their numbers
// are the same in every language.
var windowsGroups = map[string]string{
	"544": "Administrators", "548": "Account Operators", "549": "Server Operators", "550": "Print Operators", "551": "Backup Operators",
	"555": "Remote Desktop Users", "580": "Remote Management Users", "512": "Domain Admins", "518": "Schema Admins", "519": "Enterprise Admins",
	"520": "Group Policy Creator Owners", "526": "Key Admins", "527": "Enterprise Key Admins", "545": "Users", "546": "Guests", "513": "Domain Users",
}

func groupName(sid, name string) string {
	_, number, _ := strings.Cut(sid, "S-1-5-32-")
	if number == "" && strings.HasPrefix(sid, "S-1-5-21-") {
		number = sid[strings.LastIndexByte(sid, '-')+1:]
	}
	return cmp.Or(windowsGroups[number], name)
}

func memberName(dn, sid string) string {
	if len(dn) > 3 && strings.EqualFold(dn[:3], "CN=") {
		name := []byte{}
		for i := 3; i < len(dn) && dn[i] != ','; i++ {
			if dn[i] == '\\' && i+1 < len(dn) {
				i++ // a comma that belongs to the name
			}
			name = append(name, dn[i])
		}
		return string(name)
	}
	return cmp.Or(dn, sid)
}

// localSessions are the kinds of sign-in at this computer itself: at the screen,
// for a job or service, unlocked, with other rights, or without the network.
var localSessions = []string{"2", "4", "5", "7", "9", "11", "13"}

// name remembers what an account is called, because some records have its SID only.
func (p *windowsParser) name(sid, name string) {
	if strings.HasPrefix(sid, "S-1-5-21-") && name != "" {
		p.names.Add(sid, name)
	}
}

// member finds the name of an account that was added to a group.
func (p *windowsParser) member(dn, sid string) string {
	if dn != "" {
		return memberName(dn, sid)
	}
	name, known := p.names.Get(sid)
	if !known {
		name = p.nameOf(sid)
		p.name(sid, name)
	}
	return cmp.Or(name, sid)
}

func (p *windowsParser) account(r *windowsRecord, now time.Time) *core.SecurityEvent {
	account, by := r.get("TargetUserName"), r.get("SubjectUserName")
	source, known := p.sessions.Get(r.data["SubjectLogonId"])
	here := known && source == ""
	if here {
		source = p.address()
	}
	if account == "" {
		return nil
	}
	p.name(r.get("TargetSid"), account)
	add := func(kind, summary string, fields ...string) *core.SecurityEvent {
		event := p.event(r, kind, summary, append(fields, "domain", r.get("TargetDomainName"), "subject_logon_id", r.get("SubjectLogonId"))...)
		event.SourceIP = source
		if here {
			event.Details["address_is"] = "this computer, where the session began"
		}
		return event
	}
	change := func(action, weakened string) *core.SecurityEvent {
		return add("account_change", "account "+action, "account", account, "action", action, "user", by, "weakened", weakened)
	}
	switch r.id {
	case 4720:
		p.created.Add(strings.ToLower(account), now)
		return add("user_created", "account created", "user_id", account, "username", account, "name", r.get("DisplayName"), "created_by", by)
	case 4722:
		if strings.HasSuffix(r.get("TargetSid"), "-501") {
			return change("enabled", "the guest account was switched on")
		}
		return change("enabled", "")
	case 4724:
		if at, ok := p.created.Get(strings.ToLower(account)); ok && now.Sub(at) < time.Minute {
			return nil // the first password of a new account
		}
		return add("password_reset", "password set by another account", "user_id", account, "username", account, "initiated_by", by, "method", "admin console")
	case 4725:
		return change("disabled", "")
	case 4726:
		return change("deleted", "")
	case 4767:
		return change("unlocked", "")
	case 4740:
		event := p.event(r, "account_change", "account locked", "account", account, "action", "locked", "caller_computer", r.get("TargetDomainName"))
		return event
	case 4738:
		return change("changed", weakened(r.get("OldUacValue"), r.get("NewUacValue")))
	}
	// 4728, 4732 and 4756: a member was added to a group.
	sid, member := r.get("TargetSid"), r.get("MemberSid")
	if sid == "S-1-5-32-544" && strings.HasSuffix(member, "-512") && r.get("SubjectUserSid") == "S-1-5-18" {
		return nil // joining a domain adds its administrators
	}
	return add("role_change", "member added to a group", "user_id", p.member(r.get("MemberName"), member), "new_role", groupName(sid, account),
		"granted_by", by, "member_sid", member)
}

func weakened(before, after string) string {
	old, err := strconv.ParseUint(before, 0, 32)
	now, err2 := strconv.ParseUint(after, 0, 32)
	if err != nil || err2 != nil {
		return ""
	}
	var what []string
	for _, right := range []struct {
		bit  uint64
		text string
	}{
		{accountNoPreAuth, "no Kerberos pre-authentication is needed"}, {accountReversible, "the password is stored so that it can be read"},
		{accountDelegation, "it may act for everybody on any service"}, {accountActsForOthers, "it may act for others without their password"},
		{accountNoPassword, "no password is needed"},
	} {
		if now&^old&right.bit != 0 {
			what = append(what, right.text)
		}
	}
	return strings.Join(what, "; ")
}

// --- Domain controllers ---

func (p *windowsParser) kerberos(r *windowsRecord) *core.SecurityEvent {
	address := windowsAddress(r.data["IpAddress"])
	user, service, status := r.get("TargetUserName"), r.get("ServiceName"), strings.ToLower(r.get("Status"))
	if user == "" {
		return nil
	}
	refused := func(reason string) *core.SecurityEvent {
		event := p.event(r, "auth_failure", "authentication failure user="+user, "username", user, "domain", r.get("TargetDomainName"), "reason", reason, "auth_method", "kerberos")
		event.SourceIP, event.Severity = address, core.SeverityMedium
		return event
	}
	decoy := p.signIns.decoys.Match(user, r.get("TargetDomainName"), false) != ""
	switch {
	case r.id == 4771 && status == "0x18" && !strings.HasSuffix(user, "$"):
		return refused("wrong password")
	case r.id == 4768 && status == "0x6":
		return refused("unknown user")
	case r.id == 4771, status != "" && status != "0x0":
		// A clock that is wrong or an expired password says nothing about an attacker.
		return p.decoySignIn(r, decoy, "auth_attempt", "kerberos", address)
	}
	fields := []string{"event_id", strconv.Itoa(r.id), "username", user, "domain", r.get("TargetDomainName"), "service_name", service,
		"encryption_type", r.get("TicketEncryptionType"), "ticket_options", r.get("TicketOptions")}
	if r.id == 4768 {
		if r.data["PreAuthType"] != "0" { // an ordinary sign-in
			return p.decoySignIn(r, decoy, "auth_success", "kerberos", address)
		}
		fields = append(fields, "ticket_type", "TGT", "pre_auth_type", "0")
	} else {
		if !decoy && (strings.HasSuffix(service, "$") || strings.EqualFold(service, "krbtgt")) {
			return nil // long random passwords, which nobody can guess from a ticket
		}
		fields = append(fields, "ticket_type", "TGS")
	}
	event := p.event(r, "kerberos_event", "ticket given", fields...)
	event.SourceIP = address
	return event
}

// decoySignIn passes on a sign-in that would say nothing with any other account.
func (p *windowsParser) decoySignIn(r *windowsRecord, decoy bool, kind, method, address string) *core.SecurityEvent {
	if !decoy {
		return nil
	}
	user, status := r.get("TargetUserName"), r.get("Status")
	summary := "authentication success user=" + user
	if kind != "auth_success" {
		summary = "authentication refused user=" + user
	}
	event := p.event(r, kind, summary, "username", user, "domain", r.get("TargetDomainName"), "user_sid", personSID(r.get("TargetSid")),
		"workstation", strings.TrimLeft(r.get("Workstation"), `\`), "result_code", status, "auth_method", method)
	event.SourceIP = address
	return event
}

// passwordCheck reads the old kind of sign-in (NTLM) that another computer of the
// domain asks about. It names that computer, but no address. Away from a domain
// controller, record 4625 tells of the same sign-in.
func (p *windowsParser) passwordCheck(r *windowsRecord) *core.SecurityEvent {
	user := r.get("TargetUserName")
	reason := map[string]string{"0xc000006a": "wrong password", "0xc0000064": "unknown user"}[strings.ToLower(r.get("Status"))]
	if !p.controller || user == "" || strings.HasSuffix(user, "$") {
		return nil
	}
	if reason == "" {
		kind := "auth_attempt" // such as a wrong hour or a locked account
		if code := strings.ToLower(r.get("Status")); code == "0x0" {
			kind = "auth_success"
		}
		return p.decoySignIn(r, p.signIns.decoys.Match(user, "", false) != "", kind, "ntlm", "")
	}
	event := p.event(r, "auth_failure", "authentication failure user="+user, "username", user, "workstation", strings.TrimLeft(r.get("Workstation"), `\`), "reason", reason, "auth_method", "ntlm")
	event.Severity = core.SeverityMedium
	return event
}

// secretRights are the two rights that hand out password hashes. The third one,
// 1131f6aa, is used by programs that read the directory without its secrets.
var secretRights = regexp.MustCompile(`(?i)1131f6ad-9c07-11d1-f79f-00c04fc2dcd2|89e95b76-444d-4c62-991a-0facbeda640c`)

func (p *windowsParser) directory(r *windowsRecord) *core.SecurityEvent {
	if !secretRights.MatchString(r.get("Properties")) {
		return nil
	}
	event := p.event(r, "credential_access", "password hashes of the domain were copied", "username", r.get("SubjectUserName"), "domain", r.get("SubjectDomainName"),
		"properties", "DS-Replication-Get-Changes-All", "event_id", "4662")
	event.SourceIP, _ = p.sessions.Get(r.data["SubjectLogonId"])
	return event
}

// --- Remote Desktop ---

func (p *windowsParser) remoteDesktop(r *windowsRecord, now time.Time) []*core.SecurityEvent {
	source, user := windowsAddress(r.get("Address")), r.get("User")
	if source == "" || user == "" {
		return nil // at the screen of this computer
	}
	domain, name, found := strings.Cut(user, `\`)
	if !found {
		domain, name = "", user
	}
	var events []*core.SecurityEvent
	if !p.groups["signins"] && !p.signInsKnown {
		event := p.event(r, "auth_success", "authentication success user="+name, "username", name, "domain", domain, "logon_type", "10")
		event.SourceIP = source
		events = append(events, event)
	}
	if at, ok := p.seen.Get("rdp|" + user + "|" + source); !ok || now.Sub(at) >= time.Hour {
		p.seen.Add("rdp|"+user+"|"+source, now)
		event := p.event(r, "rdp_connection", "Remote Desktop session", "username", name, "domain", domain)
		event.SourceIP, event.DestIP = source, p.address()
		events = append(events, event)
	}
	return events
}

// ownAddress is the first address of this computer inside a private network.
func ownAddress() string {
	addresses, _ := net.InterfaceAddrs()
	for _, a := range addresses {
		if n, ok := a.(*net.IPNet); ok && n.IP.To4() != nil && n.IP.IsPrivate() {
			return n.IP.String()
		}
	}
	return ""
}

// --- File shares ---

const (
	shareWrites  = 0x2 | 0x4
	shareDeletes = 0x10000
)

var (
	adminShare  = regexp.MustCompile(`(?i)\\([a-z]|admin)\$$`)
	programFile = regexp.MustCompile(`(?i)\.(exe|dll|sys|scr|com|bat|cmd|ps1|psm1|vbs|vbe|js|jse|wsf|hta|msi|lnk)$`)
)

func (p *windowsParser) share(r *windowsRecord, now time.Time, status *WindowsLogStatus, count func(func())) []*core.SecurityEvent {
	mask, _ := strconv.ParseUint(r.get("AccessMask"), 0, 32)
	name, share, source := r.get("RelativeTargetName"), r.get("ShareName"), windowsAddress(r.data["IpAddress"])
	if mask&(shareWrites|shareDeletes) == 0 || name == "" || name == `\` || source == "" || strings.HasSuffix(strings.ToUpper(share), `\IPC$`) {
		return nil
	}
	user, path := r.get("SubjectUserName"), share+`\`+name
	if now.Sub(p.minute) >= time.Minute || now.Before(p.minute) {
		p.minute, p.shares = now, 0
	}
	if p.shares++; p.shares > sharesPerMinute {
		count(func() { status.Over++ })
		return nil
	}
	if at, ok := p.files.Get(source + path); ok && now.Sub(at) < time.Minute {
		count(func() { status.Repeated++ })
		return nil
	}
	p.files.Add(source+path, now)
	if adminShare.MatchString(share) && mask&shareWrites != 0 && programFile.MatchString(name) {
		event := p.event(r, "share_write", "program written over the network", "path", path, "user", user, "share", share)
		event.SourceIP = source
		return []*core.SecurityEvent{event}
	}
	event := p.event(r, "file_modified", "file changed over the network", "path", path, "user", user, "process_name", "network client "+source)
	event.SourceIP = source
	return []*core.SecurityEvent{event}
}

// --- Microsoft Defender ---

var (
	defenderExclusion = regexp.MustCompile(`(?i)\\exclusions\\(paths|extensions|processes|ipaddresses|temporarypaths)\\(.+?)(\s=\s0x\w+)?$`)
	defenderOff       = regexp.MustCompile(`(?i)\\(disable(antispyware|antivirus|realtimemonitoring|behaviormonitoring|ioavprotection|onaccessprotection|scriptscanning|scanonrealtimeenable|blockatfirstseen|intrusionpreventionsystem))\s=\s0x0*1$`)
	tamperOff         = regexp.MustCompile(`(?i)\\features\\tamperprotection\s=\s0x0*[04]$`)
)

func (p *windowsParser) defender(r *windowsRecord, now time.Time) []*core.SecurityEvent {
	const product = "Microsoft Defender"
	one := func(event *core.SecurityEvent) []*core.SecurityEvent { return []*core.SecurityEvent{event} }
	change := func(what, setting, value string) []*core.SecurityEvent {
		return one(p.event(r, "protection_change", what, "change", what, "setting", setting, "value", value, "product", product, "user", r.get("User")))
	}
	blocked := func(rule, path string, more ...string) []*core.SecurityEvent {
		event := p.event(r, "external_finding", rule, append(more, "rule", rule, "vendor_level", "blocked", "path", path,
			"process_name", baseName(r.get("Process Name")), "user", r.get("User", "Detection User"))...)
		event.Severity, event.Details["reported_by"] = core.SeverityMedium, product
		return one(event)
	}
	switch r.id {
	case 1015, 1116, 1117, 1118, 1119:
		return p.threat(r, now)
	case 1121:
		return blocked("Attack surface reduction rule "+r.get("ID"), r.get("Path"))
	case 1123:
		return blocked("Controlled folder access", r.get("Path"))
	case 1126:
		return blocked("Network protection", "", "target", r.get("Destination"))
	case 5001:
		return change("real-time protection was switched off", "", "")
	case 5010:
		return change("scanning for spyware was switched off", "", "")
	case 5012:
		return change("scanning for viruses was switched off", "", "")
	case 5013:
		return change("a change was stopped by Tamper Protection", r.get("Changed Type"), r.get("Value"))
	case 5007:
		value, old := r.get("New Value"), r.get("Old Value")
		if m := defenderExclusion.FindStringSubmatch(value); m != nil {
			return change("an exclusion was added", strings.ToLower(m[1]), m[2])
		}
		if m := defenderOff.FindStringSubmatch(value); m != nil && !strings.EqualFold(value, old) {
			return change("a part of the protection was switched off", m[1], "")
		}
		if tamperOff.MatchString(value) && !tamperOff.MatchString(old) {
			return change("Tamper Protection was switched off", "", "")
		}
	}
	return nil
}

// threatPlace is where Defender found something. That can be a whole command
// line, which can hold a password.
func threatPlace(path string) string {
	plain := strings.TrimPrefix(strings.TrimPrefix(path, "file:_"), "containerfile:_")
	if strings.Contains(plain, ":_") {
		return core.RedactCommandLine(plain)
	}
	return plain
}

// threat joins what Defender found with what it did about it. Windows writes
// two records for that.
func (p *windowsParser) threat(r *windowsRecord, now time.Time) []*core.SecurityEvent {
	name, id := r.get("Threat Name"), r.get("Detection ID")
	if name == "" {
		name = cmp.Or(r.get("Threat ID"), "a threat without a name")
	}
	level := r.get("Severity ID")
	severity := map[string]core.Severity{"1": core.SeverityLow, "2": core.SeverityMedium, "4": core.SeverityHigh, "5": core.SeverityHigh}[level]
	if severity == core.SeverityInfo {
		severity = core.SeverityMedium
	}
	waiting := p.threats[id]
	if waiting == nil || id == "" {
		event := p.event(r, "external_finding", name, "rule", name, "vendor_level", r.get("Severity Name"), "path", threatPlace(r.get("Path")), "rule_id", r.get("Threat ID"),
			"process_name", baseName(r.get("Process Name")), "user", r.get("Detection User", "User"), "category", r.get("Category Name"))
		event.Severity, event.Details["reported_by"] = severity, "Microsoft Defender"
		p.stamp(event, r.at, now)
		waiting = &foundThreat{event: event, until: now.Add(threatWait)}
	}
	failed := r.id == 1118 || r.id == 1119 || r.id == 1117 && !zeroCode(r.get("Error Code"))
	switch {
	case failed:
		waiting.event.Details["result"] = "Defender could not remove it"
		waiting.event.Details["vendor_level"] = strings.TrimSpace(r.get("Severity Name") + ", not removed")
		waiting.event.Severity = max(severity, core.SeverityHigh)
	case r.id == 1117:
		if waiting.after {
			delete(p.threats, id)
			return nil // it was told, and is now gone
		}
		action := cmp.Or(r.get("Action Name"), "handled")
		waiting.event.Details["result"] = "Defender: " + action
		waiting.event.Details["vendor_level"] = strings.TrimSpace(r.get("Severity Name") + ", " + action)
		if r.get("Action ID") != "6" && r.get("Action ID") != "9" { // allowed, or no action
			waiting.event.Severity = min(severity, core.SeverityMedium)
		}
	case id != "" && len(p.threats) < maxWaiting:
		p.threats[id] = waiting // its end follows
		return nil
	}
	delete(p.threats, id)
	event := waiting.event
	if waiting.after { // the first event was sent already
		copied := *event
		copied.ID = core.NewSecurityEvent("", "external_finding", event.Severity, event.Summary).ID
		event = &copied
	}
	return []*core.SecurityEvent{event}
}

func zeroCode(code string) bool {
	return code == "" || strings.Trim(strings.TrimPrefix(strings.ToLower(code), "0x"), "0") == ""
}

// --- PowerShell ---

func (p *windowsParser) script(r *windowsRecord, now time.Time, status *WindowsLogStatus, count func(func())) []*core.SecurityEvent {
	text, id := r.data["ScriptBlockText"], r.get("ScriptBlockId")
	part, _ := strconv.Atoi(r.get("MessageNumber"))
	total, _ := strconv.Atoi(r.get("MessageTotal"))
	if text == "" {
		return nil
	}
	if total <= 1 || id == "" {
		count(func() { status.Scripts++ })
		s := &openScript{record: r, text: text}
		p.checkScript(s)
		return p.tellScript(s, now, status, count)
	}
	s := p.scripts[id]
	if s == nil {
		if len(p.scripts) >= maxOpenScripts {
			oldest := ""
			for other, o := range p.scripts {
				if oldest == "" || o.first.Before(p.scripts[oldest].first) {
					oldest = other
				}
			}
			return append(p.endScript(oldest, now, count), p.script(r, now, status, count)...)
		}
		s = &openScript{parts: map[int]string{}, total: total, next: 1, first: now, record: r, status: status}
		p.scripts[id] = s
		count(func() { status.Scripts++ })
	}
	if part < s.next || len(s.parts) >= maxOpenScripts {
		part = s.next // a part twice or too many out of order: take it as it comes
	}
	s.parts[part] = text
	var events []*core.SecurityEvent
	for {
		next, ok := s.parts[s.next]
		if !ok {
			break
		}
		delete(s.parts, s.next)
		s.next++
		s.text += next
		if len(s.text) > maxScriptWindow {
			s.cut = true // rules that need two far places can miss something
			p.checkScript(s)
			s.text = strings.ToValidUTF8(s.text[len(s.text)-scriptOverlap:], "")
		}
	}
	if s.next > s.total {
		events = append(events, p.endScript(id, now, count)...)
	}
	return events
}

// endScript checks what is there of a script.
func (p *windowsParser) endScript(id string, now time.Time, count func(func())) []*core.SecurityEvent {
	s := p.scripts[id]
	delete(p.scripts, id)
	if s.next <= s.total {
		s.cut = true
		order := make([]int, 0, len(s.parts))
		for n := range s.parts {
			order = append(order, n)
		}
		slices.Sort(order)
		for _, n := range order {
			s.text += "\n" + s.parts[n]
		}
	}
	if s.cut {
		count(func() { s.status.Cut++ })
	}
	p.checkScript(s)
	return p.tellScript(s, now, s.status, count)
}

// checkScript looks at the text that waits. A later part of a long script can
// hold something more serious than what was found before.
func (p *windowsParser) checkScript(s *openScript) {
	sum := sha256.Sum256([]byte(s.text))
	if s.rule.Severity == core.SeverityCritical || p.clean.Contains(sum) {
		return
	}
	found := psscript.Check(s.text)
	if len(found) == 0 {
		p.clean.Add(sum, true)
		return
	}
	for _, f := range found {
		if f.Rule.ID != s.rule.ID && !slices.Contains(s.others, f.Rule.ID) {
			s.others = append(s.others, f.Rule.ID)
		}
	}
	if s.rule.ID == "" || found[0].Rule.Severity > s.rule.Severity {
		if s.rule.ID != "" {
			s.others = append(s.others, s.rule.ID)
		}
		s.rule, s.excerpt, s.sum = found[0].Rule, found[0].Excerpt, sum
		s.others = slices.DeleteFunc(s.others, func(id string) bool { return id == s.rule.ID })
	}
}

// tellScript makes one event of everything that was found in a script.
func (p *windowsParser) tellScript(s *openScript, now time.Time, status *WindowsLogStatus, count func(func())) []*core.SecurityEvent {
	if s.rule.ID == "" {
		return nil
	}
	if p.again(now, fmt.Sprintf("script|%x", s.sum)) {
		count(func() { status.Repeated++ })
		return nil
	}
	cut := ""
	if s.cut {
		cut = "true"
	}
	r := s.record
	event := p.event(r, "powershell_script", "script matched a rule", "script_rule", s.rule.ID, "script_excerpt", s.excerpt,
		"other_rules", strings.Join(s.others, ", "), "script_id", r.get("ScriptBlockId"), "path", r.get("Path"), "user_sid", r.event.System.Security.UserID,
		"pid", r.event.System.Execution.ProcessID, "script_cut", cut)
	p.stamp(event, r.at, now)
	return []*core.SecurityEvent{event}
}

// --- Sysmon ---

// shutsDown reports a record that Windows was told to shut down, or does it.
func shutsDown(r *windowsRecord) bool {
	switch r.id {
	case 1074:
		return r.from("User32")
	case 109:
		return r.from("Microsoft-Windows-Kernel-Power")
	case 13:
		return r.from("Microsoft-Windows-Kernel-General")
	case 6006:
		return r.from("EventLog")
	}
	return false
}

func (p *windowsParser) sysmon(r *windowsRecord, now time.Time) []*core.SecurityEvent {
	flat := record{"EventID": strconv.Itoa(r.id), "Hostname": r.event.System.Computer, "SourceName": r.event.System.Provider.Name}
	for name, value := range r.data {
		if _, taken := flat[name]; !taken {
			flat[name] = value
		}
	}
	events, _ := parseSysmon(flat)
	for _, event := range events {
		event.Source, event.ObservationOnly = "collector:"+p.tag, true
		event.Details["reported_by"] = "sysmon"
	}
	// Sysmon can stop because Windows stops. Another log says so, a little
	// earlier or later.
	if r.id == 4 && len(events) == 1 && len(p.stopped) < maxWaiting {
		p.stamp(events[0], r.at, now)
		p.stopped = append(p.stopped, waitingEvent{events[0], r.at, now.Add(stopWait)})
		return nil
	}
	return events
}

// flush returns what waited for another record long enough, or everything when
// the engine stops.
// waits is true while a record was read but is not told yet.
func (p *windowsParser) waits() bool {
	if len(p.scripts)+len(p.unnamed)+len(p.stopped)+len(p.audit) > 0 {
		return true
	}
	for _, t := range p.threats {
		if !t.after {
			return true
		}
	}
	return false
}

func (p *windowsParser) flush(now time.Time, all bool, count func(func())) []*core.SecurityEvent {
	var events []*core.SecurityEvent
	for id, s := range p.scripts {
		if all || now.Sub(s.first) >= scriptWait {
			events = append(events, p.endScript(id, now, count)...)
		}
	}
	for id, t := range p.threats {
		switch {
		case t.after && now.After(t.until):
			delete(p.threats, id)
		case !t.after && (all || now.After(t.until)):
			t.event.Details["result"] = "Defender has not said what it did"
			sent := *t.event
			events = append(events, &sent)
			t.after, t.until = true, now.Add(time.Hour) // a failure can still follow
		}
	}
	for name, w := range p.unnamed {
		if all || now.After(w.until) {
			delete(p.unnamed, name)
			events = append(events, w.event)
		}
	}
	p.stopped = slices.DeleteFunc(p.stopped, func(w waitingEvent) bool {
		if !all && !now.After(w.until) {
			return false
		}
		if slices.ContainsFunc(p.downs, func(at time.Time) bool { return at.Sub(w.at).Abs() < shutdownTakes }) {
			w.event.Details["with_shutdown"] = "true"
		}
		events = append(events, w.event)
		return true
	})
	for user, a := range p.audit {
		if all || now.After(a.until) {
			delete(p.audit, user)
			if len(a.off) > 0 {
				a.event.Details["removed"] = strings.Join(a.off, ", ")
				events = append(events, a.event)
			}
		}
	}
	return events
}
