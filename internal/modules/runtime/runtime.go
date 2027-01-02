package runtime

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	lru "github.com/hashicorp/golang-lru/v2"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/rs/zerolog"
)

const ModuleName = "runtime_watcher"

// Watcher is the Runtime Watcher module providing file integrity monitoring,
// container escape detection, privilege escalation monitoring, LOLBin detection,
// fileless malware detection, UEFI/bootkit indicators, memory injection detection,
// persistence mechanism detection, and WMI/scheduled task abuse detection.
type Watcher struct {
	own    ownFiles
	chosen []string // folders the owner asked to watch, beyond the usual temporary ones
	core.InputMonitor
	logger       zerolog.Logger
	bus          *core.EventBus
	pipeline     *core.AlertPipeline
	cfg          *core.Config
	ctx          context.Context
	cancel       context.CancelFunc
	fim          *FileIntegrityMonitor
	heldMu       sync.Mutex
	held         map[string]heldChange // wait for the next pass
	procMon      *ProcessMonitor
	lookedAround *core.ManyWatch
	installers   *lru.Cache[string, installerRun] // installers that a person started
	rtMon        realtimeFileMonitor
	reported     *lru.Cache[string, reportedFile] // temporary programs with a recent alert
	foldersMu    sync.Mutex
	folders      *lru.Cache[string, folderCount] // temporary folders with recent alerts

	processes    *processSensor
	attachAlerts allowance
	known        *knownFiles // nil without known_bad_files
	knownAlerts  allowance
	toolAlerts   repeats
	findings     *core.ManyWatch // findings of a cloud that were shown
	usb          *usbWatch       // nil unless usb_watch is on
	windows      *windowsLogState
	starts       *startWatch // nil when autostart_watch is off
	startSeen    *seenStarts
	drivers      *toldDrivers
	writers      *writerLog
	hooks        hostHooks

	coverageMu   sync.RWMutex
	fileCoverage FileIntegrityStatus
	gapReasons   map[string]bool // real-time losses already reported
}

func New() *Watcher {
	return &Watcher{lookedAround: newLookAround(), installers: newInstallerMemory(), reported: newReportedFiles(), folders: newFolderCounts(), windows: newWindowsLogState(), findings: core.NewManyWatch(1, 7*24*time.Hour, false), startSeen: newSeenStarts(), drivers: newToldDrivers(), writers: newWriterLog()}
}

func (w *Watcher) Name() string { return ModuleName }
func (w *Watcher) Description() string {
	return "File integrity monitoring, start entries, programs and their parents, and misuse of system tools; container escape, memory injection and root rights from the Linux kernel checks; UEFI and bootkit signs from supplied events"
}
func (w *Watcher) EventTypes() []string {
	return []string{
		"file_change", "file_modified", "file_created", "file_deleted",
		"process_start", "process_exec",
		"privilege_change", "setuid", "capability_change",
		"container_event",
		"memory_injection", "process_hollowing", "dll_injection",
		"persistence_created", "scheduled_task", "wmi_subscription",
		"registry_run_key", "startup_item", "cron_job", "systemd_service",
		"firmware_event", "uefi_event", "bootloader_change",
		"fileless_execution", "powershell_exec", "wmi_exec", "mshta_exec",
		"driver_load", "external_finding",
		"windows_service", "powershell_script", "log_cleared", "audit_policy_change", "protection_change",
		"account_change", "share_write", "registry_change", "sysmon_lead",
	}
}

func (w *Watcher) Start(ctx context.Context, bus *core.EventBus, pipeline *core.AlertPipeline, cfg *core.Config) error {
	w.ctx, w.cancel = context.WithCancel(ctx)
	w.bus = bus
	w.pipeline = pipeline
	w.cfg = cfg
	w.logger = zerolog.New(zerolog.NewConsoleWriter()).With().Timestamp().Str("module", ModuleName).Logger()

	settings := cfg.GetModuleSettings(ModuleName)
	watchPaths := getStringSliceSetting(settings, "watch_paths", []string{})
	realtimeEnabled := getBoolSetting(settings, "realtime_enabled", true)
	realtimeWatchPaths := getStringSliceSetting(settings, "realtime_watch_paths", defaultEphemeralWatchPaths())
	scanInterval := getIntSetting(settings, "scan_interval_seconds", int(defaultFIMInterval/time.Second))
	if scanInterval <= 0 || int64(scanInterval) > int64((1<<63-1)/time.Second) {
		w.logger.Warn().Msg("invalid file integrity scan interval; using the default")
		scanInterval = int(defaultFIMInterval / time.Second)
	}
	fileWatch, err := parseFileWatchSettings(settings)
	if err != nil {
		w.cancel()
		return err
	}
	watchPaths = append(watchPaths, existingRoots(fileWatch.roots)...)
	w.fim = NewFileIntegrityMonitor(watchPaths, time.Duration(scanInterval)*time.Second)
	w.fim.ignore = fileWatch.ignore
	if len(watchPaths) > 0 {
		w.fim.store = openSavedState(cfg, "watched-files")
	}
	w.own = findOwnFiles(cfg, append(append([]string{}, watchPaths...), realtimeWatchPaths...))
	w.chosen = slices.DeleteFunc(append(slices.Clone(watchPaths), realtimeWatchPaths...), func(dir string) bool {
		return slices.Contains(defaultEphemeralWatchPaths(), strings.TrimSuffix(dir, "/"))
	})
	w.procMon = NewProcessMonitor()
	if err := w.startKnownFiles(settings, feedsAreSet(cfg)); err != nil {
		w.cancel()
		return err
	}
	usb, err := parseUSBSettings(settings)
	if err != nil {
		w.cancel()
		return err
	}
	starts, err := parseStartSettings(settings)
	if err != nil {
		w.cancel()
		return err
	}
	w.startStartWatch(w.ctx, starts, cfg)
	w.usb = nil
	if usb.enabled {
		w.usb = newUSBWatch(usb, listRemovableStorage, w.reportStorage)
		go w.usb.run(w.ctx)
	}
	if err := w.startProcessSensor(settings); err != nil {
		w.cancel()
		return err
	}

	w.coverageMu.Lock()
	w.fileCoverage = FileIntegrityStatus{Polling: "not_configured", PollingRoots: len(watchPaths), Realtime: "not_configured"}
	if len(watchPaths) > 0 {
		w.fileCoverage.Polling = "starting"
	}
	if realtimeEnabled && len(realtimeWatchPaths) > 0 {
		w.fileCoverage.Realtime, w.fileCoverage.RealtimeRoots = "starting", len(realtimeWatchPaths)
	}
	w.coverageMu.Unlock()
	if len(watchPaths) > 0 {
		go w.fimLoop()
	}
	if realtimeEnabled && len(realtimeWatchPaths) > 0 {
		w.rtMon = newRealtimeFileMonitor(realtimeWatchPaths)
		registered := make(chan struct{})
		go func() {
			defer close(registered)
			if err := w.rtMon.Start(w.ctx, func(change FileChange) {
				w.emitFileChange(change, "realtime")
			}, func(reason string) {
				w.setRealtimeCoverage("degraded", reason)
			}); err != nil {
				w.setRealtimeCoverage("degraded", "watch_unavailable")
				w.logger.Debug().Err(err).Msg("real-time runtime file monitor unavailable")
			} else {
				w.setRealtimeCoverage("observed", "")
			}
		}()
		select {
		case <-registered:
		case <-time.After(watchRegistrationWait): // a very large folder must not delay the engine
			w.logger.Info().Msg("still registering the watched folders; everything else starts now")
		}
	}

	w.logger.Info().
		Int("watch_paths", len(watchPaths)).
		Int("realtime_watch_paths", len(realtimeWatchPaths)).
		Int("scan_interval", scanInterval).
		Msg("runtime watcher started")
	return nil
}

func (w *Watcher) Stop() error {
	if w.cancel != nil {
		w.cancel()
	}
	w.stopProcessSensor()
	w.coverageMu.Lock()
	if w.fileCoverage.Polling != "" && w.fileCoverage.Polling != "not_configured" {
		w.fileCoverage.Polling = "stopped"
	}
	if w.fileCoverage.Realtime != "" && w.fileCoverage.Realtime != "not_configured" {
		w.fileCoverage.Realtime = "stopped"
	}
	w.coverageMu.Unlock()
	if w.rtMon != nil {
		return w.rtMon.Close()
	}
	return nil
}

func (w *Watcher) HandleEvent(event *core.SecurityEvent) error {
	event = core.FullCommandLines(event)
	w.known.askAbout(event)
	switch event.Type {
	case "file_change", "file_modified", "file_created", "file_deleted":
		w.handleFileEvent(event)
	case "process_start", "process_exec":
		state := core.ReportedFields(event, "process_name", "parent_process", "host_id")
		if _, exists := event.Details["dropped_events"]; exists {
			count, ok := core.InputCount(event, "dropped_events")
			if !ok {
				state = core.InputInconsistent
			} else if count > 0 {
				state = core.InputUnavailable
			}
		} else if state == core.InputReported {
			state = core.InputMissing
		}
		w.RecordInput(state)
		if w.windows == nil || !w.windows.starts.Add(event) {
			w.handleProcessEvent(event)
		}
	case "privilege_change", "setuid", "capability_change":
		w.handlePrivilegeEvent(event)
	case "container_event":
		w.handleContainerEvent(event)
	case "memory_injection", "process_hollowing", "dll_injection":
		w.handleMemoryInjection(event)
	case "persistence_created", "scheduled_task", "wmi_subscription",
		"registry_run_key", "startup_item", "cron_job", "systemd_service":
		if event.Type == "scheduled_task" && event.Details["windows_event_id"] != nil {
			w.handleWindowsLog(event)
			break
		}
		if event.Source != startWatchSource { // that one raised its alert itself
			w.handlePersistenceEvent(event)
		}
	case "windows_service", "powershell_script", "log_cleared", "audit_policy_change", "protection_change",
		"account_change", "share_write", "registry_change", "sysmon_lead":
		w.handleWindowsLog(event)
	case "firmware_event", "uefi_event", "bootloader_change":
		w.handleFirmwareEvent(event)
	case "fileless_execution", "powershell_exec", "wmi_exec", "mshta_exec":
		w.handleFilelessEvent(event)
	case "driver_load":
		w.handleDriverLoad(event)
	case "external_finding":
		w.handleExternalFinding(event)
	}
	return nil
}

func (w *Watcher) handleFileEvent(event *core.SecurityEvent) {
	filePath := getStringDetail(event, "path")
	if filePath == "" {
		return
	}
	if isSensitivePath(filePath) {
		w.raiseAlert(event, core.SeverityCritical,
			"Sensitive File Modified",
			fmt.Sprintf("Critical system file modified: %s. This may indicate system compromise.", filePath),
			"sensitive_file_change")
	}
	if isSuspiciousFile(filePath) {
		severity, why := gradeProgramFile(filePath, getStringDetail(event, "process_name"))
		w.raiseAlert(event, severity,
			"Suspicious File Detected",
			fmt.Sprintf("A program or script was written: %s. %s", filePath, why),
			"suspicious_file")
	}
}

func (w *Watcher) handleProcessEvent(event *core.SecurityEvent) {
	processName := getStringDetail(event, "process_name")
	cmdLine, _ := core.ScanText(getStringDetail(event, "command_line"), core.ShortText)
	parentProcess := getStringDetail(event, "parent_process")

	if processName == "" && cmdLine == "" {
		return
	}

	w.noteInstaller(event)
	shown := sync.OnceValue(func() string { return shownCommandLine(event, cmdLine) }) // slow, and only alerts need it
	w.checkExecutionIntegrity(event, processName, cmdLine)
	w.checkPlace(event, processName, cmdLine, shown)
	miner := w.checkMiner(event, processName, cmdLine, shown)

	cmdLower := strings.ToLower(cmdLine)

	// LOLBin detection — Living Off the Land Binaries
	if lolbin := w.procMon.IsLOLBin(processName, cmdLine, parentProcess); lolbin.Detected {
		severity, note := w.gradeLOLBin(event, processName, cmdLine, lolbin.Technique)
		if programName(processName) == "schtasks" && taskFromOpenPlace(cmdLine) {
			severity, note = core.SeverityHigh, "The task starts a file from a user or temporary folder, or an encoded command. "
			w.noteTaskCommand(event, cmdLine)
		}
		w.raiseAlert(event, severity,
			"System Program Used The Way Attackers Do",
			fmt.Sprintf("%q was used for this: %s. Command: %s. Parent: %s. %s"+
				"Attackers use programs that are already there, because nobody blocks them. "+
				"MITRE ATT&CK %s.",
				processName, lolbin.Technique, truncate(shown(), 150),
				parentProcess, note, lolbin.MitreID),
			"lolbin_abuse")
	}

	// The record may name no program, or the shell that started the scheduler.
	if programName(processName) != "schtasks" && taskFromOpenPlace(cmdLine) {
		w.noteTaskCommand(event, cmdLine)
		w.raiseAlert(event, core.SeverityHigh,
			"Scheduled Task Starts A File From An Open Folder",
			fmt.Sprintf("A task was set up that starts a file from a user or temporary folder, or an encoded command: %s (parent: %s). Attackers come back this way after a restart. MITRE ATT&CK T1053.005.",
				truncate(shown(), 200), parentProcess),
			"scheduled_task_open_folder")
	}

	if isEncodedPowerShell(processName, cmdLine) {
		severity := core.SeverityHigh
		if assistantScript(parentProcess, getStringDetail(event, "command_line")) {
			severity = core.SeverityMedium
		}
		w.raiseAlert(event, severity,
			"Encoded PowerShell Command Detected",
			fmt.Sprintf("PowerShell started with an encoded command. Parent: %s. Command: %s. "+
				"Some management tools do this too, so check the parent. MITRE ATT&CK T1059.001.",
				parentProcess, truncate(shown(), 150)),
			"encoded_powershell")
	}

	// Symlink / Link-following privilege escalation detection
	// Addresses BeyondTrust LPE (CVE-2026-1731) and Fortinet FortiClient LPE
	// Linux links by the thousand on an ordinary day, so there only the target counts.
	symlinkPatterns := []string{
		"mklink", "new-item -itemtype symboliclink", "new-item -type symboliclink",
		"ln -s", "ln -sf", "junction", "linkd",
	}
	linked := linkedParts(cmdLower)
	for _, pattern := range symlinkPatterns {
		if linked == "" && strings.Contains(cmdLower, pattern) || linked != "" && strings.HasPrefix(pattern, "ln ") {
			target := cmdLower
			if strings.HasPrefix(pattern, "ln ") {
				if target = linked; target == "" {
					break
				}
			}
			// Check if the symlink targets a sensitive path
			if isSensitiveCmdTarget(target) {
				severity := core.SeverityCritical
				if !isSensitiveCmdTarget(ownFile.ReplaceAllString(target, " ")) {
					severity = core.SeverityMedium // people keep their own settings in one folder and link to them
				}
				w.raiseAlert(event, severity,
					"Symlink Attack on Sensitive Path Detected",
					fmt.Sprintf("Symlink creation targeting sensitive path via %s: %s. Parent: %s. "+
						"Link-following attacks exploit path resolution to escalate privileges. "+
						"MITRE ATT&CK T1547.",
						processName, truncate(shown(), 200), parentProcess),
					"symlink_privilege_escalation")
				break
			}
			if strings.HasPrefix(pattern, "ln ") {
				break
			}
			w.raiseAlert(event, core.SeverityMedium,
				"Symlink Creation Detected",
				fmt.Sprintf("Symlink created via %s: %s. Parent: %s. "+
					"Monitor for potential link-following privilege escalation.",
					processName, truncate(shown(), 200), parentProcess),
				"symlink_creation")
			break
		}
	}

	// yt-dlp argument-based command injection (CVE-2026-26331)
	// Attackers exploit --netrc-cmd, --exec, and --alias-expand to execute arbitrary commands
	// within AI agent sandboxes that use yt-dlp for media processing.
	ytdlpDangerousArgs := []string{
		"--netrc-cmd", "--exec", "--alias-expand", "--exec-before-download",
		"--exec-after-download", "--plugin-dirs",
	}
	if strings.Contains(cmdLower, "yt-dlp") || strings.Contains(cmdLower, "youtube-dl") {
		for _, arg := range ytdlpDangerousArgs {
			if strings.Contains(cmdLower, arg) {
				severity := core.SeverityMedium
				if downloadHook.MatchString(cmdLower) {
					severity = core.SeverityCritical
				}
				w.raiseAlert(event, severity,
					"yt-dlp Argument-Based RCE Detected (CVE-2026-26331)",
					fmt.Sprintf("Process %s using dangerous yt-dlp argument %q which allows arbitrary command execution: %s. "+
						"Parent: %s. Attackers exploit media download tools in agentic workflows for RCE. "+
						"MITRE ATT&CK T1059.",
						processName, arg, truncate(shown(), 200), parentProcess),
					"ytdlp_rce")
				break
			}
		}
	}

	// Library load path hijacking (LD_PRELOAD / PYTHONPATH from non-system paths)
	// Detects local privilege escalation via uncontrolled search path manipulation.
	if severity := gradeLoadPath(cmdLine); severity > core.SeverityInfo {
		w.raiseAlert(event, severity,
			"Library Load Path Hijacking Detected",
			fmt.Sprintf("Process %s was told to load code from a folder outside the system: %s. "+
				"Parent: %s. Attackers use LD_PRELOAD and PYTHONPATH to put their own code into other programs. MITRE ATT&CK T1574.006.",
				processName, truncate(shown(), 200), parentProcess),
			"library_path_hijack")
	}

	// Suspicious process detection
	if suspicious := w.procMon.IsSuspicious(processName, cmdLine, parentProcess) && !packageScript(processName, parentProcess, getStringDetail(event, "parent_command_line")) && !miner; suspicious && strings.HasPrefix(programName(processName), "procdump") && ownProgramDump(parentProcess, cmdLine) {
		w.raiseAlert(event, core.SeverityLow,
			"Memory Of A Program Saved To A File",
			fmt.Sprintf("A person saved the memory of a program that holds no passwords: %s (parent: %s). Developers do this to find faults. The file may still hold private data.",
				truncate(shown(), 200), parentProcess),
			"suspicious_process")
	} else if suspicious && !(event.Source == processMonitorSource && archivesDatabase(parentProcess, cmdLine)) {
		severity := gradeSuspicious(processName, cmdLine, parentProcess)
		if event.Source == processMonitorSource && appShell(processName, parentProcess) {
			severity = min(severity, core.SeverityLow)
		}
		if severity > core.SeverityInfo {
			w.raiseAlert(event, severity,
				"Suspicious Process Detected",
				fmt.Sprintf("Suspicious process: %s (cmd: %s, parent: %s)",
					processName, truncate(shown(), 100), parentProcess),
				"suspicious_process")
		}
	}

	// Reverse shell detection
	isShell, flow := w.procMon.connection(cmdLine)
	if isShell {
		w.raiseAlert(event, core.SeverityCritical,
			"Reverse Shell Detected",
			fmt.Sprintf("Possible reverse shell: %s", truncate(shown(), 200)),
			"reverse_shell")
	} else if flow == netProgram {
		w.raiseAlert(event, core.SeverityHigh,
			"Program Connected To The Network By The Shell",
			fmt.Sprintf("Health checks only open such a connection or look at the answer. Here another program is connected to it: %s", truncate(shown(), 200)),
			"reverse_shell")
	} else if flow == netFile || flow == netSecret {
		severity := core.SeverityMedium
		if flow == netSecret {
			severity = core.SeverityHigh
		}
		w.raiseAlert(event, severity,
			"File Sent Through The Shell",
			fmt.Sprintf("%s was started with: %s (parent: %s). The command line opens the connection itself and sends the file through it. MITRE ATT&CK T1048.",
				processName, truncate(shown(), 200), parentProcess),
			"file_upload_shell")
	}

	text, told := core.NewRuleText(cmdLine), map[string]core.Severity{}
	plain := plainPaths(cmdLine)
	for _, c := range attackCommands {
		if (text.Match(c.line) && c.in(cmdLine, parentProcess) || plain != cmdLine && c.in(plain, parentProcess)) && c.severity > told[c.alertType] {
			told[c.alertType] = c.severity
			w.raiseAlert(event, c.severity, c.title,
				fmt.Sprintf("%s was started with: %s (parent: %s). %s", processName, truncate(shown(), 200), parentProcess, c.why),
				c.alertType)
		}
	}

	if text.Match(protectionOff) {
		w.raiseAlert(event, core.SeverityHigh,
			"Security Protection Or Log Removed",
			fmt.Sprintf("%s was started to turn off protection or erase a log: %s (parent: %s). MITRE ATT&CK T1685, T1070.",
				processName, truncate(shown(), 200), parentProcess),
			"protection_disabled")
	}

	whole, _ := core.ScanText(getStringDetail(event, "pipeline"), core.ShortText)
	if whole != "" {
		shown = sync.OnceValue(func() string { return shownCommandLine(event, whole) })
		for _, c := range attackCommands {
			if c.alertType == "hidden_code" && c.in(whole, parentProcess) {
				w.raiseAlert(event, c.severity, c.title,
					fmt.Sprintf("%s was started with: %s (parent: %s). %s", processName, truncate(shown(), 200), parentProcess, c.why),
					c.alertType)
			}
		}
	}
	if found, serious := w.procMon.PipedDownload(cmp.Or(whole, cmdLine), parentProcess); found {
		severity := core.SeverityLow
		if serious {
			severity = core.SeverityHigh
		}
		w.raiseAlert(event, severity,
			"Remote Script Piped To A Shell",
			fmt.Sprintf("A downloaded script was run without being saved or checked: %s (parent: %s)", truncate(shown(), 200), parentProcess),
			"remote_script")
	}
}

var (
	fileless = regexp.MustCompile(`(?i)memfd:|/proc/[^/]+/fd/|\(deleted\)|o_tmpfile`)
	// A file without a name that a shell or interpreter starts by its number.
	runsOpenFile = regexp.MustCompile(`(^|[;&|(\x60]\s*|\b(exec|eval|nohup|sudo|setsid|sh|bash|dash|zsh|ksh|source|python[\d.]*|perl|ruby|node|php)\s+(-\S+\s+)*)["']?/proc/(self|\d+|\$\$|\$\{?\w+\}?)/fd/[\d$]`)
)

// systemd starts every service through a helper that it opened beforehand.
var systemdHelper = regexp.MustCompile(`^/proc/self/fd/\d+ --deserialize \d+ --log-level [a-z]+ --log-target [a-z-]+$`)

func (w *Watcher) checkExecutionIntegrity(event *core.SecurityEvent, processName, cmdLine string) {
	shown := sync.OnceValue(func() string { return shownCommandLine(event, cmdLine) }) // slow, and only alerts need it
	executedPath := firstStringDetail(event, "executed_path", "executable_path", "path")
	validatedPath := firstStringDetail(event, "validated_path", "checked_path")
	executedHash := firstStringDetail(event, "executed_hash", "hash")
	expectedHash := firstStringDetail(event, "expected_hash", "validated_hash")

	if executedPath != "" && validatedPath != "" && !sameNormalizedPath(executedPath, validatedPath) {
		w.raiseAlert(event, core.SeverityCritical,
			"TOCTOU Execution Path Swap Detected",
			fmt.Sprintf("Process %s executed %s after validation covered %s. "+
				"This indicates a time-of-check/time-of-use swap in an agent workspace. Command: %s.",
				processName, truncate(executedPath, 200), truncate(validatedPath, 200), truncate(shown(), 200)),
			"exec_path_swap")
	}

	if executedHash != "" && expectedHash != "" && !strings.EqualFold(executedHash, expectedHash) {
		w.raiseAlert(event, core.SeverityCritical,
			"Execution-Time File Integrity Mismatch",
			fmt.Sprintf("Process %s hash mismatch immediately before execution. Expected %s, got %s. "+
				"This catches TOCTOU swaps where an allowed tool is replaced after validation.",
				processName, truncate(expectedHash, 16), truncate(executedHash, 16)),
			"exec_integrity_mismatch")
	}

	runningPath := executedPath
	if event.Source == processMonitorSource {
		runningPath = settledPath(executedPath, strings.ToLower(getStringDetail(event, "parent_process")))
	}
	// Only what is run counts. A command that reads or names such a path is ordinary.
	first, _, _ := strings.Cut(cmdLine, " ")
	if parent := strings.ToLower(getStringDetail(event, "parent_process")); (parent == "systemd" || parent == "init") && systemdHelper.MatchString(cmdLine) {
		return
	}
	if fileless.MatchString(filepath.ToSlash(runningPath)) || fileless.MatchString(first) || runsOpenFile.MatchString(cmdLine) {
		w.raiseAlert(event, core.SeverityHigh,
			"Transient Fileless Execution Path Detected",
			fmt.Sprintf("Process %s executed from a transient or anonymous file path: %s. Command: %s.",
				processName, truncate(executedPath, 200), truncate(shown(), 200)),
			"exec_transient_path")
	}
}

func (w *Watcher) handlePrivilegeEvent(event *core.SecurityEvent) {
	user := getStringDetail(event, "user")
	action := getStringDetail(event, "action")
	target := getStringDetail(event, "target")
	if user == "" && action == "" && getStringDetail(event, "new_role") != "" {
		return // a role in a directory, which the identity monitor judges
	}

	severity := core.SeverityHigh
	if target == "" {
		target = getStringDetail(event, "path")
	}
	if action == "" {
		action = getStringDetail(event, "change_type")
	}
	hash := getStringDetail(event, "hash")
	if hash != "" && strings.EqualFold(hash, getStringDetail(event, "expected_hash")) && packageTool.MatchString(getStringDetail(event, "process_name")) {
		severity = core.SeverityLow // an update put back the original file with its rights
	}
	switch strings.ToLower(action) {
	case "sudo", "doas", "runas", "su", "uac":
		severity = core.SeverityLow // the approved way to do administration
	}
	// Directory and audit logs name the person and the target in other fields.
	who := cmp.Or(user, firstStringDetail(event, "username", "actor", "subject_user", "subject_user_name", "initiated_by", "performed_by", "operator", "user_id", "caller"))
	if target == "" {
		target = firstStringDetail(event, "target_user", "target_user_name", "member", "member_name", "member_id", "target_username", "account", "resource", "role", "new_role")
		if group := firstStringDetail(event, "group", "group_name"); group != "" && target == "" {
			target = "group " + group
		} else if group != "" && group != target {
			target += " in group " + group
		}
	}
	whom := "a target the record does not name"
	if target != "" {
		whom = fmt.Sprintf("%q", truncate(target, 200))
	}
	if who != "" {
		who = fmt.Sprintf("User %q", truncate(who, 100))
	} else {
		who = "A person the record does not name"
	}
	w.raiseAlert(event, severity,
		"Privilege Escalation Detected",
		fmt.Sprintf("%s performed privilege action %q on %s", who, action, whom),
		"privilege_escalation")
}

func (w *Watcher) handleContainerEvent(event *core.SecurityEvent) {
	action := getStringDetail(event, "action")
	containerID := getStringDetail(event, "container_id")

	if command := getStringDetail(event, "command_line"); hostHook.MatchString(command) {
		w.raiseAlert(event, core.SeverityCritical,
			"Container Takes Control Of Its Host",
			fmt.Sprintf("Container %s ran %q. The host starts the program named there with full rights. MITRE ATT&CK T1611.", truncate(containerID, 12), truncate(command, 200)),
			"container_escape")
		return
	}

	escapeIndicators := []string{
		"mount_host_fs", "nsenter", "privileged_exec",
		"host_pid_access", "host_network_access", "cap_sys_admin",
		"docker_socket_mount", "proc_mount", "sys_ptrace",
		"apparmor_disabled", "seccomp_disabled",
	}

	for _, indicator := range escapeIndicators {
		if strings.Contains(action, indicator) {
			w.raiseAlert(event, core.SeverityCritical,
				"Container Escape Attempt",
				fmt.Sprintf("Container %s attempted escape via %s. "+
					"MITRE ATT&CK T1611.", truncate(containerID, 12), action),
				"container_escape")
			return
		}
	}
}

// handleMemoryInjection detects process hollowing, DLL injection, reflective loading,
// and other in-memory attack techniques used by APTs.
func (w *Watcher) handleMemoryInjection(event *core.SecurityEvent) {
	technique := getStringDetail(event, "technique")
	targetProcess := getStringDetail(event, "target_process")
	sourceProcess := getStringDetail(event, "source_process")
	targetPID := getStringDetail(event, "target_pid")

	techniqueDescriptions := map[string]struct {
		title   string
		mitreID string
	}{
		"process_hollowing":     {"Process Hollowing", "T1055.012"},
		"dll_injection":         {"DLL Injection", "T1055.001"},
		"reflective_loading":    {"Reflective DLL Loading", "T1620"},
		"thread_hijacking":      {"Thread Execution Hijacking", "T1055.003"},
		"apc_injection":         {"APC Queue Injection", "T1055.004"},
		"atom_bombing":          {"AtomBombing Injection", "T1055"},
		"process_doppelganging": {"Process Doppelgänging", "T1055.013"},
		"veh_hooking":           {"Vectored Exception Handler Hooking", "T1055"},
		"ntfs_transaction":      {"NTFS Transaction Injection", "T1055"},
		"early_bird":            {"Early Bird APC Injection", "T1055.004"},
		"module_stomping":       {"Module Stomping", "T1055"},
	}

	if signedLibrary(event) {
		observed := *event
		observed.ObservationOnly = true // stopping a security product would help an attacker
		w.raiseAlert(&observed, core.SeverityLow,
			"Signed Program Loaded A Library Into Another",
			fmt.Sprintf("%s loaded an installed library into %s. Security products do this. Check that this product is one of yours.", sourceProcess, targetProcess),
			"memory_injection")
		return
	}

	desc, known := techniqueDescriptions[technique]
	if !known {
		desc.title = "Memory Injection"
		desc.mitreID = "T1055"
	}

	w.raiseAlert(event, core.SeverityCritical,
		fmt.Sprintf("%s Detected", desc.title),
		fmt.Sprintf("Process %s injected into %s (target PID: %s) using %s technique. "+
			"In-memory code execution evades file-based detection. "+
			"MITRE ATT&CK %s.",
			sourceProcess, targetProcess, targetPID, technique, desc.mitreID),
		"memory_injection")
}

var (
	downloadToShell = regexp.MustCompile(`\b(?:curl|wget)\b[^|;&]*\|\s*(?:sudo\s+)?(?:\S*/)?(?:ba|da|z|k|a)?sh\b`)
	interpreter     = regexp.MustCompile(`^(?:(?:ba|da|z|k|c|a)?sh|busybox|env|python[\d.]*|perl|ruby|php[\d.]*|node|lua|n?cat|nc|socat|curl|wget|cmd|powershell|pwsh|mshta|wscript|cscript|rundll32|regsvr32)(?:\.exe)?$`)
)

var (
	// cronTimes is the schedule, and the user that system files name after it.
	cronTimes = regexp.MustCompile(`^\s*(@\w+|([\d*/,\-]+\s+){4}[\w*/,\-]+)\s+([a-z_][\w-]*\s+)?`)
	// packageFolder holds units and jobs that packages bring. People and thieves use /etc/systemd.
	packageFolder = regexp.MustCompile(`^(/usr)?/lib/systemd/(system|user)/|^/etc/cron\.(d|daily|weekly|monthly)/`)
)

var packageTool = regexp.MustCompile(`(?i)^(\S*/)?(dpkg|rpm|dnf|yum|apt|apt-get|zypper|pacman|apk)$`)

// registersItself reports a signed program that adds itself to the programs
// started at sign-in, as chat and music programs do.
func registersItself(event *core.SecurityEvent, command string) bool {
	program := strings.ToLower(getStringDetail(event, "source_process"))
	return program != "" && strings.HasPrefix(strings.ToLower(getStringDetail(event, "vendor_level")), "signed") &&
		strings.HasSuffix(programOf(strings.ToLower(command)), `\`+program)
}

// programOf returns the program at the start of a command in lower case.
func programOf(command string) string {
	program, _, _ := strings.Cut(command, " ")
	if strings.HasPrefix(command, `"`) {
		program, _, _ = strings.Cut(command[1:], `"`)
	} else if at := strings.Index(command, ".exe"); at > 0 {
		program = command[:at+4]
	}
	return program
}

// installedProgram reports a command that starts a program from a folder only
// administrators can write to, and that program is not an interpreter.
func installedProgram(command string) bool {
	command = strings.ToLower(strings.ReplaceAll(strings.TrimSpace(command), `\`, "/"))
	command = strings.TrimLeft(strings.TrimPrefix(command, "execstart="), "-@:+!") // systemd puts marks before the path
	program := programOf(command)
	if strings.Contains(program, "..") || interpreter.MatchString(program[strings.LastIndexByte(program, '/')+1:]) {
		return false
	}
	for _, dir := range []string{"/usr/", "/bin/", "/sbin/", "/opt/", "/lib/", "c:/program files/", "c:/program files (x86)/", "c:/windows/system32/", "%programfiles%/", "%systemroot%/system32/"} {
		if strings.HasPrefix(program, dir) {
			return true
		}
	}
	return false
}

// handlePersistenceEvent detects malicious persistence mechanisms including
// scheduled tasks, WMI subscriptions, registry run keys, cron jobs, and systemd services.
func (w *Watcher) handlePersistenceEvent(event *core.SecurityEvent) {
	mechanism := event.Type
	name := getStringDetail(event, "name")
	command := getStringDetail(event, "command")
	user := getStringDetail(event, "user")
	path := getStringDetail(event, "path")
	// The watch of start entries may have seen the same one.
	raise := func(severity core.Severity, title, text, alertType string) {
		if !w.startSeen.again("events", startKey(event), startProgramKey(event), severity) {
			w.raiseAlert(event, severity, title, text, alertType)
		}
	}

	// Check for suspicious persistence commands
	suspiciousPatterns := []struct {
		pattern string
		reason  string
	}{
		{"powershell", "PowerShell execution in persistence"},
		{"cmd /c", "Command shell in persistence"},
		{"certutil", "CertUtil abuse for download/decode"},
		{"bitsadmin", "BITSAdmin abuse for download"},
		{"mshta", "MSHTA script execution"},
		{"regsvr32", "Regsvr32 proxy execution"},
		{"rundll32", "Rundll32 proxy execution"},
		{"wscript", "Windows Script Host execution"},
		{"cscript", "Windows Script Host execution"},
		{"/dev/tcp/", "Network connection in persistence"},
		{"curl |", "Remote script download and execute"},
		{"wget |", "Remote script download and execute"},
		{"base64", "Encoded payload in persistence"},
		{"-enc ", "Encoded PowerShell command"},
		{"-encodedcommand", "Encoded PowerShell command"},
		{"iex(", "PowerShell Invoke-Expression"},
		{"invoke-expression", "PowerShell Invoke-Expression"},
		{"downloadstring", "Remote payload download"},
		{"downloadfile", "Remote payload download"},
		{"hidden", "Hidden window execution"},
		{"bypass", "Execution policy bypass"},
	}

	cmdLower := strings.ToLower(command)
	if downloadToShell.MatchString(cmdLower) {
		cmdLower += " curl |" // reported by the entry in the list
	}
	for _, sp := range suspiciousPatterns {
		if (sp.pattern == "hidden" || sp.pattern == "bypass") && !runsScripts.MatchString(cmdLower) {
			continue // many ordinary programs start with --hidden, into the task bar
		}
		if strings.Contains(cmdLower, sp.pattern) {
			raise(core.SeverityCritical,
				"Malicious Persistence Mechanism Detected",
				fmt.Sprintf("Suspicious %s persistence created by user %q. "+
					"Name: %s, Command: %s. Reason: %s. Path: %s. "+
					"MITRE ATT&CK T1053/T1547.",
					mechanism, user, name, truncate(command, 150), sp.reason, path),
				"malicious_persistence")
			return
		}
	}

	if w.ownStartEntry(event, command) {
		raise(core.SeverityLow,
			"Installed Program Starts Itself",
			fmt.Sprintf("The installer that %q started added %s to start-up: %s. Installers do this. If you did not install it, remove the entry. MITRE ATT&CK T1547.001.",
				user, name, truncate(command, 100)),
			"persistence_created")
		return
	}

	// Installers and administrators add services daily. An installed program
	// is only noted; a script or a file from elsewhere deserves a look.
	severity := core.SeverityMedium
	started := command
	if started == "" && mechanism != "cron_job" {
		started = `"` + path + `"` // many reports name only the program
	}
	byPackage := packageTool.MatchString(getStringDetail(event, "process_name")) && packageFolder.MatchString(path)
	if byPackage || servicingOwnTask(event) || installedProgram(cronTimes.ReplaceAllString(started, "")) || registersItself(event, command) || strings.HasPrefix(strings.ToLower(getStringDetail(event, "action")), "unchanged") || onlyRestarted.MatchString(getStringDetail(event, "action")) {
		severity = core.SeverityLow
	}
	raise(severity,
		"Persistence Mechanism Created",
		fmt.Sprintf("New %s persistence: %s by user %q. Command: %s",
			mechanism, name, user, truncate(command, 100)),
		"persistence_created")
}

// handleFirmwareEvent detects UEFI bootkit indicators, firmware tampering,
// and Secure Boot bypass attempts.
func (w *Watcher) handleFirmwareEvent(event *core.SecurityEvent) {
	action := getStringDetail(event, "action")
	component := getStringDetail(event, "component")
	hash := getStringDetail(event, "hash")
	expectedHash := getStringDetail(event, "expected_hash")
	if hash == "" {
		hash = getStringDetail(event, "new_hash")
	}
	secureBootStatus := getStringDetail(event, "secure_boot")
	if switchedOff.MatchString(secureBootStatus) && stateChanged.MatchString(action+" "+event.Summary) {
		secureBootStatus = "disabled" // an old computer without it is only worth a note
	}

	// Secure Boot disabled or bypassed
	if strings.EqualFold(secureBootStatus, "disabled") || strings.EqualFold(secureBootStatus, "bypassed") {
		w.raiseAlert(event, core.SeverityCritical,
			"Secure Boot Disabled/Bypassed",
			fmt.Sprintf("Secure Boot is %s on this system. Component: %s. "+
				"This allows unsigned bootloaders and bootkits like BlackLotus to execute. "+
				"MITRE ATT&CK T1542.003.",
				secureBootStatus, component),
			"secure_boot_bypass")
	}

	// Firmware hash mismatch
	if hash != "" && expectedHash != "" && hash != expectedHash {
		w.raiseAlert(event, core.SeverityCritical,
			"Firmware Tampering Detected",
			fmt.Sprintf("Firmware component %s hash mismatch. Expected: %s, Got: %s. "+
				"This indicates a potential bootkit or firmware rootkit. "+
				"Known threats: BlackLotus, LoJax, MosaicRegressor. "+
				"MITRE ATT&CK T1542.",
				component, truncate(expectedHash, 16), truncate(hash, 16)),
			"firmware_tampering")
	}

	// UEFI variable modification
	if strings.Contains(action, "uefi_var_write") || strings.Contains(action, "efi_variable_modified") {
		w.raiseAlert(event, core.SeverityHigh,
			"UEFI Variable Modified",
			fmt.Sprintf("UEFI variable modified: %s. Action: %s. "+
				"Unauthorized UEFI variable writes can indicate bootkit installation. "+
				"MITRE ATT&CK T1542.003.",
				component, action),
			"uefi_modification")
	}

	// Boot configuration change
	if strings.Contains(action, "bootloader_change") || strings.Contains(action, "bcd_modified") {
		w.raiseAlert(event, core.SeverityCritical,
			"Boot Configuration Modified",
			fmt.Sprintf("Boot configuration changed: %s. "+
				"Bootloader modifications can enable pre-OS malware execution. "+
				"MITRE ATT&CK T1542.",
				component),
			"boot_config_change")
	}
}

// byovdBlocklist contains known vulnerable drivers abused in Bring Your Own
// Vulnerable Driver (BYOVD) attacks to disable EDR/security tools from kernel space.
// References: TeamPCP/OpenClaw campaigns, MITRE ATT&CK T1068.
var byovdBlocklist = []string{
	"huaweidriver.sys", "rtcore64.sys", "gdrv.sys", "procexp152.sys", "nal.sys",
	"dbutil_2_3.sys", "asio64.sys", "mhyprot2.sys", "kprocesshacker.sys",
	"viragt64.sys", "aswarpot.sys", "iomem64.sys", "zemana.sys", "qmudisk64.sys",
}

// handleDriverLoad detects BYOVD attacks where threat actors load known-vulnerable
// signed drivers to gain kernel access and disable security tools.
var (
	openFolder    = regexp.MustCompile(`/users/public/|/(temp|tmp)\w*/|/appdata/|/downloads/|/perflogs/|/\$recycle\.bin/|^/(home|dev/shm|var/tmp)/`)
	weakSignature = regexp.MustCompile(`(?i)\b(expired|unsigned|revoked|invalid|not signed|self[- ]signed|untrusted)\b`)
)

func (w *Watcher) handleDriverLoad(event *core.SecurityEvent) {
	driverName := strings.ToLower(getStringDetail(event, "driver_name"))
	driverPath := strings.ToLower(getStringDetail(event, "path"))
	processName := getStringDetail(event, "process_name")
	driverHash := getStringDetail(event, "hash")

	if driverName == "" && driverPath != "" {
		// Extract filename from path
		driverName = strings.ToLower(filepath.Base(driverPath))
	}
	if driverName == "" {
		return
	}

	if openFolder.MatchString(strings.ReplaceAll(driverPath, `\`, "/")) {
		severity := core.SeverityMedium // some hardware tools do this
		if weakSignature.MatchString(getStringDetail(event, "vendor_level") + " " + getStringDetail(event, "signature")) {
			severity = core.SeverityHigh
		}
		// Some hardware tools install their driver again at every start.
		if w.drivers.add(shortHost(event)+"\x00"+driverPath, strings.ToLower(driverHash), severity) {
			w.raiseAlert(event, severity,
				"Kernel Driver Loaded From An Open Folder",
				fmt.Sprintf("Driver %q was loaded from %s, where anyone can put files. Attackers bring an old signed driver this way to switch off protection. It is told again only for another file or place. MITRE ATT&CK T1068, T1685.", driverName, truncate(driverPath, 200)),
				"driver_open_folder")
		}
	}
	for _, blocked := range byovdBlocklist {
		if driverName == blocked || strings.HasSuffix(driverPath, blocked) {
			w.raiseAlert(event, core.SeverityCritical,
				"BYOVD Attack — Vulnerable Driver Loaded [T1068]",
				fmt.Sprintf("Known-vulnerable driver %q loaded by process %s. "+
					"Path: %s. Hash: %s. "+
					"Attackers use signed vulnerable drivers to gain kernel access and disable EDR. "+
					"MITRE ATT&CK T1068: Exploitation for Privilege Escalation.",
					driverName, processName, truncate(driverPath, 200), truncate(driverHash, 64)),
				"byovd_driver_load")
			return
		}
	}
}

var (
	// PowerShell accepts every shortened form: -e, -ec, -enc, -EncodedCommand.
	encodedCommand = regexp.MustCompile(`(?:^|\s)[-/]e(?:c|n(?:c(?:o(?:d(?:e(?:d(?:c[a-z]*)?)?)?)?)?)?)?\s+["']?[a-z0-9+/=]{4,}`)
	runsDownload   = regexp.MustCompile(`\biex\b|invoke-expression|start-process|invoke-command|\.invoke\(|assembly\]?::load|\|\s*(?:powershell|pwsh|cmd|bash|sh)\b|;\s*(?:&|\.[/\\])|\brundll32|\bregsvr32|\bmshta`)
	wmiStarts      = regexp.MustCompile(`invoke-(?:wmi|cim)method|call\s+(?:create|terminate|uninstall)|win32_process\b.*create|set-wmiinstance|\bdelete\b|/node:`)
	officeParent   = regexp.MustCompile(`(?i)\b(?:winword|excel|powerpnt|outlook|onenote|msaccess|acrord32|wmiprvse|mshta|wscript|cscript)(?:\.exe)?$`)
)

// handleFilelessEvent detects fileless malware execution via PowerShell, WMI,
// MSHTA, and other LOLBin-based in-memory techniques.
func (w *Watcher) handleFilelessEvent(event *core.SecurityEvent) {
	processName := getStringDetail(event, "process_name")
	cmdLine, _ := core.ScanText(getStringDetail(event, "command_line"), core.ShortText)
	parentProcess := getStringDetail(event, "parent_process")
	scriptContent := getStringDetail(event, "script_content")

	cmdLower := strings.ToLower(cmdLine)
	scriptLower := strings.ToLower(scriptContent)

	// Encoded PowerShell commands (extremely common in fileless attacks)
	if encodedCommand.MatchString(cmdLower) || strings.Contains(cmdLower, "frombase64string") {
		w.raiseAlert(event, core.SeverityCritical,
			"Encoded Fileless Execution Detected",
			fmt.Sprintf("Encoded fileless execution via %s. Parent: %s. "+
				"Command: %s. Base64-encoded commands are a primary fileless malware technique. "+
				"MITRE ATT&CK T1059.001.",
				processName, parentProcess, truncate(cmdLine, 200)),
			"encoded_fileless_exec")
		return
	}

	// PowerShell download cradles
	downloadPatterns := []string{
		"downloadstring", "downloadfile", "invoke-webrequest",
		"wget", "curl", "start-bitstransfer",
		"net.webclient", "invoke-restmethod",
		"[system.net.webclient]", "bitstransfer",
	}
	for _, pattern := range downloadPatterns {
		if strings.Contains(cmdLower, pattern) || strings.Contains(scriptLower, pattern) {
			severity, what := core.SeverityMedium, "It downloads a file. Check the address and what happens to the file."
			if pattern == "downloadstring" || runsDownload.MatchString(cmdLower+"\n"+scriptLower) {
				severity, what = core.SeverityCritical, "Remote payload downloaded and executed in memory."
			}
			w.raiseAlert(event, severity,
				"Fileless Download Cradle Detected",
				fmt.Sprintf("Download cradle via %s: %s. Parent: %s. %s MITRE ATT&CK T1059.001.",
					processName, truncate(cmdLine, 200), parentProcess, what),
				"download_cradle")
			return
		}
	}

	// AMSI bypass attempts
	amsiPatterns := []string{
		"amsiutils", "amsiinitfailed", "amsi.dll",
		"amsiscanbuffer", "amsicontext",
		"set-mppreference -disablerealtimemonitoring",
	}
	for _, pattern := range amsiPatterns {
		if strings.Contains(cmdLower, pattern) || strings.Contains(scriptLower, pattern) {
			w.raiseAlert(event, core.SeverityCritical,
				"AMSI Bypass Attempt Detected",
				fmt.Sprintf("AMSI bypass via %s: %s. "+
					"Attacker is disabling antimalware scanning to execute malicious scripts. "+
					"MITRE ATT&CK T1685.",
					processName, truncate(cmdLine, 200)),
				"amsi_bypass")
			return
		}
	}

	// ETW bypass / logging evasion — ClickFix campaign technique
	etwPatterns := []string{
		"etweventwrite", "nttracevent", "etwprovider",
		"patch etw", "etw bypass",
		"reflection.assembly", "[ref].assembly",
		"set-mppreference -disableioavprotection",
		"set-mppreference -disablescriptscanning",
	}
	for _, pattern := range etwPatterns {
		if strings.Contains(cmdLower, pattern) || strings.Contains(scriptLower, pattern) {
			w.raiseAlert(event, core.SeverityCritical,
				"ETW/Logging Evasion Detected",
				fmt.Sprintf("ETW bypass via %s: %s. "+
					"Attacker is disabling event tracing to evade detection. "+
					"MITRE ATT&CK T1685.",
					processName, truncate(cmdLine, 200)),
				"etw_bypass")
			return
		}
	}

	// Lua-based shellcode loader — ClickFix campaign technique
	luaShellcodePatterns := []string{
		"luajit", "lua51.dll", "lua52.dll", "lua53.dll", "lua54.dll",
		"ffi.cast", "ffi.new", "ffi.copy", "ffi.string",
		"loadstring", "load(", "dofile",
	}
	lua := strings.Contains(cmdLower+strings.ToLower(processName), "lua")
	for _, pattern := range luaShellcodePatterns {
		if !lua && (pattern == "load(" || pattern == "dofile") {
			continue // also part of "Upload(" and "Download("
		}
		if strings.Contains(cmdLower, pattern) || strings.Contains(scriptLower, pattern) {
			w.raiseAlert(event, core.SeverityHigh,
				"Lua-Based Shellcode Loader Detected",
				fmt.Sprintf("Lua shellcode loading via %s: %s. Parent: %s. "+
					"Lua FFI is used by ClickFix and similar campaigns to load shellcode in memory. "+
					"MITRE ATT&CK T1059.",
					processName, truncate(cmdLine, 200), parentProcess),
				"lua_shellcode_loader")
			return
		}
	}

	// WMI-based execution
	if strings.Contains(cmdLower, "wmic") || strings.Contains(cmdLower, "invoke-wmimethod") ||
		strings.Contains(cmdLower, "get-wmiobject") {
		severity, what := core.SeverityLow, "It only reads settings, which administrators do often."
		if wmiStarts.MatchString(cmdLower + "\n" + scriptLower) {
			severity, what = core.SeverityHigh, "It starts or changes something, a common way to move between machines."
		}
		w.raiseAlert(event, severity,
			"WMI-Based Execution Detected",
			fmt.Sprintf("WMI execution via %s: %s. Parent: %s. %s MITRE ATT&CK T1047.",
				processName, truncate(cmdLine, 200), parentProcess, what),
			"wmi_execution")
		return
	}

	// Generic fileless alert. A sensor that says "fileless" or "mshta" means it;
	// PowerShell and WMI also run for ordinary administration.
	severity := core.SeverityHigh
	if event.Type == "powershell_exec" || event.Type == "wmi_exec" {
		severity = core.SeverityLow
		if officeParent.MatchString(parentProcess) || runsDownload.MatchString(cmdLower+"\n"+scriptLower) || wmiStarts.MatchString(cmdLower+"\n"+scriptLower) ||
			strings.Contains(strings.ReplaceAll(cmdLower, " ", ""), "hidden") {
			severity = core.SeverityHigh
		}
	}
	w.raiseAlert(event, severity,
		"Fileless Execution Detected",
		fmt.Sprintf("Fileless execution via %s. Parent: %s. Command: %s. "+
			"MITRE ATT&CK T1059.",
			processName, parentProcess, truncate(cmdLine, 200)),
		"fileless_execution")
}

func (w *Watcher) emitFileChange(change FileChange, source string) {
	if w.own.routine(change) {
		return
	}
	switch change.Type {
	case "created", "modified", "close_write", "moved_to":
		if w.known != nil && (change.Type != "modified" || source != "realtime") { // still being written
			event := core.NewSecurityEvent(ModuleName, "file_"+change.Type, core.SeverityInfo, "watched file changed")
			event.Details["path"] = change.Path
			w.known.ask(event, change.Path, change.Path)
		}
	}
	switch change.Type {
	case "deleted", "moved_from", "moved_to": // from here on, this path is another file
		w.reported.Remove("realtime_fileless_lpe|" + change.Path)
		w.reported.Remove("realtime_transient_exec|" + change.Path)
	}
	if finding := classifyRealtimeFileChange(change); source == "realtime" && finding != nil {
		event := core.NewSecurityEvent(ModuleName, finding.AlertType, finding.Severity,
			fmt.Sprintf("%s: %s (%s)", finding.Title, change.Path, change.Type))
		event.Details["path"] = change.Path
		event.Details["change_type"] = change.Type
		event.Details["monitor_source"] = source
		w.pipeline.ObserveLocalFile(event, source)
		if w.bus != nil {
			_ = w.bus.PublishEvent(event)
		}
		if w.alreadyReported(change.Path, finding, time.Now()) {
			return
		}
		hide, last := w.crowded(change.Path, finding.Severity, time.Now())
		if hide {
			return
		}
		text := fmt.Sprintf("%s Path: %s. Change: %s.", finding.Description, change.Path, change.Type)
		if last {
			text += " More programs in this folder are not shown for 10 minutes; their events are kept."
		}
		alert := core.NewAlert(event, finding.Title, text)
		runtimeResponseEvidence(alert, event)
		alert.Mitigations = getRuntimeMitigations(finding.AlertType)
		if w.pipeline != nil {
			w.pipeline.Process(alert)
		}
		return
	}

	severity := change.Severity
	if severity == core.SeverityInfo {
		severity = w.gradeFileChange(change)
	}
	ordinary := source == "realtime" && w.ordinaryTemporaryFile(change)
	if ordinary {
		severity = core.SeverityInfo
	}
	event := w.fileChangeEvent(change, source, severity)
	if source == "realtime" && !change.settled && !ordinary && (w.holdForPass(change) || w.toldJustNow(change, severity, time.Now())) {
		return
	}
	// The watch of start entries says more about the files it reads.
	if w.starts != nil && w.starts.covers(change.Path) || w.startSeen.again("files", "file\x00"+filepath.ToSlash(change.Path), "", severity) {
		return
	}
	if ordinary {
		return
	}
	alert := core.NewAlert(event,
		fmt.Sprintf("File Integrity Violation: %s", change.Type),
		fmt.Sprintf("File %s was %s. Old hash: %s, New hash: %s.%s",
			change.Path, fileChangeWord(change), truncate(change.OldHash, 16), truncate(change.NewHash, 16), change.details()))
	runtimeResponseEvidence(alert, event)
	alert.Mitigations = getRuntimeMitigations("file_integrity_violation")
	if w.pipeline != nil {
		w.pipeline.Process(alert)
	}
}

func (w *Watcher) raiseAlert(event *core.SecurityEvent, severity core.Severity, title, description, alertType string) {
	w.windows.told(event, severity)
	if alertType == "container_escape" && hostHook.MatchString(getStringDetail(event, "command_line")) {
		w.hooks.told.Store(time.Now().UnixNano())
	}
	newEvent := core.NewDerivedEvent(event, ModuleName, alertType, severity, description)
	newEvent.SourceIP = event.SourceIP
	newEvent.Details["original_event_id"] = event.ID
	line := getStringDetail(event, "ancestors")
	if line != "" {
		newEvent.Details["ancestors"] = line
	}
	if w.bus != nil {
		_ = w.bus.PublishEvent(newEvent)
	}
	alert := core.NewAlert(newEvent, title, description)
	runtimeResponseEvidence(alert, event)
	if line != "" {
		alert.Metadata["ancestors"] = line
	}
	alert.Mitigations = getRuntimeMitigations(alertType)
	if w.pipeline != nil {
		w.pipeline.Process(alert)
	}
}

// ---------------------------------------------------------------------------
// FileIntegrityMonitor
// ---------------------------------------------------------------------------

type FileIntegrityMonitor struct {
	mu        sync.RWMutex
	baseline  map[string]fileRecord
	paths     []string
	ignore    []string
	interval  time.Duration
	learned   map[string]bool // roots that were read at least once
	since     time.Time
	stopped   bool // the next pass compares with the time before this start
	dirty     bool
	textBytes int
	store     *savedState // nil: nothing is kept over a restart
	wake      chan struct{}

	seenMu      sync.Mutex
	seenFolders map[string]bool
	seenRoots   map[string]string // folders that are known by now, as the owner names them: as the system does
}

type FileChange struct {
	Path    string
	Type    string
	OldHash string
	NewHash string

	What           []string // what changed, for people
	Added, Removed []string // lines of a small text file, without secrets
	Lost           int      // removed lines whose text is not known
	Powerful       bool     // it got the right to run as its owner
	Loose          bool     // everybody may write to it now
	NewOwner       bool
	Stopped        bool   // while the engine did not run
	Twin           string // another file with the same contents
	Writer         *fileWriter
	Origin         fileOrigin
	Severity       core.Severity
	settled        bool // a pass had its turn, and this was not in it
}

func fileChangeWord(c FileChange) string {
	if c.Type == "attrib" {
		return "given other rights or another owner"
	}
	return c.Type
}

const watchRegistrationWait = 3 * time.Second

type realtimeFileMonitor interface {
	Start(context.Context, func(FileChange), func(string)) error
	Close() error
}

type runtimeFileFinding struct {
	Title       string
	Description string
	AlertType   string
	Severity    core.Severity
}

func NewFileIntegrityMonitor(paths []string, interval time.Duration) *FileIntegrityMonitor {
	if interval <= 0 {
		interval = defaultFIMInterval
	}
	clean := make([]string, 0, len(paths))
	for _, p := range paths {
		clean = append(clean, filepath.Clean(p))
	}
	return &FileIntegrityMonitor{baseline: map[string]fileRecord{}, learned: map[string]bool{}, paths: clean, interval: interval, wake: make(chan struct{}, 1)}
}

func (fim *FileIntegrityMonitor) BaselineScan() {
	fim.scan(context.Background(), true, hashFile)
}

func (fim *FileIntegrityMonitor) Scan() []FileChange {
	return fim.scan(context.Background(), false, hashFile).changes
}

// ScanInto runs the normal synchronous polling pass after the caller has
// established its baseline. For an owner-scoped local monitor; it does not
// start the bus, a watcher, realtime collection or an enforcement engine.
func (fim *FileIntegrityMonitor) ScanInto(pipeline *core.AlertPipeline) int {
	if fim == nil || pipeline == nil {
		return 0
	}
	w := Watcher{fim: fim, pipeline: pipeline}
	return w.pollFileIntegrity()
}

func hashFile(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return fmt.Sprintf("%x", h.Sum(nil)), nil
}

// ---------------------------------------------------------------------------
// ProcessMonitor — suspicious process, reverse shell, and LOLBin detection
// ---------------------------------------------------------------------------

type ProcessMonitor struct {
	suspiciousProcesses  map[string]bool
	reverseShellPatterns []string
	lolbins              map[string]lolbinInfo
}

type lolbinInfo struct {
	Techniques []lolbinTechnique
}

type lolbinTechnique struct {
	Pattern   string
	Technique string
	MitreID   string
}

type LOLBinResult struct {
	Detected  bool
	Technique string
	MitreID   string
}

func NewProcessMonitor() *ProcessMonitor {
	pm := &ProcessMonitor{
		suspiciousProcesses: map[string]bool{
			"nc": true, "ncat": true, "netcat": true,
			"nmap": true, "masscan": true, "zmap": true,
			"mimikatz": true, "lazagne": true, "hashcat": true,
			"john": true, "hydra": true, "medusa": true,
			"sqlmap": true, "nikto": true, "dirb": true,
			"gobuster": true, "wfuzz": true, "ffuf": true,
			"msfconsole": true, "msfvenom": true, "metasploit": true,
			"cobaltstrike": true, "empire": true, "sliver": true,
			"chisel": true, "socat": true, "cryptominer": true,
			"xmrig": true, "ccminer": true, "minerd": true,
			"rubeus": true, "sharphound": true, "bloodhound": true,
			"impacket": true, "crackmapexec": true, "evil-winrm": true,
			"psexec": true, "procdump": true, "nanodump": true,
			"secretsdump": true, "kerbrute": true, "responder": true,
		},
		reverseShellPatterns: []string{
			"nc -e /bin/", "ncat -e /bin/",
			"perl -e 'use Socket", "ruby -rsocket -e",
			"php -r '$sock=fsockopen", "powershell -nop -c \"$client",
			"IEX(New-Object Net.WebClient)", "bash -c 'bash -i", "lua -e \"require('socket')",
		},
		lolbins: buildLOLBinDatabase(),
	}
	return pm
}

func buildLOLBinDatabase() map[string]lolbinInfo {
	return map[string]lolbinInfo{
		"certutil": {Techniques: []lolbinTechnique{
			{Pattern: "-urlcache", Technique: "File download", MitreID: "T1105"},
			{Pattern: "-decode", Technique: "Base64 decode", MitreID: "T1140"},
			{Pattern: "-encode", Technique: "Base64 encode", MitreID: "T1027"},
			{Pattern: "-verifyctl", Technique: "Download and execute", MitreID: "T1105"},
		}},
		"mshta": {Techniques: []lolbinTechnique{
			{Pattern: "http", Technique: "Remote HTA execution", MitreID: "T1218.005"},
			{Pattern: "vbscript", Technique: "VBScript execution", MitreID: "T1218.005"},
			{Pattern: "javascript", Technique: "JavaScript execution", MitreID: "T1218.005"},
		}},
		"regsvr32": {Techniques: []lolbinTechnique{
			{Pattern: "/s /n /u /i:http", Technique: "Squiblydoo attack", MitreID: "T1218.010"},
			{Pattern: "scrobj.dll", Technique: "COM scriptlet execution", MitreID: "T1218.010"},
		}},
		"rundll32": {Techniques: []lolbinTechnique{
			{Pattern: "javascript:", Technique: "JavaScript execution", MitreID: "T1218.011"},
			{Pattern: "advpack.dll,launchinf", Technique: "INF execution", MitreID: "T1218.011"},
			{Pattern: "comsvcs.dll,minidump", Technique: "Process memory dump (credential theft)", MitreID: "T1003.001"},
			{Pattern: "comsvcs.dll,#24", Technique: "Process memory dump (credential theft)", MitreID: "T1003.001"},
		}},
		"bitsadmin": {Techniques: []lolbinTechnique{
			{Pattern: "/transfer", Technique: "File download", MitreID: "T1197"},
			{Pattern: "/create", Technique: "Persistence via BITS job", MitreID: "T1197"},
		}},
		"wmic": {Techniques: []lolbinTechnique{
			{Pattern: "process call create", Technique: "Remote process creation", MitreID: "T1047"},
			{Pattern: "/node:", Technique: "Remote WMI execution", MitreID: "T1047"},
			{Pattern: "os get", Technique: "System reconnaissance", MitreID: "T1082"},
		}},
		"msiexec": {Techniques: []lolbinTechnique{
			{Pattern: "/q", Technique: "Silent MSI execution", MitreID: "T1218.007"},
			{Pattern: "http", Technique: "Remote MSI execution", MitreID: "T1218.007"},
		}},
		"cmstp": {Techniques: []lolbinTechnique{
			{Pattern: "/ni /s", Technique: "UAC bypass via CMSTP", MitreID: "T1218.003"},
		}},
		"installutil": {Techniques: []lolbinTechnique{
			{Pattern: "/logfile=", Technique: ".NET assembly execution", MitreID: "T1218.004"},
		}},
		"msbuild": {Techniques: []lolbinTechnique{
			{Pattern: "inline-task", Technique: "Inline task code execution", MitreID: "T1127.001"},
		}},
		"csc": {Techniques: []lolbinTechnique{
			{Pattern: "/out:", Technique: "C# compilation and execution", MitreID: "T1127"},
		}},
		"xwizard": {Techniques: []lolbinTechnique{
			{Pattern: "runwizard", Technique: "COM object execution", MitreID: "T1218"},
		}},
		"forfiles": {Techniques: []lolbinTechnique{
			{Pattern: "/c", Technique: "Command execution via forfiles", MitreID: "T1202"},
		}},
		"pcalua": {Techniques: []lolbinTechnique{
			{Pattern: "-a", Technique: "Program Compatibility Assistant proxy", MitreID: "T1202"},
		}},
		"bash": {Techniques: []lolbinTechnique{
			{Pattern: "wsl", Technique: "WSL execution bypass", MitreID: "T1202"},
		}},
		"wsl": {Techniques: []lolbinTechnique{
			{Pattern: "", Technique: "WSL execution bypass", MitreID: "T1202"},
		}},
		"explorer": {Techniques: []lolbinTechnique{
			{Pattern: "/root,", Technique: "DLL side-loading via Explorer", MitreID: "T1574.001"},
		}},
		"control": {Techniques: []lolbinTechnique{
			{Pattern: "", Technique: "Control Panel item execution", MitreID: "T1218.002"},
		}},
		"esentutl": {Techniques: []lolbinTechnique{
			{Pattern: "/y", Technique: "File copy (ADS/locked file access)", MitreID: "T1003"},
		}},
		"expand": {Techniques: []lolbinTechnique{
			{Pattern: "", Technique: "CAB file extraction", MitreID: "T1140"},
		}},
		"extrac32": {Techniques: []lolbinTechnique{
			{Pattern: "/y", Technique: "CAB extraction bypass", MitreID: "T1140"},
		}},
		"findstr": {Techniques: []lolbinTechnique{
			{Pattern: "/v /l", Technique: "ADS file download", MitreID: "T1105"},
		}},
		"hh": {Techniques: []lolbinTechnique{
			{Pattern: "http", Technique: "Remote CHM execution", MitreID: "T1218.001"},
		}},
		"ieexec": {Techniques: []lolbinTechnique{
			{Pattern: "http", Technique: "Remote .NET assembly execution", MitreID: "T1218"},
		}},
		"infdefaultinstall": {Techniques: []lolbinTechnique{
			{Pattern: "", Technique: "INF file execution", MitreID: "T1218"},
		}},
		"makecab": {Techniques: []lolbinTechnique{
			{Pattern: "", Technique: "Data staging via CAB", MitreID: "T1074"},
		}},
		"mavinject": {Techniques: []lolbinTechnique{
			{Pattern: "/injectrunning", Technique: "DLL injection into running process", MitreID: "T1055.001"},
		}},
		"replace": {Techniques: []lolbinTechnique{
			{Pattern: "/a", Technique: "File copy to restricted location", MitreID: "T1105"},
		}},
		"sc": {Techniques: []lolbinTechnique{
			{Pattern: "create", Technique: "Service creation for persistence", MitreID: "T1543.003"},
			{Pattern: "config", Technique: "Service modification", MitreID: "T1543.003"},
		}},
		"schtasks": {Techniques: []lolbinTechnique{
			{Pattern: "/create", Technique: "Scheduled task persistence", MitreID: "T1053.005"},
		}},
		"reg": {Techniques: []lolbinTechnique{
			{Pattern: "save", Technique: "Registry hive dump (credential theft)", MitreID: "T1003.002"},
			{Pattern: "add", Technique: "Registry modification", MitreID: "T1112"},
			{Pattern: "export", Technique: "Registry export", MitreID: "T1012"},
		}},
		"nltest": {Techniques: []lolbinTechnique{
			{Pattern: "/dclist", Technique: "Domain controller enumeration", MitreID: "T1018"},
			{Pattern: "/domain_trusts", Technique: "Domain trust discovery", MitreID: "T1482"},
		}},
		"dsquery": {Techniques: []lolbinTechnique{
			{Pattern: "", Technique: "Active Directory enumeration", MitreID: "T1018"},
		}},
		"net": {Techniques: []lolbinTechnique{
			{Pattern: "user /domain", Technique: "Domain user enumeration", MitreID: "T1087.002"},
			{Pattern: "group /domain", Technique: "Domain group enumeration", MitreID: "T1069.002"},
			{Pattern: "localgroup administrators", Technique: "Local admin enumeration", MitreID: "T1069.001"},
		}},
		"whoami": {Techniques: []lolbinTechnique{
			{Pattern: "/priv", Technique: "Privilege enumeration", MitreID: "T1033"},
			{Pattern: "/all", Technique: "Full identity enumeration", MitreID: "T1033"},
		}},
		"tasklist": {Techniques: []lolbinTechnique{
			{Pattern: "/svc", Technique: "Service enumeration", MitreID: "T1007"},
		}},
		"netsh": {Techniques: []lolbinTechnique{
			{Pattern: "firewall", Technique: "Firewall modification", MitreID: "T1686"},
			{Pattern: "advfirewall", Technique: "Firewall rule modification", MitreID: "T1686"},
			{Pattern: "portproxy", Technique: "Port forwarding", MitreID: "T1090"},
		}},
	}
}

func (pm *ProcessMonitor) IsLOLBin(name, cmdLine, parent string) LOLBinResult {
	info, isLOLBin := pm.lolbins[programName(name)]
	if !isLOLBin {
		return LOLBinResult{}
	}

	if programName(name) == "bash" && ownBash.MatchString(cmdLine) {
		return LOLBinResult{} // the trick needs the bash.exe that Windows ships
	}
	cmdLower := spacedComma.ReplaceAllString(strings.ToLower(cmdLine), ",")
	// Windows opens its own control panels this way; only a file elsewhere is odd.
	if m := controlPanelFile.FindStringSubmatch(cmdLower); m != nil && !strings.Contains(m[1], `\windows\`) && !strings.HasPrefix(m[1], "%") {
		return LOLBinResult{Detected: true, Technique: "Control panel file outside Windows", MitreID: "T1218.002"}
	}
	for _, tech := range info.Techniques {
		if tech.Pattern == "inline-task" { // a solution in a source folder is a normal build
			if strings.Contains(cmdLower, ".sln") && !loosePackage.MatchString(cmdLower) {
				continue
			}
		} else if tech.Pattern == "/q" && !loosePackage.MatchString(cmdLower) {
			continue // software management installs packages silently all day
		}
		if tech.Pattern == "" || tech.Pattern == "inline-task" || strings.Contains(cmdLower, tech.Pattern) {
			return LOLBinResult{
				Detected:  true,
				Technique: tech.Technique,
				MitreID:   tech.MitreID,
			}
		}
	}
	return LOLBinResult{}
}

func (pm *ProcessMonitor) IsSuspicious(name, cmdLine, parent string) bool {
	name, parent = programName(name), programName(parent)
	switch {
	case slices.Contains([]string{"nc", "ncat", "netcat"}, name) && portCheck.MatchString(cmdLine) && !portAction.MatchString(cmdLine):
		return false
	case parent == "node" && name == "powershell" && powerShellFileFlag.MatchString(cmdLine):
		return false // npm runs project scripts this way
	}
	return pm.suspiciousProcesses[name] || slices.Contains(suspiciousParents[parent], name)
}

var packageManager = regexp.MustCompile(`(?i)^("[^"]*\bnode(\.exe)?"|\S*\bnode(\.exe)?)\s+("[^"]*[\\/](npm|npx|pnpm|yarn|corepack)(-cli)?\.c?js"|\S*[\\/](npm|npx|pnpm|yarn|corepack)(-cli)?\.c?js)(\s|$)`)

func nodeShell(name, parent string) bool {
	return programName(parent) == "node" && slices.Contains(suspiciousParents["node"], programName(name))
}

// packageScript is true when npm or a similar tool runs a script of a project.
// What the script itself does is still checked by every other rule.
func packageScript(name, parent, parentCommand string) bool {
	return nodeShell(name, parent) && packageManager.MatchString(parentCommand)
}

var suspiciousParents = map[string][]string{
	"apache2":  {"bash", "sh", "dash", "python", "perl", "ruby"},
	"httpd":    {"bash", "sh", "dash", "python", "perl", "ruby"},
	"nginx":    {"bash", "sh", "dash", "python", "perl", "ruby"},
	"lighttpd": {"bash", "sh", "dash", "python", "perl", "ruby"},
	"caddy":    {"bash", "sh", "dash", "python", "perl", "ruby"},
	"java":     {"bash", "sh", "dash", "cmd", "powershell"},
	"node":     {"bash", "sh", "dash", "cmd", "powershell"},
	"postgres": {"bash", "sh", "dash", "python"},
	"mysql":    {"bash", "sh", "dash", "python"},
	"mysqld":   {"bash", "sh", "dash", "python"},
	"mariadbd": {"bash", "sh", "dash", "python"},
	"w3wp":     {"cmd", "powershell", "bash"},
	"iis":      {"cmd", "powershell"},
	"tomcat":   {"bash", "sh", "dash", "cmd", "powershell"},
	"php-fpm":  {"bash", "sh", "dash", "python", "perl"},
	"gunicorn": {"bash", "sh", "dash"},
	"uwsgi":    {"bash", "sh", "dash"},
	"winword":  {"cmd", "powershell", "wscript", "cscript", "mshta", "bash"},
	"excel":    {"cmd", "powershell", "wscript", "cscript", "mshta", "bash"},
	"powerpnt": {"cmd", "powershell", "wscript", "cscript", "mshta", "bash"},
	"outlook":  {"cmd", "powershell", "wscript", "cscript", "mshta", "bash"},
}

var (
	ownBash          = regexp.MustCompile(`(?i)^("[^"]*[\\/]bin[\\/]bash(\.exe)?"|\S*[\\/]bin[\\/]bash(\.exe)?)(\s|$)`) // Git, MSYS, Cygwin, Unix
	spacedComma      = regexp.MustCompile(`\s*,\s*`)
	controlPanelFile = regexp.MustCompile(`control_rundll(?:asuser)?[\s,"]+([^",]*[\\/][^",]*)`)
	// python3.11, perl5.36 and psexec64 are the same programs as python, perl and psexec.
	interpreterName = regexp.MustCompile(`^(python|perl|ruby|php-fpm|php|lua|pwsh)[\d.]+$`)
	inlineSocket    = regexp.MustCompile(`(?i)\b(python|perl|ruby|php|lua|node)[\d.]*(\.exe)?\s+(-\S+\s+)*-[a-z]*[cer]\b.*(socket|net\.connect|fsockopen)`)
	shellHandover   = regexp.MustCompile(`(?i)(/bin/(ba|z|da|k)?sh\b|["'](ba|z|da|k)?sh["']|\bdup2\b|pty\.spawn|cmd\.exe|powershell)`)
	// A script fetched from the network and handed straight to a shell.
	pipedDownload = regexp.MustCompile(`(?i)\b(curl|wget)\b[^|;&]*\b(https?)://([^\s/|;&"']+)[^|;&]*\|\s*(sudo\s+(-[a-zA-Z]+\s+)*)?((/usr)?/bin/)?(env\s+)?((/usr)?/bin/)?(busybox\s+)?((ba|z|da|k)?sh|python[\d.]*|perl)\b`)
	// The same with the download written inside the command of the shell.
	nestedDownload = regexp.MustCompile(`(?i)(\b((ba|z|da|k)?sh|python[\d.]*|perl)\s+(-\w+\s+)*["']?(<\(|\$\(|\x60)|\b(eval|source)\s+["']?(<\(|\$\(|\x60)|(^|[;&|]\s*)\.\s+<\()\s*(curl|wget)\b[^|;&)]*\b(https?)://([^\s/|;&"')]+)`)
	netcatExec     = regexp.MustCompile(`(?i)\b(nc|ncat|netcat)(\.exe|\.traditional|\.openbsd)?"?\s([^|;&]*\s)?(-\w*[ec]|--(sh-)?exec)\s+["']?\S*(sh|cmd(\.exe)?|powershell(\.exe)?|python[\d.]*|perl|ruby|php|node|lua)\b`)
	numericHost    = regexp.MustCompile(`^[\d.:\[\]]+$`)
	tlsTarget      = regexp.MustCompile(`-connect\s+[\d.]+:(\d+)`)
	tlsPorts       = []string{"443", "8443", "9443", "4443", "6443", "465", "587", "25", "143", "110", "993", "995", "636", "389", "853", "2376", "3306", "5432", "5671", "6379", "6380", "8883", "9200"}
	// Turning protection off or erasing the record of what happened.
	protectionOff = regexp.MustCompile(`(?i)(\breg(\.exe)?"?\s+add\b.*\bdisable(antispyware|antivirus|realtimemonitoring|behaviormonitoring|ioavprotection|onaccessprotection|scriptscanning|blockatfirstseen)\b.*/d\s+"?(0x0*)?1\b|\b(set|new)-itemproperty\b.*windows defender.*\bdisable\w+\b.*\b1\b|add-mppreference\b.*-exclusion\w+|\bsetenforce\s+(0|permissive)\b|\bauditctl\s+-e\s*0|\bsystemctl\s+([^\n;|&]*\s)?((stop|disable|mask)\s+([^\n;|&]*\s)?|kill\s+((-s|--signal)[\s=]*(SIG)?(9|15|KILL|TERM)\s+)?)(auditd|apparmor|falcon-sensor|wazuh-agent|mdatp|osqueryd|falco\S*|tetragon|crowdsec|1sec)\b|\bfltmc\S*\s+unload\b|set-mppreference\b.*-disable\w+\s+(\$true|true|1)\b|\bwevtutil(\.exe)?"?\s+(cl|clear-log)\s|\bclear-eventlog\b|\bsc(\.exe)?"?\s+(stop|delete)\s+(windefend|sense|wdnissvc|eventlog)\b)`)
	// Whether a port answers, without sending or running anything.
	portCheck  = regexp.MustCompile(`\s-[vnu46]*z[vnu46]*\b`)
	portAction = regexp.MustCompile(`\s-[a-z]*[elck]|\||<|>`)
	// An installer package anywhere a normal user can write, or on another machine.
	loosePackage = regexp.MustCompile(`https?:|\\\\\w|\\users\\|\\temp\\|\\programdata\\|%\w*(temp|appdata)%`)
)

// programName reduces a name or path to the bare lowercase program: C:\Tools\PsExec64.exe is psexec.
func programName(name string) string {
	name = strings.ToLower(strings.Trim(name, `"' `))
	name = strings.TrimSuffix(name[strings.LastIndexAny(name, `/\`)+1:], ".exe")
	if m := interpreterName.FindStringSubmatch(name); m != nil {
		return m[1]
	}
	if short := strings.TrimSuffix(name, "64"); short != "" {
		return short
	}
	return name
}

// PipedDownload reports a remote script piped into a shell. Installers do this
// over HTTPS, so only a server process, plain HTTP or a bare address is serious.
func (pm *ProcessMonitor) PipedDownload(cmdLine, parent string) (found, serious bool) {
	m := pipedDownload.FindStringSubmatch(cmdLine)
	if m == nil {
		nested := nestedDownload.FindStringSubmatch(cmdLine)
		if nested == nil {
			return false, false
		}
		m = nested[len(nested)-4:]
	}
	_, server := suspiciousParents[programName(parent)]
	return true, server || strings.EqualFold(m[2], "http") || numericHost.MatchString(m[3])
}

func (pm *ProcessMonitor) IsReverseShell(cmdLine string) bool {
	found, _ := pm.connection(cmdLine)
	return found
}

// connection says whether somebody else gets a shell, and what else a command
// line does with its connections.
func (pm *ProcessMonitor) connection(cmdLine string) (isShell bool, flow netUse) {
	cmdLower := strings.ToLower(cmdLine)
	for _, pattern := range pm.reverseShellPatterns {
		if strings.Contains(cmdLower, strings.ToLower(pattern)) {
			return true, netCommands
		}
	}
	// Checking a certificate with s_client is routine. Feeding it to a shell, or a
	// bare address on a port that no TLS service uses, is not.
	if strings.Contains(cmdLower, "openssl s_client") {
		target := tlsTarget.FindStringSubmatch(cmdLower)
		if shellHandover.MatchString(cmdLine) || target != nil && !slices.Contains(tlsPorts, target[1]) {
			return true, netCommands
		}
	}
	if netcatExec.MatchString(cmdLine) || shellThroughSocket(cmdLine) {
		return true, netCommands
	}
	flow = networkFlow(cmdLine)
	return flow == netCommands, flow
}

// ---------------------------------------------------------------------------
// Helper functions
// ---------------------------------------------------------------------------

func isSensitivePath(path string) bool {
	sensitivePaths := []string{
		"/etc/passwd", "/etc/shadow", "/etc/sudoers",
		"/etc/ssh/sshd_config", "/etc/crontab",
		"/root/.ssh/authorized_keys", "/root/.bashrc",
		"C:\\Windows\\System32\\config\\SAM",
		"C:\\Windows\\System32\\config\\SYSTEM",
		"C:\\Windows\\System32\\config\\SECURITY",
		"/var/spool/cron",
		"/etc/pam.d/", "/etc/ld.so.preload",
		"/boot/grub/grub.cfg", "/boot/efi/",
		"/sys/firmware/efi/",
		// Developer tool configs — sandbox escape vectors (CVE-2026-26268)
		".git/config", ".git/hooks/",
		".vscode/settings.json", ".vscode/tasks.json", ".vscode/launch.json",
		".idea/", ".cursor/",
		".npmrc", ".yarnrc", ".pypirc",
		".docker/config.json",
		".kube/config",
		".aws/credentials", ".aws/config",
	}
	pathLower := strings.ToLower(filepath.ToSlash(path))
	for _, sp := range sensitivePaths {
		if strings.Contains(pathLower, strings.ToLower(filepath.ToSlash(sp))) {
			return true
		}
	}
	return false
}

// isSensitiveCmdTarget checks if a command line string references sensitive system
// paths, used for detecting symlink/link-following privilege escalation attacks
// (CVE-2026-1731, Fortinet FortiClient LPE).
func isSensitiveCmdTarget(cmdLower string) bool {
	sensitiveTargets := []string{
		"/etc/passwd", "/etc/shadow", "/etc/sudoers", "/etc/ssh",
		"/etc/pam.d", "/etc/ld.so.preload", "/etc/crontab",
		"/root/.ssh", "/var/spool/cron",
		"c:\\windows\\system32\\config",
		"c:\\windows\\system32\\drivers",
		"c:\\programdata",
		".aws/credentials", ".kube/config", ".docker/config.json",
		".git/config", ".git/hooks",
		"/boot/grub", "/boot/efi", "/sys/firmware",
	}
	for _, target := range sensitiveTargets {
		if strings.Contains(cmdLower, target) {
			return true
		}
	}
	return false
}

func isSuspiciousFile(path string) bool {
	suspiciousExts := []string{
		".exe", ".dll", ".so", ".dylib",
		".sh", ".bat", ".ps1", ".vbs",
		".php", ".jsp", ".asp", ".aspx",
		".py", ".pl", ".rb", ".hta",
		".scr", ".cpl", ".inf", ".msi",
		".wsf", ".wsh", ".chm",
	}
	ext := strings.ToLower(filepath.Ext(path))
	for _, se := range suspiciousExts {
		if ext == se {
			return true
		}
	}
	return false
}

func defaultEphemeralWatchPaths() []string {
	return []string{"/dev/shm", "/tmp", "/var/tmp", "/run", "/run/user"}
}

func classifyRealtimeFileChange(change FileChange) *runtimeFileFinding {
	if !isEphemeralExecutionPath(change.Path) {
		return nil
	}
	changeType := strings.ToLower(change.Type)
	if changeType != "created" && changeType != "modified" && changeType != "moved_to" &&
		changeType != "close_write" && changeType != "attrib" {
		return nil
	}

	pathLower := strings.ToLower(filepath.ToSlash(change.Path))
	name := pathLower[strings.LastIndex(pathLower, "/")+1:]
	runnable, gone := runnableFile(change.Path)
	program := isSuspiciousFile(change.Path) || sharedLibrary.MatchString(pathLower)
	lpe := core.SeverityInfo
	switch {
	// One that is gone again before it could be read hides what it was.
	case strings.Contains(name, "ld.so.preload"), exploitName.MatchString(name) && program,
		exploitName.MatchString(pathLower) && (runnable || gone && !dataFile.MatchString(name)):
		lpe = core.SeverityCritical
	case rootTrickName.MatchString(name) && runnable:
		lpe = core.SeverityHigh
	}
	if lpe > core.SeverityInfo {
		return &runtimeFileFinding{
			Title:       "Real-Time Fileless LPE Artifact Detected",
			Description: "The name of this file fits a known way to become root, and it was written to a folder for short-lived files.",
			AlertType:   "realtime_fileless_lpe",
			Severity:    lpe,
		}
	}
	if program {
		// Builds, installers and Ansible unpack programs in /tmp all day. In shared
		// memory they are unusual. A program that starts is judged by itself.
		severity := core.SeverityLow
		switch {
		case strings.HasPrefix(pathLower, "/dev/shm/"):
			severity = core.SeverityHigh
		case runnable:
			severity = core.SeverityMedium
		}
		return &runtimeFileFinding{
			Title:       "Real-Time Transient Execution Artifact Detected",
			Description: "Runtime Watcher saw a suspicious executable or script artifact in a short-lived runtime path through the real-time file monitor.",
			AlertType:   "realtime_transient_exec",
			Severity:    severity,
		}
	}
	return nil
}

var (
	exploitName   = regexp.MustCompile(`(^|[^a-z0-9])(cve-?\d{4}-?\w+|exploit\d*|rootkit|pwnkit|dirty[-_]?(cow|pipe|cred|frag|sock|c0w))([^a-z0-9]|$)`)
	dataFile      = regexp.MustCompile(`\.(txt|md|json|ya?ml|html?|xml|csv|log|patch|diff|pdf|gz|zip|xz|tmp|lock|yar|nse|rules)$`)
	rootTrickName = regexp.MustCompile(`(^|[^a-z0-9])(setuid|suid|pkexec|overlayfs)([^a-z0-9]|$)`)
)

// folderLimit is how many less serious alerts one new folder below a temporary
// folder gets in folderPause. An installer may unpack hundreds of programs.
const (
	folderLimit = 5
	folderPause = 10 * time.Minute
)

type folderCount struct {
	from time.Time
	used int
}

func newFolderCounts() *lru.Cache[string, folderCount] {
	folders, _ := lru.New[string, folderCount](1024) // fails only for a size below one
	return folders
}

// crowded counts an alert for the folder of a file, and reports whether to show
// it and whether it is the last one for now.
func (w *Watcher) crowded(path string, severity core.Severity, now time.Time) (hide, last bool) {
	path = filepath.ToSlash(path)
	folder := ""
	for _, dir := range []string{"/tmp/", "/var/tmp/", "/run/user/", "/run/lock/"} {
		if rest, ok := strings.CutPrefix(path, dir); ok {
			if first, _, below := strings.Cut(rest, "/"); below {
				folder = dir + first
			}
		}
	}
	if folder == "" || severity > core.SeverityMedium || w.inChosenFolder(path) {
		return false, false
	}
	w.foldersMu.Lock()
	defer w.foldersMu.Unlock()
	count, _ := w.folders.Get(folder)
	if now.Sub(count.from) >= folderPause || now.Before(count.from) {
		count = folderCount{from: now}
	}
	count.used++
	w.folders.Add(folder, count)
	return count.used > folderLimit, count.used == folderLimit
}

var sharedLibrary = regexp.MustCompile(`\.so(\.[0-9]+)*$`)

func runnableFile(path string) (runnable, gone bool) {
	info, err := os.Stat(path)
	if err != nil {
		return false, true
	}
	return info.Mode().IsRegular() && info.Mode().Perm()&0o111 != 0, false
}

// ordinaryTemporaryFile reports a file in the usual temporary folders that is
// neither a program nor sensitive. Every program on Linux writes such files.
// Removing a program there is cleaning up; its arrival was reported. In a folder
// the owner chose, each change still counts.
func (w *Watcher) ordinaryTemporaryFile(change FileChange) bool {
	path, removed := change.Path, change.Type == "deleted" || change.Type == "moved_from"
	if !slices.ContainsFunc(defaultEphemeralWatchPaths(), func(dir string) bool {
		return strings.HasPrefix(filepath.ToSlash(path), dir+"/")
	}) || isSuspiciousFile(path) && !removed || isSensitivePath(path) {
		return false
	}
	if runnable, _ := runnableFile(path); runnable {
		return false
	}
	return !w.inChosenFolder(path)
}

func (w *Watcher) inChosenFolder(path string) bool {
	return slices.ContainsFunc(w.chosen, func(dir string) bool { return within(path, dir) })
}

// Linux reports one new script several times: created, written, closed, made
// executable. That is one alert, and another one only if it got more serious.
const sameFileFor = time.Minute

type reportedFile struct {
	at       time.Time
	severity core.Severity
}

func newReportedFiles() *lru.Cache[string, reportedFile] {
	files, _ := lru.New[string, reportedFile](4096) // fails only for a size below one
	return files
}

func (w *Watcher) alreadyReported(path string, finding *runtimeFileFinding, now time.Time) bool {
	if w.inChosenFolder(path) {
		return false
	}
	key := finding.AlertType + "|" + path
	if last, ok := w.reported.Get(key); ok && now.Sub(last.at) < sameFileFor && finding.Severity <= last.severity {
		return true
	}
	w.reported.Add(key, reportedFile{at: now, severity: finding.Severity})
	return false
}

func isEphemeralExecutionPath(path string) bool {
	pathLower := strings.ToLower(filepath.ToSlash(path))
	ephemeralPaths := []string{
		"/dev/shm/",
		"/tmp/",
		"/var/tmp/",
		"/run/user/",
		"/run/lock/",
	}
	for _, prefix := range ephemeralPaths {
		if strings.HasPrefix(pathLower, prefix) {
			return true
		}
	}
	return false
}

func getStringDetail(event *core.SecurityEvent, key string) string {
	return core.DetailText(event, key)
}

func firstStringDetail(event *core.SecurityEvent, keys ...string) string {
	for _, key := range keys {
		if val := getStringDetail(event, key); val != "" {
			return val
		}
	}
	return ""
}

func sameNormalizedPath(a, b string) bool {
	normalize := func(path string) string {
		path = strings.TrimSpace(strings.ToLower(filepath.ToSlash(path)))
		path = strings.TrimSuffix(path, "/")
		return path
	}
	return normalize(a) == normalize(b)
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

func getBoolSetting(settings map[string]interface{}, key string, defaultVal bool) bool {
	if val, ok := settings[key]; ok {
		switch v := val.(type) {
		case bool:
			return v
		case string:
			return strings.EqualFold(v, "true") || v == "1" || strings.EqualFold(v, "yes")
		}
	}
	return defaultVal
}

func getStringSliceSetting(settings map[string]interface{}, key string, defaultVal []string) []string {
	if val, ok := settings[key]; ok {
		switch v := val.(type) {
		case []interface{}:
			result := make([]string, 0, len(v))
			for _, item := range v {
				if s, ok := item.(string); ok {
					result = append(result, s)
				}
			}
			return result
		case []string:
			return v
		}
	}
	return defaultVal
}

func truncate(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return strings.ToValidUTF8(s[:maxLen], "") + "..."
}

// getRuntimeMitigations returns context-specific mitigations based on alert type.
func getRuntimeMitigations(alertType string) []string {
	if advice, ok := ownAdvice[alertType]; ok {
		return advice
	}
	switch alertType {
	case "protection_disabled":
		return []string{
			"Switch the protection or the log on again, and look at what happened while it was off",
			"Find out which account did it. Management tools of your own do this too",
			"Forbid the change by policy, so that a single computer cannot make it",
		}
	case "file_integrity_violation":
		return []string{
			"Investigate the file change — compare against known-good baseline",
			"Restore the file from a verified backup if tampering is confirmed",
			"Implement file integrity monitoring with real-time alerting",
			"Review access logs for the modified file",
		}
	case "realtime_fileless_lpe", "realtime_transient_exec":
		return []string{
			"Isolate the host if the artifact is unauthorized",
			"Capture process ancestry and command-line telemetry around the file event",
			"Review /dev/shm, /tmp, /var/tmp, and /run activity for short-lived loaders",
			"Patch the affected privilege-escalation or sandbox-escape path",
		}
	case "exec_integrity_mismatch", "exec_path_swap", "exec_transient_path":
		return []string{
			"Kill or suspend the process until the executable path and hash are verified",
			"Recompute the binary hash from disk and compare it to the allowlisted validation hash",
			"Inspect symlink, hardlink, memfd, and /proc/fd activity around the execution timestamp",
			"Require execution-time hash validation for agent-managed tools and workspace binaries",
		}
	case "lolbin_execution":
		return []string{
			"Investigate the LOLBin usage — verify if it's legitimate administrative activity",
			"Implement application whitelisting to restrict LOLBin execution",
			"Monitor parent-child process relationships for suspicious chains",
			"Block unnecessary LOLBins via AppLocker or WDAC policies",
		}
	case "suspicious_process":
		return []string{
			"Investigate the process and its parent for malicious activity",
			"Check the process binary hash against threat intelligence",
			"Isolate the host if compromise is confirmed",
			"Review process execution logs for related suspicious activity",
		}
	case "reverse_shell":
		return []string{
			"Immediately isolate the affected host from the network",
			"Kill the reverse shell process and investigate the entry point",
			"Check for persistence mechanisms installed by the attacker",
			"Rotate all credentials accessible from the compromised host",
		}
	case "privilege_escalation":
		return []string{
			"Investigate the privilege escalation attempt",
			"Patch the vulnerability used for escalation",
			"Implement least-privilege access controls",
			"Deploy endpoint detection and response (EDR)",
		}
	case "container_escape":
		return []string{
			"Investigate the container escape attempt immediately",
			"Update container runtime to the latest patched version",
			"Implement seccomp profiles and AppArmor/SELinux policies",
			"Restrict container capabilities to the minimum required",
		}
	case "memory_injection":
		return []string{
			"Investigate the target process for compromise",
			"Implement memory protection policies (DEP, ASLR, CFG)",
			"Deploy endpoint detection with memory scanning capabilities",
			"Block known injection techniques via security policies",
		}
	case "persistence_mechanism":
		return []string{
			"Remove the persistence mechanism immediately",
			"Investigate how the persistence was established",
			"Monitor common persistence locations (startup, services, cron, registry)",
			"Implement change detection on persistence-related system files",
		}
	case "firmware_tampering":
		return []string{
			"Verify firmware integrity against vendor-provided hashes",
			"Reflash firmware from a known-good source",
			"Implement Secure Boot and firmware integrity monitoring",
			"Investigate the attack vector used for firmware modification",
		}
	case "fileless_attack", "fileless_execution":
		return []string{
			"Investigate the fileless execution chain (PowerShell, WMI, .NET)",
			"Implement script block logging and constrained language mode",
			"Deploy AMSI-aware endpoint protection",
			"Block unnecessary scripting engines via application control policies",
		}
	default:
		return []string{
			"Investigate the runtime event for security implications",
			"Implement endpoint detection and response (EDR)",
			"Review system logs for related suspicious activity",
		}
	}
}

// settledPath drops what Linux adds to the path of a normal program. A package
// upgrade marks the old file "(deleted)" while the program still runs, and a
// container runtime starts from a sealed copy of itself in memory.
func settledPath(path, parent string) string {
	plain, deleted := strings.CutSuffix(path, " (deleted)")
	if !deleted {
		return path
	}
	if plain == "/memfd:runc_cloned:/proc/self/exe" {
		for _, name := range []string{"containerd", "runc", "dockerd", "buildkitd", "crio", "conmon", "podman", "kubelet"} {
			if parent == name || strings.HasPrefix(parent, name+"-") || strings.HasPrefix(parent, name+":") {
				return ""
			}
		}
		return path
	}
	// Only a package manager replaces programs here. Anywhere else, a program that
	// deletes itself after it starts is worth a look.
	if packagedProgram.MatchString(plain) && !strings.Contains(plain, "/../") {
		return plain
	}
	return path
}

var packagedProgram = regexp.MustCompile(`^(/usr(/local)?)?/(s?bin|lib(32|64|x32|exec)?)/|^/snap/|^/nix/store/|^/opt/(google|microsoft)/`)

// PowerShell accepts any short form of -EncodedCommand (-e, -ec, -enc, ...),
// quoted flags, and the dashes that word processors insert.
var encodedPowerShellFlag = regexp.MustCompile(`(?i)\s["']?[-/\x{2013}\x{2014}\x{2015}](e|ec|en|enc|enco|encod|encode|encoded[a-z]*)["']?\s+["']?([a-z0-9+/]{8,}={0,2})`)

var powerShellProgram = regexp.MustCompile(`(?i)(powershell|pwsh)(\.exe)?"?`)

// Everything after -File belongs to the script.
var powerShellFileFlag = regexp.MustCompile(`(?i)\s["']?[-/\x{2013}\x{2014}\x{2015}]f(i|il|ile)?["']?\s`)

// isUTF16Command reports whether text decodes to the UTF-16 that PowerShell
// expects: mostly plain ASCII, or at least one ASCII word among other text.
func isUTF16Command(text string) bool {
	text = strings.TrimRight(text, "=")
	raw, err := base64.RawStdEncoding.DecodeString(text[:len(text)-len(text)%4])
	if err != nil || len(raw) < 4 {
		return false
	}
	zero, run := 0, 0
	for i := 1; i < len(raw); i += 2 {
		if raw[i] != 0 {
			run = 0
			continue
		}
		zero++
		if low := raw[i-1]; low >= ' ' && low <= '~' {
			run++
		} else {
			run = 0
		}
		if run == 4 {
			return true
		}
	}
	return zero*4 >= len(raw)
}

func isEncodedPowerShell(processName, commandLine string) bool {
	name := strings.ToLower(processName + " " + strings.SplitN(commandLine, " ", 2)[0])
	if !strings.Contains(name, "powershell") && !strings.Contains(name, "pwsh") {
		return false
	}
	if at := powerShellProgram.FindStringIndex(commandLine); at != nil {
		commandLine = commandLine[at[1]:]
	}
	for _, at := range powerShellFileFlag.FindAllStringIndex(commandLine, -1) {
		if strings.Count(commandLine[:at[0]], `"`)%2 == 0 { // not inside a quoted value
			commandLine = commandLine[:at[0]]
			break
		}
	}
	for _, m := range encodedPowerShellFlag.FindAllStringSubmatch(commandLine, -1) {
		if isUTF16Command(m[2]) {
			return true
		}
	}
	return false
}
