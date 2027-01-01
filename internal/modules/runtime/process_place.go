package runtime

import (
	"fmt"
	"os/user"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

const sharedMemory = "/dev/shm/"

var (
	inlineProgram = regexp.MustCompile(`^\S+\s+(-[a-zA-Z]+\s+)*-[a-zA-Z]*[cemrpn]\s`) // the text after it is a program or a module, not a file
	shellProgram  = regexp.MustCompile(`^(ba|da|z|k|a|c|tc)?sh$|^fish$`)
	// The script that an interpreter was started with.
	startedScript = regexp.MustCompile(`^\S*?((ba|da|z|k|a)?sh|python[\d.]*|perl|ruby|php|node)\s+(-[a-zA-Z]+\s+)*(\S+)`)
	loadsModule   = regexp.MustCompile(`^(\S*/)?(insmod|modprobe|kmod\s+(insert|load))\s+(-\S+\s+)*[^-\s]`)
	// Database servers hand each finished journal file to a backup command.
	databaseArchive = regexp.MustCompile(`(?i)\b(pgbackrest|wal-[eg]|barman\S*|pg_wal|pg_xlog|pg_rewind|archive_status|walarchive|wal_archive)\b`)
	serviceAccounts = names(`bin daemon games lp mail nobody sshd sync uucp www-data apache nginx postgres mysql redis`)
)

// appShell is a shell that an application server started. Node and Java programs
// do so all day; what the shell runs is judged by every other rule.
func appShell(name, parent string) bool {
	return slices.Contains([]string{"node", "java"}, programName(parent)) && shellProgram.MatchString(programName(name))
}

func archivesDatabase(parent, commandLine string) bool {
	return programName(parent) == "postgres" && databaseArchive.MatchString(commandLine)
}

// checkPlace judges where a program runs: from shared memory, inside a
// container, or under an account that only services use.
func (w *Watcher) checkPlace(event *core.SecurityEvent, name, commandLine string, shown func() string) {
	path, folder := getStringDetail(event, "executable_path"), getStringDetail(event, "working_folder")
	script := ""
	if m := startedScript.FindStringSubmatch(commandLine); m != nil {
		script = m[4]
	}
	if strings.HasPrefix(path, sharedMemory) || strings.HasPrefix(script, sharedMemory) || folder != "" && (strings.HasPrefix(script, "./") || script != "" && !strings.HasPrefix(script, "/") && !strings.HasPrefix(script, "-") && !inlineProgram.MatchString(commandLine)) {
		w.raiseAlert(event, core.SeverityHigh, "Program Started From Shared Memory",
			fmt.Sprintf("%s runs a file from /dev/shm: %s (parent: %s). Files there disappear at a restart, and programs do not belong there. MITRE ATT&CK T1059, T1036.",
				name, truncate(shown(), 200), getStringDetail(event, "parent_process")), "suspicious_process")
	}
	if event.Source != processMonitorSource {
		return
	}
	shell := shellProgram.MatchString(programName(name))
	if parent := getStringDetail(event, "parent_process"); event.Details["network_streams"] == true && (shell || scriptProgram.MatchString(name)) && !remoteStarters[parent] {
		pid, _ := strconv.ParseUint(getStringDetail(event, "process_id"), 10, 32)
		started, _ := time.Parse(time.RFC3339Nano, getStringDetail(event, "process_start_time"))
		if w.firstIn(streamsKey(uint32(pid), started)) {
			f := remoteShell(name)
			w.raiseAlert(event, f.severity, f.title, fmt.Sprintf("%s has its input and output tied to a network connection: %s (parent: %s). %s", name, truncate(shown(), 200), parent, f.why), f.kind)
		}
	}
	if box := getStringDetail(event, "container_mount_id"); box != "" {
		if event.Details["not_in_container_image"] == true && w.firstIn(box) {
			w.raiseAlert(event, core.SeverityMedium, "Container Runs A Program That Is Not In Its Image",
				fmt.Sprintf("%s (%s) was added after the container started: %s. Development and build containers do this. A finished service should not. MITRE ATT&CK T1204.003, T1610.",
					name, truncate(path, 200), truncate(shown(), 200)), "container_new_program")
		}
		if loadsModule.MatchString(commandLine) {
			w.raiseAlert(event, core.SeverityHigh, "Container Loads Code Into The Kernel",
				fmt.Sprintf("%s was started in a container. A kernel module controls the whole host. MITRE ATT&CK T1611, T1547.006.", truncate(shown(), 200)), "container_host_access")
		}
		if programName(name) == "debugfs" {
			w.raiseAlert(event, core.SeverityMedium, "Container Opens A Disk Directly",
				fmt.Sprintf("%s was started in a container. It can reach the host's files past every permission. MITRE ATT&CK T1611.", truncate(shown(), 200)), "container_host_access")
		}
		if shell && event.Details["terminal"] == true && strings.HasPrefix(getStringDetail(event, "parent_process"), "containerd-shim") {
			w.raiseAlert(event, core.SeverityLow, "Somebody Opened A Shell In A Container",
				fmt.Sprintf("%s was started from outside with a terminal. Administrators do this to look for faults. MITRE ATT&CK T1609.", truncate(shown(), 200)), "container_shell")
		}
		return
	}
	if parent := programName(getStringDetail(event, "parent_process")); shell && slices.Contains([]string{"su", "sudo", "runuser", "login", "sshd", "sshd-session"}, parent) {
		if account, err := user.LookupId(getStringDetail(event, "process_uid")); err == nil && serviceAccounts[account.Username] {
			w.raiseAlert(event, core.SeverityLow, "Shell For An Account That Only Services Use",
				fmt.Sprintf("%s was started as %s by %s. Database administrators do this. MITRE ATT&CK T1078.003.", truncate(shown(), 200), account.Username, parent), "service_account_shell")
		}
	}
}

// firstIn is true once an hour for each container.
func (w *Watcher) firstIn(container string) bool {
	if w.reported == nil {
		return true
	}
	now, key := time.Now(), "container\x00"+container
	last, seen := w.reported.Get(key)
	if seen && now.Sub(last.at) < time.Hour {
		return false
	}
	w.reported.Add(key, reportedFile{at: now})
	return true
}

// reportAttach is called when a program took control of another one.
func (w *Watcher) reportAttach(tracer, target program) {
	name := cleanProcessText(tracer.entry.name, maxProcessNameBytes)
	if slices.Contains([]string{"wineserver", "crashpad_handle", "chrome_crashpad", "apport", "criu", "runsc", "runsc-sandbox"}, name) {
		return
	}
	// Linux gives the parent 0 for a program that is just going away.
	if (target.entry.ppid == tracer.entry.pid || target.entry.ppid == 0) && (tracer.detail.path != "" && target.detail.path == tracer.detail.path ||
		(target.detail.path == "" || tracer.detail.path == "") && target.entry.name == tracer.entry.name) {
		return // strace tries out on a copy of itself what the kernel can do; the copy can be gone already
	}
	to := cleanProcessText(target.entry.name, maxProcessNameBytes)
	if to == "" {
		if (name == "strace" || name == "ltrace" || name == "gdb") && (tracer.detail.path == "" || packagedProgram.MatchString(tracer.detail.path)) {
			return // such a copy, gone without leaving its name
		}
		to = "a program that ended at once"
	}
	if ok, _ := w.attachAlerts.take(time.Now(), tracer.detail.uid, 1, maxAccountAlerts); !ok {
		return
	}
	event := core.NewSecurityEvent(ModuleName, "process_attach", core.SeverityMedium, name+" took control of "+to)
	event.Source, event.ObservationOnly = processMonitorSource, true
	event.Details["process_name"], event.Details["target_process"] = name, to
	event.Details["process_uid"], event.Details["parent_process"] = tracer.detail.uid, cleanProcessText(tracer.parent, maxProcessNameBytes)
	event.Details["monitor_source"] = "process_attach"
	w.raiseAlert(event, core.SeverityMedium, "Program Took Control Of Another One",
		fmt.Sprintf("%s attached to %s and can read and change its memory. Command: %s. Debuggers do this. MITRE ATT&CK T1055.008.",
			name, to, truncate(shownCommandLine(event, tracer.detail.commandLine), 200)), "process_attach")
}
