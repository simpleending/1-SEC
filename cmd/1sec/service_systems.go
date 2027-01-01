package main

import (
	"fmt"
	"html"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/1sec-project/1sec/packaging"
)

// --- Linux: systemd ---------------------------------------------------------

const (
	systemdName = "1sec.service"
	systemdUnit = "/etc/systemd/system/1sec.service"
	systemdFull = systemdUnit + ".d/30-full.conf"
)

type systemdService struct{ m *serviceManager }

func (s systemdService) places() servicePlaces {
	return servicePlaces{
		name: systemdName, program: "/usr/local/bin/1sec", unit: systemdUnit, full: systemdFull,
		settings: "/etc/1sec/config.yaml", record: "/etc/1sec/service.json", data: "/var/lib/1sec",
		log: "journalctl -u 1sec", account: "onesec",
		folders: []serviceFolder{{"/etc/1sec", false}},
		purge:   []string{"/etc/1sec", "/var/lib/1sec", systemdUnit + ".d"},
	}
}

func (s systemdService) description() string {
	return strings.ReplaceAll(packaging.SystemdUnit, "\r", "")
}

var systemdVersion = regexp.MustCompile(`^systemd (\d+)`)

func (s systemdService) problem() error {
	out, err := s.m.run("systemctl", "--version")
	found := systemdVersion.FindStringSubmatch(out)
	if err != nil || found == nil {
		return fmt.Errorf("this Linux is not run by systemd, and 1-SEC has no service for OpenRC, runit or others yet. Let your init system start: 1sec up --config FILE --quiet")
	}
	if number, _ := strconv.Atoi(found[1]); number < 240 {
		return fmt.Errorf("the service needs systemd 240 or later; this computer has %d", number)
	}
	if out, _ := s.m.run("systemctl", "is-system-running"); strings.Contains(out, "offline") {
		return fmt.Errorf("systemd is installed but does not run this computer, as in many containers")
	}
	return nil
}

func (s systemdService) state() serviceState {
	out, _ := s.m.run("systemctl", "show", "-p", "LoadState,ActiveState,MainPID,UnitFileState,FragmentPath", systemdName)
	is := map[string]string{}
	for _, line := range strings.Split(out, "\n") {
		key, value, _ := strings.Cut(strings.TrimSpace(line), "=")
		is[key] = value
	}
	now := serviceState{Installed: is["FragmentPath"] != "", Running: is["ActiveState"] == "active" || is["ActiveState"] == "activating", AtStart: is["UnitFileState"] == "enabled"}
	now.PID, _ = strconv.Atoi(is["MainPID"])
	if strings.HasPrefix(is["FragmentPath"], "/usr/lib/") || strings.HasPrefix(is["FragmentPath"], "/lib/") {
		now.MadeBy = "package"
	}
	return now
}

func (s systemdService) prepare() []serviceStep {
	if s.m.hasAccount("onesec") {
		return nil
	}
	step := s.m.command("Create an account without a login", "useradd", "--system", "--user-group", "--no-create-home", "--home-dir", "/var/lib/1sec", "--shell", "/usr/sbin/nologin", "onesec")
	do, made := step.do, false
	step.do = func() error { err := do(); made = err == nil; return err }
	step.undo = func() {
		if made {
			_, _ = s.m.run("userdel", "onesec")
		}
	}
	return []serviceStep{step}
}

func (s systemdService) register() []serviceStep {
	reload := s.m.command("Tell systemd", "systemctl", "daemon-reload")
	enable := s.m.command("Start it with the computer", "systemctl", "enable", systemdName)
	enable.undo = func() { _, _ = s.m.run("systemctl", "disable", "--now", systemdName) }
	return []serviceStep{reload, enable}
}

func (s systemdService) start() []serviceStep {
	return []serviceStep{s.m.command("Start it, now and with the computer", "systemctl", "enable", "--now", systemdName)}
}

func (s systemdService) stop() []serviceStep {
	return []serviceStep{s.m.command("Stop it", "systemctl", "stop", systemdName)}
}

func (s systemdService) unregister() []serviceStep {
	return []serviceStep{s.m.command("Do not start it with the computer", "systemctl", "disable", systemdName)}
}

func (s systemdService) forget() []serviceStep {
	if !s.m.hasAccount("onesec") {
		return nil
	}
	return []serviceStep{s.m.command("Delete its account", "userdel", "onesec")}
}

// --- macOS: launchd ---------------------------------------------------------

const (
	launchdLabel  = "dev.1-sec.engine"
	launchdPlist  = "/Library/LaunchDaemons/" + launchdLabel + ".plist"
	launchdFolder = "/Library/Application Support/1-SEC"
)

type launchdService struct{ m *serviceManager }

func (s launchdService) places() servicePlaces {
	return servicePlaces{
		name: launchdLabel, program: launchdFolder + "/bin/1sec", unit: launchdPlist,
		settings: launchdFolder + "/config.yaml", record: launchdFolder + "/service.json", data: launchdFolder + "/data",
		log:     launchdFolder + "/1sec.log",
		folders: []serviceFolder{{launchdFolder, true}, {launchdFolder + "/bin", true}},
		purge:   []string{launchdFolder},
	}
}

func (s launchdService) problem() error { return nil }

// description is the file that launchd reads. launchd keeps no log of its own,
// so the engine writes one that cannot grow without end.
func (s launchdService) description() string {
	p := s.places()
	arguments := ""
	for _, word := range []string{p.program, "up", "--config", p.settings, "--log-file", p.log, "--quiet", "--no-color"} {
		arguments += "\t\t<string>" + html.EscapeString(word) + "</string>\n"
	}
	return `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>` + launchdLabel + `</string>
	<key>ProgramArguments</key>
	<array>
` + arguments + `	</array>
	<key>EnvironmentVariables</key>
	<dict>
		<key>HOME</key>
		<string>/var/root</string>
		<key>ONESEC_SERVICE</key>
		<string>1</string>
	</dict>
	<key>WorkingDirectory</key>
	<string>` + launchdFolder + `</string>
	<key>RunAtLoad</key>
	<true/>
	<key>KeepAlive</key>
	<dict>
		<key>SuccessfulExit</key>
		<false/>
	</dict>
	<key>ThrottleInterval</key>
	<integer>10</integer>
	<key>ExitTimeOut</key>
	<integer>60</integer>
	<key>Umask</key>
	<integer>63</integer>
	<key>StandardOutPath</key>
	<string>/dev/null</string>
	<key>StandardErrorPath</key>
	<string>/dev/null</string>
</dict>
</plist>
`
}

var launchdPID = regexp.MustCompile(`(?m)^\s*pid = (\d+)`)

func (s launchdService) state() serviceState {
	sum, _ := fileSum(s.m.at(launchdPlist))
	out, err := s.m.run("launchctl", "print", "system/"+launchdLabel)
	now := serviceState{Installed: sum != "" || err == nil, AtStart: sum != ""}
	if pid := launchdPID.FindStringSubmatch(out); err == nil && pid != nil {
		now.PID, _ = strconv.Atoi(pid[1])
	}
	now.Running = now.PID > 0
	return now
}

func (s launchdService) prepare() []serviceStep  { return nil }
func (s launchdService) register() []serviceStep { return nil } // the file is enough

// loaded is true while launchd knows the service, also between two starts.
func (s launchdService) loaded() bool {
	_, err := s.m.run("launchctl", "print", "system/"+launchdLabel)
	return err == nil
}

func (s launchdService) leave() error {
	if !s.loaded() {
		return nil
	}
	out, err := s.m.run("launchctl", "bootout", "system/"+launchdLabel)
	// launchctl can report "in progress" although it goes well, so look.
	if !s.m.waitFor(func() bool { return !s.loaded() }) {
		return fmt.Errorf("launchd still has the service: %v %s", err, shortLine(out, 300))
	}
	return nil
}

func (s launchdService) start() []serviceStep {
	return []serviceStep{{
		text: "Start it, now and with the computer: launchctl bootstrap system " + launchdPlist,
		do: func() error {
			if err := s.leave(); err != nil { // it may wait after "1sec stop"
				return err
			}
			if out, err := s.m.run("launchctl", "bootstrap", "system", launchdPlist); err != nil {
				return fmt.Errorf("launchctl bootstrap: %w: %s", err, shortLine(out, 300))
			}
			return nil
		},
		undo: func() { _ = s.leave() },
	}}
}

func (s launchdService) stop() []serviceStep {
	return []serviceStep{{text: "Stop it: launchctl bootout system/" + launchdLabel, do: s.leave}}
}

func (s launchdService) unregister() []serviceStep { return s.stop() }
func (s launchdService) forget() []serviceStep     { return nil }

// --- Windows: the service control manager -----------------------------------

const (
	windowsServiceName = "1sec"
	windowsEventSource = "1-SEC"
	eventSourceKey     = `HKLM\SYSTEM\CurrentControlSet\Services\EventLog\Application\` + windowsEventSource
)

type windowsService struct {
	m                         *serviceManager
	system, programs, appData string // System32, Program Files and ProgramData
}

func (s windowsService) places() servicePlaces {
	home := filepath.Join(s.appData, "1-SEC")
	return servicePlaces{
		name: windowsServiceName, program: filepath.Join(s.programs, "1-SEC", "1sec.exe"),
		settings: filepath.Join(home, "config.yaml"), record: filepath.Join(home, "service.json"), data: filepath.Join(home, "data"),
		log:     filepath.Join(home, "1sec.log") + ", problems also in the Event Viewer under Application, source " + windowsEventSource,
		folders: []serviceFolder{{home, true}, {filepath.Join(s.programs, "1-SEC"), false}},
		purge:   []string{home},
	}
}

func (s windowsService) problem() error      { return nil }
func (s windowsService) description() string { return "" }

// line is what Windows starts. Quotes keep a folder name with a space together.
func (s windowsService) line() string {
	p := s.places()
	return fmt.Sprintf(`"%s" up --config "%s" --log-file "%s" --quiet --no-color`, p.program, p.settings, filepath.Join(s.appData, "1-SEC", "1sec.log"))
}

func (s windowsService) sc(text string, args ...string) serviceStep {
	return s.m.command(text, filepath.Join(s.system, "sc.exe"), args...)
}

var (
	// The words are the same in every language of Windows, the labels are not.
	windowsState = regexp.MustCompile(`:\s+\d+\s+(STOPPED|START_PENDING|STOP_PENDING|RUNNING|CONTINUE_PENDING|PAUSE_PENDING|PAUSED)\b`)
	windowsPID   = regexp.MustCompile(`(?m)^\s*PID\s*:\s*(\d+)`)
)

func (s windowsService) query() (state string, pid int) {
	out, err := s.m.run(filepath.Join(s.system, "sc.exe"), "queryex", windowsServiceName)
	found := windowsState.FindStringSubmatch(out)
	if err != nil || found == nil {
		return "", 0
	}
	if number := windowsPID.FindStringSubmatch(out); number != nil {
		pid, _ = strconv.Atoi(number[1])
	}
	return found[1], pid
}

func (s windowsService) state() serviceState {
	state, pid := s.query()
	now := serviceState{Installed: state != "", Running: state != "" && state != "STOPPED", PID: pid}
	if now.Installed {
		out, _ := s.m.run(filepath.Join(s.system, "sc.exe"), "qc", windowsServiceName)
		now.AtStart = strings.Contains(out, "AUTO_START")
	}
	return now
}

func (s windowsService) prepare() []serviceStep { return nil }

// Of all the rights of the system account, the engine keeps those that reading
// the Security log, looking at programs and answering requests need.
const windowsRights = "SeChangeNotifyPrivilege/SeCreateGlobalPrivilege/SeDebugPrivilege/SeImpersonatePrivilege/SeSecurityPrivilege"

func (s windowsService) register() []serviceStep {
	settings := []string{windowsServiceName, "binPath=", s.line(), "start=", "auto", "obj=", "LocalSystem", "DisplayName=", "1-SEC"}
	first := s.sc("Create the service", append([]string{"create"}, settings...)...)
	reg := filepath.Join(s.system, "reg.exe")
	source := s.m.command("Name it in the event log", reg, "add", eventSourceKey, "/v", "EventMessageFile", "/t", "REG_EXPAND_SZ", "/d", `%SystemRoot%\System32\EventCreate.exe`, "/f")
	if state, _ := s.query(); state != "" {
		first = s.sc("Update the service", append([]string{"config"}, settings...)...)
	} else { // a failed update keeps both
		first.undo = func() { _, _ = s.m.run(filepath.Join(s.system, "sc.exe"), "delete", windowsServiceName) }
		source.undo = func() { _, _ = s.m.run(reg, "delete", eventSourceKey, "/f") }
	}
	return []serviceStep{
		first,
		s.sc("Describe it", "description", windowsServiceName, "Watches this computer for attacks and warns. https://1-sec.dev"),
		s.sc("Start it again after a crash", "failure", windowsServiceName, "reset=", "86400", "actions=", "restart/5000/restart/10000/restart/60000"),
		s.sc("Count an error exit as a crash", "failureflag", windowsServiceName, "1"),
		s.sc("Keep only the rights it needs", "privs", windowsServiceName, windowsRights),
		source,
		s.m.command("Allow all kinds of events there", reg, "add", eventSourceKey, "/v", "TypesSupported", "/t", "REG_DWORD", "/d", "7", "/f"),
	}
}

func (s windowsService) start() []serviceStep {
	return []serviceStep{s.sc("Start it", "start", windowsServiceName)}
}

func (s windowsService) stop() []serviceStep {
	sc := filepath.Join(s.system, "sc.exe")
	return []serviceStep{{text: "Stop it: " + commandLine(sc, []string{"stop", windowsServiceName}), do: func() error {
		var out string
		var err error
		if !s.m.waitFor(func() bool { // it does not listen while it starts
			state, _ := s.query()
			if state == "RUNNING" {
				out, err = s.m.run(sc, "stop", windowsServiceName)
			}
			return state == "STOPPED" || state == ""
		}) {
			return fmt.Errorf("the service does not stop: %v %s", err, shortLine(out, 300))
		}
		return nil
	}}}
}

func (s windowsService) unregister() []serviceStep {
	return []serviceStep{
		s.sc("Delete the service", "delete", windowsServiceName),
		s.m.command("Delete its name in the event log", filepath.Join(s.system, "reg.exe"), "delete", eventSourceKey, "/f"),
	}
}

func (s windowsService) forget() []serviceStep { return nil }
