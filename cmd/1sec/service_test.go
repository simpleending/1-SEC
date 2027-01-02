package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

// fakeComputer answers like systemctl, launchctl and sc.exe, and remembers.
type fakeComputer struct {
	m                         *serviceManager
	out                       *bytes.Buffer
	ran                       []string
	failAt                    string // the command that fails
	made, enabled, on, wedged bool   // the service
	account                   bool
	other                     bool   // another engine answers
	fragment                  string // where systemd found the unit
	audited                   bool   // Windows records program starts
	lines                     string // the value for command lines in them
}

func (c *fakeComputer) exists(path string) bool {
	_, err := os.Lstat(c.m.at(path))
	return err == nil
}

func (c *fakeComputer) run(name string, args ...string) (string, error) {
	line := strings.TrimSpace(strings.TrimSuffix(filepath.Base(strings.ReplaceAll(name, `\`, "/")), ".exe") + " " + strings.Join(args, " "))
	asks := false
	for _, word := range []string{"systemctl --version", "systemctl is-", "systemctl show", "launchctl print", "sc query", "sc qc", "reg query"} {
		asks = asks || strings.HasPrefix(line, word)
	}
	if !asks {
		c.ran = append(c.ran, line)
		if c.failAt != "" && strings.HasPrefix(line, c.failAt) {
			return "refused by the test", errors.New("exit status 1")
		}
	}
	word := func(s string) bool { return strings.HasPrefix(line, s) }
	switch {
	case word("systemctl --version"):
		return "systemd 255 (255.4-1ubuntu8)\n+PAM", nil
	case word("systemctl is-system-running"):
		return "degraded", errors.New("exit status 1")
	case word("systemctl show"):
		unit := c.fragment
		if unit == "" && c.exists(systemdUnit) {
			unit = systemdUnit
		}
		active, pid, enabled := "inactive", 0, "disabled"
		if c.on {
			active, pid = "active", 4711
		}
		if c.enabled {
			enabled = "enabled"
		}
		return fmt.Sprintf("LoadState=x\nActiveState=%s\nMainPID=%d\nUnitFileState=%s\nFragmentPath=%s\n", active, pid, enabled, unit), nil
	case word("systemctl enable"):
		c.enabled = true
		c.on = c.on || slices.Contains(args, "--now")
	case word("systemctl disable"):
		c.enabled = false
		c.on = c.on && !slices.Contains(args, "--now")
	case word("systemctl stop"):
		c.on = false
	case word("useradd"):
		c.account = true
	case word("userdel"):
		c.account = false
	case word("launchctl print"):
		if !c.made {
			return "Could not find service", errors.New("exit status 113")
		}
		return "system/dev.1-sec.engine = {\n\tactive count = 1\n\tstate = running\n\n\tpid = 815\n}", nil
	case word("launchctl bootstrap"):
		c.made, c.on = true, true
	case word("launchctl bootout"):
		c.made, c.on = false, false
		return "Boot-out failed: 36: Operation now in progress", errors.New("exit status 36")
	case word("sc queryex"):
		if !c.made {
			return "[SC] EnumQueryServicesStatus:OpenService FAILED 1060:", errors.New("exit status 1060")
		}
		state := "1  STOPPED"
		if c.on {
			state = "4  RUNNING"
		}
		return "\r\nSERVICE_NAME: 1sec\r\n        TYPE               : 10  WIN32_OWN_PROCESS\r\n        STATE              : " + state + "\r\n        WIN32_EXIT_CODE    : 0  (0x0)\r\n        PID                : 1234\r\n", nil
	case word("auditpol"):
		c.audited = strings.HasSuffix(line, "enable")
	case word("reg query") && strings.HasSuffix(line, auditLines):
		if c.lines == "" {
			return "ERROR: The system was unable to find the specified registry key or value.", errors.New("exit status 1")
		}
		return "\r\nHKEY_LOCAL_MACHINE\\...\\Audit\r\n    " + auditLines + "    REG_DWORD    0x" + c.lines + "\r\n", nil
	case word("reg add") && strings.Contains(line, auditLines):
		c.lines = args[7]
	case word("reg delete") && strings.Contains(line, auditLines):
		c.lines = ""
	case word("sc qc"):
		return "        START_TYPE         : 2   AUTO_START", nil
	case word("sc create"):
		c.made = true
	case word("sc delete"):
		c.made, c.on = false, false
	case word("sc start"):
		c.on = true
	case word("sc stop"):
		c.on = c.wedged
	}
	return "", nil
}

// tree lists every file with its content, to compare the computer before and after.
func (c *fakeComputer) tree(t *testing.T) string {
	t.Helper()
	var b strings.Builder
	err := filepath.WalkDir(c.m.root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		sum := "folder"
		if !d.IsDir() {
			sum, err = fileSum(path)
		}
		fmt.Fprintln(&b, path, sum)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return b.String() + fmt.Sprint(c.made, c.enabled, c.on, c.account, c.audited, c.lines)
}

func newFakeComputer(t *testing.T, goos string) *fakeComputer {
	t.Helper()
	t.Setenv("NO_COLOR", "1")
	c := &fakeComputer{out: &bytes.Buffer{}}
	root := t.TempDir()
	c.m = &serviceManager{
		goos: goos, root: root, self: filepath.Join(t.TempDir(), "1sec"), run: c.run, admin: true,
		trusted: func(string) error { return nil }, protect: func(path string) error { return os.MkdirAll(path, 0o700) },
		open: func(string) error { return nil }, hasAccount: func(string) bool { return c.account }, audited: func() (bool, error) { return c.audited, nil },
		patience: 240 * time.Millisecond, answers: func(string) bool { return c.on || c.other }, in: strings.NewReader(""), out: c.out,
	}
	folders := []string{"usr/local/bin", "etc/systemd/system", "Library/LaunchDaemons", "Library/Application Support", "ProgramData", "Programs"}
	for _, dir := range folders {
		if err := os.MkdirAll(filepath.Join(root, dir), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	c.program(t, "version one")
	switch goos {
	case "linux":
		c.m.system = systemdService{c.m}
	case "darwin":
		c.m.system = launchdService{c.m}
	default:
		c.m.system = windowsService{m: c.m, system: "System32", programs: "Programs", appData: "ProgramData"}
	}
	return c
}

func (c *fakeComputer) program(t *testing.T, content string) {
	t.Helper()
	if err := os.WriteFile(c.m.self, []byte(content), 0o755); err != nil {
		t.Fatal(err)
	}
}

func (c *fakeComputer) do(args ...string) error {
	c.out.Reset()
	c.ran = nil
	return c.m.dispatch(args)
}

func (c *fakeComputer) read(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(c.m.at(path))
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

var serviceSystems = []string{"linux", "darwin", "windows"}

func TestServiceComesAndGoes(t *testing.T) {
	for _, goos := range serviceSystems {
		t.Run(goos, func(t *testing.T) {
			c := newFakeComputer(t, goos)
			p := c.m.system.places()
			before := c.tree(t)
			if err := c.do("install", "--dry-run"); err != nil || c.tree(t) != before || len(c.ran) > 0 {
				t.Fatalf("--dry-run changed something: %v %q", err, c.ran)
			}
			if p.unit != "" && !strings.Contains(c.out.String(), "| ") {
				t.Errorf("--dry-run does not show the files:\n%s", c.out)
			}
			if err := c.do("install"); err == nil || !strings.Contains(err.Error(), "--yes") || c.tree(t) != before {
				t.Fatalf("installed without a yes: %v", err)
			}
			if err := c.do("install", "--yes"); err != nil {
				t.Fatalf("%v\n%s", err, c.out)
			}
			if !c.on || c.read(t, p.program) != "version one" || !strings.Contains(c.out.String(), "blocks nothing") {
				t.Fatalf("not installed:\n%s", c.out)
			}
			if err := c.do("status", "--json"); err != nil {
				t.Fatal(err)
			}
			var report serviceReport
			if err := json.Unmarshal(c.out.Bytes(), &report); err != nil || !report.Installed || !report.Running || !report.Answers || !report.AtStart || report.PID == 0 || report.MadeBy != "1sec" || report.Blocking != "off" {
				t.Fatalf("status: %+v %v", report, err)
			}

			// A newer program replaces the one that install put there, and keeps the settings.
			settings := c.read(t, p.settings) + "# mine\n"
			if err := os.WriteFile(c.m.at(p.settings), []byte(settings), 0o600); err != nil {
				t.Fatal(err)
			}
			c.program(t, "version two")
			if err := c.do("install", "--yes"); err != nil {
				t.Fatalf("update: %v\n%s", err, c.out)
			}
			if c.read(t, p.program) != "version two" || c.read(t, p.settings) != settings || !c.on || c.exists(p.program+".old") {
				t.Fatalf("the update went wrong:\n%s", c.out)
			}
			if err := c.do("stop"); err != nil || c.on {
				t.Fatalf("stop: %v", err)
			}
			if err := c.do("status"); !errors.Is(err, errNotRunning) {
				t.Fatalf("status of a stopped service: %v", err)
			}
			if err := c.do("start"); err != nil || !c.on {
				t.Fatalf("start: %v", err)
			}

			if err := c.do("uninstall", "--yes"); err != nil {
				t.Fatalf("uninstall: %v\n%s", err, c.out)
			}
			if c.on || c.made || c.enabled || c.exists(p.program) || p.unit != "" && c.exists(p.unit) || c.read(t, p.settings) != settings {
				t.Fatalf("uninstall left something or deleted settings:\n%s", c.out)
			}
			if err := c.do("uninstall", "--yes"); err == nil || !strings.Contains(err.Error(), "removed already") {
				t.Fatalf("second uninstall: %v", err)
			}
			if err := c.do("uninstall", "--yes", "--purge"); err != nil {
				t.Fatalf("purge: %v", err)
			}
			if after := c.tree(t); after != before {
				t.Errorf("not as before:\n%s\nwas\n%s", after, before)
			}
			if err := c.do("uninstall", "--yes"); err == nil {
				t.Error("removed a service that is not there")
			}
		})
	}
}

// Whatever fails, nothing stays behind.
func TestServiceInstallTakesEverythingBack(t *testing.T) {
	for _, goos := range serviceSystems {
		c := newFakeComputer(t, goos)
		if err := c.do("install", "--yes"); err != nil {
			t.Fatal(err)
		}
		commands := slices.Clone(c.ran)
		for _, fails := range commands {
			c := newFakeComputer(t, goos)
			before := c.tree(t)
			c.failAt = fails
			if err := c.do("install", "--yes"); err == nil {
				t.Errorf("%s: %q failed and install said nothing", goos, fails)
			}
			if after := c.tree(t); after != before {
				t.Errorf("%s: after %q failed:\n%s\nwas\n%s", goos, fails, after, before)
			}
		}
		// An update that fails leaves the old version running.
		c.program(t, "version two")
		c.failAt = map[string]string{"linux": "systemctl daemon-reload", "windows": "sc privs"}[goos]
		if goos == "darwin" {
			continue // there the last command both registers and starts
		}
		if err := c.do("install", "--yes"); err == nil || !c.on || c.read(t, c.m.system.places().program) != "version one" {
			t.Errorf("%s: a failed update: %v, running %v", goos, err, c.on)
		}
	}
}

func TestServiceKeepsWhatIsNotItsOwn(t *testing.T) {
	write := func(t *testing.T, c *fakeComputer, path, text string) {
		t.Helper()
		if err := os.WriteFile(c.m.at(path), []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for name, test := range map[string]struct {
		before func(*testing.T, *fakeComputer)
		want   string
	}{
		"a unit made by hand":  {func(t *testing.T, c *fakeComputer) { write(t, c, systemdUnit, "[Service]\n") }, "did not write it"},
		"another program":      {func(t *testing.T, c *fakeComputer) { write(t, c, "/usr/local/bin/1sec", "other") }, "another 1sec is at"},
		"the package":          {func(_ *testing.T, c *fakeComputer) { c.fragment = "/usr/lib/systemd/system/1sec.service" }, "package already brought"},
		"an engine in a shell": {func(_ *testing.T, c *fakeComputer) { c.other = true }, "another 1-SEC is running"},
		"no administrator":     {func(_ *testing.T, c *fakeComputer) { c.m.admin = false }, "sudo"},
		"an open folder": {func(_ *testing.T, c *fakeComputer) {
			c.m.trusted = func(string) error { return errors.New("others can change it") }
		}, "others can change it"},
		"a damaged record": {func(t *testing.T, c *fakeComputer) {
			_ = os.MkdirAll(c.m.at("/etc/1sec"), 0o755)
			write(t, c, "/etc/1sec/service.json", "{")
		}, "cannot be used"},
	} {
		c := newFakeComputer(t, "linux")
		test.before(t, c)
		before := c.tree(t)
		if err := c.do("install", "--yes"); err == nil || !strings.Contains(err.Error(), test.want) {
			t.Errorf("%s: %v", name, err)
		}
		if c.tree(t) != before {
			t.Errorf("%s: something was changed", name)
		}
	}

	c := newFakeComputer(t, "linux")
	if err := c.do("install", "--yes"); err != nil {
		t.Fatal(err)
	}
	write(t, c, systemdUnit, "[Service]\n# mine\n")
	c.program(t, "version two")
	if err := c.do("install", "--yes"); err != nil || c.read(t, systemdUnit) != "[Service]\n# mine\n" || !c.exists(systemdUnit+".new") {
		t.Fatalf("a changed unit was overwritten: %v\n%s", err, c.out)
	}
	write(t, c, "/usr/local/bin/1sec", "replaced by somebody")
	if err := c.do("uninstall", "--yes"); err != nil || c.read(t, systemdUnit+".saved") != "[Service]\n# mine\n" || c.read(t, "/usr/local/bin/1sec.saved") != "replaced by somebody" {
		t.Fatalf("changed files were deleted: %v\n%s", err, c.out)
	}

	// An account that was there before stays, even with --purge.
	c = newFakeComputer(t, "linux")
	c.account = true
	if err := c.do("install", "--yes"); err != nil {
		t.Fatal(err)
	}
	if err := c.do("uninstall", "--yes", "--purge"); err != nil || !c.account {
		t.Fatalf("deleted the account of somebody: %v", err)
	}
	// A unit that was made by hand is not removed.
	c = newFakeComputer(t, "linux")
	write(t, c, systemdUnit, "[Service]\n")
	if err := c.do("uninstall", "--yes", "--purge"); err == nil || !c.exists(systemdUnit) {
		t.Fatalf("removed a service made by hand: %v", err)
	}
}

// More rights come only when asked for, stay after an update, and go again.
func TestServiceWithFullRights(t *testing.T) {
	c := newFakeComputer(t, "linux")
	before := c.tree(t)
	do := func(there bool, args ...string) {
		t.Helper()
		if err := c.do(args...); err != nil {
			t.Fatalf("%q: %v\n%s", args, err, c.out)
		}
		if c.exists(systemdFull) != there {
			t.Fatalf("%q: the file is there: %v\n%s", args, !there, c.out)
		}
	}
	do(false, "install", "--yes")
	if !strings.Contains(c.out.String(), "service install --full") {
		t.Errorf("the small service does not say what it cannot see:\n%s", c.out)
	}
	do(false, "install", "--full", "--dry-run")
	if text := c.out.String(); !strings.Contains(text, "CAP_KILL") || !strings.Contains(text, "runs as root") {
		t.Errorf("what --full means is not shown:\n%s", text)
	}
	do(true, "install", "--full", "--yes")
	if err := os.Remove(c.m.at(systemdFull)); err != nil {
		t.Fatal(err)
	}
	do(false, "install", "--yes") // deleted by hand: the service stays small
	do(true, "install", "--full", "--yes")
	c.program(t, "version two")
	do(true, "install", "--yes")
	do(true, "status")
	if !strings.Contains(c.out.String(), "the whole computer") {
		t.Errorf("status: %s", c.out)
	}
	do(false, "install", "--full=false", "--yes")
	c.failAt = "systemctl daemon-reload"
	if err := c.do("install", "--full", "--yes"); err == nil || c.exists(systemdFull) || !c.on {
		t.Errorf("a failed change left something: %v", err)
	}
	c.failAt = ""
	do(true, "install", "--full", "--yes")
	do(false, "uninstall", "--yes", "--purge")
	if after := c.tree(t); after != before {
		t.Errorf("not as before:\n%s\nwas\n%s", after, before)
	}

	// What a person wrote there stays, and is no obstacle for an update.
	do(false, "install", "--yes")
	if err := os.MkdirAll(filepath.Dir(c.m.at(systemdFull)), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(c.m.at(systemdFull), []byte("[Service]\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	do(true, "install", "--yes")
	for _, choice := range []string{"--full", "--full=false"} {
		if err := c.do("install", choice, "--yes"); err == nil || c.read(t, systemdFull) != "[Service]\n" {
			t.Errorf("%s changed the file of a person: %v", choice, err)
		}
	}
	do(true, "uninstall", "--yes")

	// A package brings its own service; only the rights change.
	c = newFakeComputer(t, "linux")
	c.fragment, c.on = "/usr/lib/systemd/system/1sec.service", true
	if err := os.MkdirAll(c.m.at("/etc/1sec"), 0o755); err != nil {
		t.Fatal(err)
	}
	do(true, "install", "--full", "--yes")
	if c.exists(systemdUnit) || c.exists("/usr/local/bin/1sec") || !slices.Contains(c.ran, "systemctl restart 1sec.service") {
		t.Errorf("more than the rights was changed: %q", c.ran)
	}
	do(false, "install", "--full=false", "--yes")
	c.failAt, c.ran = "systemctl restart", nil
	if err := c.do("install", "--full", "--yes"); err == nil || c.exists(systemdFull) || !slices.Equal(c.ran[max(0, len(c.ran)-2):], []string{"systemctl daemon-reload", "systemctl restart 1sec.service"}) {
		t.Errorf("a failed restart was not taken back: %v %q", err, c.ran)
	}
	c.failAt = ""
	if c.exists(c.m.system.places().record) {
		t.Error("the record of a package's service was left")
	}
	if err := newFakeComputer(t, "darwin").do("install", "--full", "--yes"); err == nil {
		t.Error("--full was accepted on macOS")
	}
}

// Windows records program starts only when asked to, and does what it did before after that.
func TestServiceLetsWindowsRecordPrograms(t *testing.T) {
	for _, before := range []struct {
		audited bool
		lines   string
	}{{false, ""}, {false, "0"}, {true, ""}, {true, "1"}} {
		c := newFakeComputer(t, "windows")
		c.audited, c.lines = before.audited, before.lines
		first := c.tree(t)
		do := func(on bool, args ...string) {
			t.Helper()
			if err := c.do(args...); err != nil {
				t.Fatalf("%+v %q: %v\n%s", before, args, err, c.out)
			}
			now := before
			if on {
				now.audited, now.lines = true, "1"
			}
			if c.audited != now.audited || c.lines != now.lines {
				t.Fatalf("%+v %q: recorded %v, command lines %q\n%s", before, args, c.audited, c.lines, c.out)
			}
		}
		do(false, "install", "--yes")
		do(false, "install", "--full", "--dry-run")
		if !strings.Contains(c.out.String(), "some programs are given a password") {
			t.Errorf("the price is not shown:\n%s", c.out)
		}
		do(true, "install", "--full", "--yes")
		c.program(t, "version two")
		do(true, "install", "--yes")
		do(false, "install", "--full=false", "--yes")
		c.failAt = "sc start"
		if err := c.do("install", "--full", "--yes"); err == nil || c.audited != before.audited || c.lines != before.lines {
			t.Errorf("%+v: a failed start left %v %q: %v", before, c.audited, c.lines, err)
		}
		c.failAt = ""
		do(true, "install", "--full", "--yes")
		do(false, "uninstall", "--yes", "--purge")
		if after := c.tree(t); after != first {
			t.Errorf("not as before:\n%s\nwas\n%s", after, first)
		}
	}
}

func TestServiceAsksAPerson(t *testing.T) {
	for answer, want := range map[string]bool{"yes\n": true, " YES \n": true, "y\n": false, "\n": false, "": false, "no\n": false} {
		c := newFakeComputer(t, "linux")
		c.m.terminal, c.m.in = true, strings.NewReader(answer)
		if err := c.do("install"); (err == nil) != want || c.on != want {
			t.Errorf("%q: %v, running %v", answer, err, c.on)
		}
	}
	c := newFakeComputer(t, "linux")
	for _, args := range [][]string{nil, {"reinstall"}, {"install", "--force"}, {"install", "now"}, {"status", "--yes"}} {
		if err := c.do(args...); err == nil {
			t.Errorf("%q was accepted", args)
		}
	}
	c.m.run = func(string, ...string) (string, error) { return "", errors.New("the program systemctl is missing") }
	if err := c.do("install", "--yes"); err == nil || !strings.Contains(err.Error(), "OpenRC") {
		t.Errorf("without systemd: %v", err)
	}
}

func TestServiceThatDoesNotStop(t *testing.T) {
	c := newFakeComputer(t, "windows")
	if err := c.do("install", "--yes"); err != nil {
		t.Fatal(err)
	}
	c.wedged = true
	if err := c.do("stop"); err == nil {
		t.Error("said that it stopped")
	}
	c.wedged = false
	c.m.answers = func(string) bool { return false }
	_ = c.do("stop")
	if err := c.do("start"); err == nil || !strings.Contains(err.Error(), "does not answer") {
		t.Errorf("an engine that does not answer: %v", err)
	}
}

// The first settings are valid on their own system, never block, and open
// nothing to the network.
func TestFirstServiceSettings(t *testing.T) {
	for _, goos := range serviceSystems {
		c := newFakeComputer(t, goos)
		path := filepath.Join(t.TempDir(), "config.yaml")
		if err := os.WriteFile(path, []byte(c.m.firstSettings()), 0o600); err != nil {
			t.Fatal(err)
		}
		cfg, err := core.LoadConfigWithOptions(path, core.LoadConfigOptions{RequireFile: true})
		if err != nil {
			t.Fatalf("%s: %v", goos, err)
		}
		if !cfg.Enforcement.GetDryRun() || !cfg.ServerHostIsLoopback() || cfg.Syslog.Enabled || cfg.Cloud.Enabled {
			t.Errorf("%s: the settings block or open something", goos)
		}
		want := map[string]string{"linux": "journald", "windows": "windows_signins", "darwin": ""}[goos]
		got := ""
		for _, source := range cfg.Collectors.Sources {
			got += source.Type
		}
		if got != want || !strings.HasPrefix(cfg.Bus.DataDir, filepath.ToSlash(c.m.system.places().data)) || cfg.GetModuleSettings("runtime_watcher")["process_monitor"] != true {
			t.Errorf("%s: sources %q, data in %s", goos, got, cfg.Bus.DataDir)
		}
		if goos == runtime.GOOS {
			if _, problems := validateCLIConfig(cfg); len(problems) > 0 {
				t.Errorf("%s: %q", goos, problems)
			}
		}
	}
}

func TestServiceDescriptions(t *testing.T) {
	unit := systemdService{}.description()
	for _, line := range []string{"User=onesec", "Restart=on-failure", "CapabilityBoundingSet=", "NoNewPrivileges=yes", "ProtectSystem=strict", "StateDirectoryMode=0700", "UMask=0077",
		"ExecStart=/usr/local/bin/1sec up --config /etc/1sec/config.yaml --quiet --no-color"} {
		if !strings.Contains(unit, "\n"+line+"\n") {
			t.Errorf("the unit has no line %q", line)
		}
	}
	if strings.Contains(unit, "\r") {
		t.Error("the unit has Windows line ends")
	}
	w := windowsService{system: `C:\Windows\System32`, programs: `C:\Program Files`, appData: `C:\ProgramData`}
	if line := w.line(); !strings.HasPrefix(line, `"`) || strings.Count(line, `"`) != 6 {
		t.Errorf("a folder name with a space would be cut: %s", line)
	}
}

func TestCappedLogAndProblemLines(t *testing.T) {
	path := filepath.Join(t.TempDir(), "1sec.log")
	log, err := openCapped(path, 1000)
	if err != nil {
		t.Fatal(err)
	}
	for i := range 200 {
		log.line(fmt.Sprintf("line %03d of the engine", i))
	}
	_ = log.file.Close()
	now, _ := os.ReadFile(path)
	old, _ := os.ReadFile(path + ".1")
	if len(now) == 0 || len(now) > 1000 || len(old) == 0 || len(old) > 1000 || !bytes.Contains(now, []byte("line 199")) {
		t.Errorf("sizes %d and %d", len(now), len(old))
	}

	// A new name is impossible while a folder has that name, as with a reader on Windows.
	blocked := filepath.Join(t.TempDir(), "1sec.log")
	if err := os.MkdirAll(filepath.Join(blocked+".1", "x"), 0o700); err != nil {
		t.Fatal(err)
	}
	if log, err = openCapped(blocked, 1000); err != nil {
		t.Fatal(err)
	}
	largest := int64(0)
	for i := range 200 {
		log.line(fmt.Sprintf("line %03d of the engine", i))
		if info, err := os.Stat(blocked); err == nil {
			largest = max(largest, info.Size())
		}
	}
	_ = log.file.Close()
	if now, _ = os.ReadFile(blocked); largest < 1900 || largest > 2100 || !bytes.Contains(now, []byte("line 199")) {
		t.Errorf("a file that cannot be moved grew to %d", largest)
	}
	for line, want := range map[string]string{
		`2027-01-01T00:00:00Z ERR failed to re-enable user error="exit 1" username=anna`: "2027-01-01T00:00:00Z ERR failed to re-enable user",
		`{"level":"error","username":"anna","message":"failed to re-enable user"}`:       " ERR failed to re-enable user",
		"error: config: modules.x=1 is unknown":                                          "error: config: modules.x=1 is unknown",
	} {
		if text, _, ok := (&problemLines{}).pick(line, time.Now()); !ok || text != want {
			t.Errorf("%q becomes %q", line, text)
		}
	}

	p, start := &problemLines{}, time.Now()
	for line, want := range map[string]string{
		"2027-01-01T00:00:00Z INF engine started":                            "",
		"2027-01-01T00:00:00Z WRN SECURITY ALERT title=x":                    "",
		"2027-01-01T00:00:00Z WRN the disk is nearly full":                   "warning",
		`{"level":"error","message":"no disk"}`:                              "error",
		"error: creating engine: listening for API requests: address in use": "error",
		"": "",
	} {
		_, serious, ok := p.pick(line, start)
		if got := map[bool]string{true: map[bool]string{true: "error", false: "warning"}[serious]}[ok]; got != want {
			t.Errorf("%q is %q, want %q", line, got, want)
		}
	}
	sent := 0
	for range 100 {
		if _, _, ok := p.pick("x ERR again", start); ok {
			sent++
		}
	}
	text, _, ok := p.pick("x ERR later", start.Add(time.Minute))
	if sent != problemsPerMinute-3 || !ok || !strings.Contains(text, "more in the minutes before") {
		t.Errorf("%d sent, then %q", sent, text)
	}
}

func TestCaptureOutput(t *testing.T) {
	out, errOut := os.Stdout, os.Stderr
	defer func() { os.Stdout, os.Stderr = out, errOut }()
	var lines []string
	finish, err := captureOutput(func(line string) { lines = append(lines, line) })
	if err != nil {
		t.Fatal(err)
	}
	fmt.Println("one")
	fmt.Fprintln(os.Stderr, strings.Repeat("x", 300<<10)) // longer than every buffer
	fmt.Print("the end")
	finish()
	finish()
	if len(lines) != 3 || lines[0] != "one" || len(lines[1]) > 64<<10 || lines[2] != "the end" {
		t.Errorf("%d lines", len(lines))
	}
}

func TestServiceFoundByTheReview(t *testing.T) {
	// A Windows service with our name that a person made.
	c := newFakeComputer(t, "windows")
	c.made, c.on = true, true
	before := c.tree(t)
	if err := c.do("install", "--yes"); err == nil || !strings.Contains(err.Error(), "did not make it") || c.tree(t) != before {
		t.Errorf("install: %v\n%s", err, c.out)
	}
	if err := c.do("uninstall", "--yes"); err == nil || !c.made {
		t.Errorf("uninstall: %v, still there %v", err, c.made)
	}
	// A new version that starts but never answers: the old one must still be there.
	for _, goos := range serviceSystems {
		c := newFakeComputer(t, goos)
		if err := c.do("install", "--yes"); err != nil {
			t.Fatal(err)
		}
		c.program(t, "version two")
		c.m.answers = func(string) bool { return false }
		old := c.m.system.places().program + ".old"
		if err := c.do("install", "--yes"); err == nil || !strings.Contains(err.Error(), ".old") || !c.exists(old) {
			t.Errorf("%s: %v, kept %v", goos, err, c.exists(old))
		}
	}
}
