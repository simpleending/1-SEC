package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/user"
	"runtime"
	"time"

	"github.com/1sec-project/1sec/internal/collect"
)

// errNotRunning is an answer of "1sec service status", not a failure.
var errNotRunning = errors.New("the service does not run")

func cmdService(args []string) {
	m, err := newServiceManager()
	if err == nil {
		err = m.dispatch(args)
	}
	if errors.Is(err, errNotRunning) {
		os.Exit(3) // as systemctl does
	}
	if err != nil {
		errorf("%v", err)
	}
}

func newServiceManager() (*serviceManager, error) {
	self, err := os.Executable()
	if err != nil {
		return nil, err
	}
	m := &serviceManager{
		goos: runtime.GOOS, self: self, run: runSystemTool, admin: isAdministrator(),
		trusted: onlyAdministratorsChange, protect: closedFolder, open: openForRemoval,
		hasAccount: func(name string) bool { _, err := user.Lookup(name); return err == nil },
		audited:    collect.ProgramStartsRecorded,
		answers:    func(base string) bool { _, err := apiGet(base+"/live", "", 2*time.Second); return err == nil },
		patience:   time.Minute, in: os.Stdin, terminal: isTTY(os.Stdin) && isTTY(os.Stdout), out: os.Stdout,
	}
	m.system, err = systemServiceOf(m)
	return m, err
}

// packagedProgram is where the deb and rpm packages put the program.
const packagedProgram = "/usr/bin/1sec"

const serviceUsage = "use 1sec service install, uninstall, start, stop or status; see 1sec help service"

// dispatch runs one of the five commands.
func (m *serviceManager) dispatch(args []string) error {
	if len(args) == 0 {
		return errors.New(serviceUsage)
	}
	word, rest := args[0], args[1:]
	switch word {
	case "install":
		return m.install(rest)
	case "uninstall":
		return m.uninstall(rest)
	case "start", "stop":
		return m.startOrStop(word, rest)
	case "status":
		return m.status(rest)
	}
	return fmt.Errorf("%q is unknown; %s", word, serviceUsage)
}

func serviceFlags(fs *flag.FlagSet, args []string) error {
	fs.SetOutput(io.Discard)
	if err := fs.Parse(args); err != nil {
		return fmt.Errorf("%w; see 1sec help service", err)
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("%q is not understood; see 1sec help service", fs.Arg(0))
	}
	return nil
}

func (m *serviceManager) needAdministrator() error {
	if m.admin {
		return nil
	}
	if m.goos == "windows" {
		return errors.New("this needs administrator rights. Open the terminal with \"Run as administrator\"")
	}
	return errors.New("this needs administrator rights. Put sudo before the command")
}

func (m *serviceManager) install(args []string) error {
	fs := flag.NewFlagSet("service install", flag.ContinueOnError)
	chosen := false
	yes := fs.Bool("yes", false, "Do it without asking")
	dryRun := fs.Bool("dry-run", false, "Show every file and command, and change nothing")
	noStart := fs.Bool("no-start", false, "Start it only with the next start of the computer")
	full := fs.Bool("full", false, "Linux and Windows: let the service see every program, and on Linux the whole computer")
	if err := serviceFlags(fs, args); err != nil {
		return err
	}
	fs.Visit(func(f *flag.Flag) { chosen = chosen || f.Name == "full" })
	if !chosen { // an update keeps the rights
		full = nil
	}
	if !*dryRun {
		if err := m.needAdministrator(); err != nil {
			return err
		}
	}
	if err := m.system.problem(); err != nil {
		return err
	}
	steps, err := m.installPlan(!*noStart, full)
	if err != nil {
		return err
	}
	byPackage := m.look().MadeBy == "package"
	if byPackage && len(steps) == 0 {
		fmt.Fprintln(m.out, "The service has these rights already.")
		return nil
	}
	if byPackage {
		fmt.Fprintln(m.out, "This changes the rights of the service:")
	} else {
		fmt.Fprintln(m.out, "This makes 1-SEC a service, so that it runs without a window and after a restart:")
	}
	printSteps(m.out, steps, *dryRun)
	if full != nil && *full {
		fmt.Fprintln(m.out, fullMeans[m.goos])
	}
	if *dryRun {
		fmt.Fprintln(m.out, "\nNothing was changed.")
		return nil
	}
	if err := m.agreed(*yes); err != nil {
		return err
	}
	if err := runSteps(m.out, steps); err != nil {
		return err
	}
	if *noStart || byPackage && !m.system.state().Running {
		fmt.Fprintln(m.out, "\nThe service is ready. Start it with: 1sec service start")
		return nil
	}
	if err := m.reportStart(); err != nil {
		return err // the program before this one stays, so that a person can put it back
	}
	if sees := m.sees(); sees != "" {
		fmt.Fprintf(m.out, "  It sees:  %s\n", sees)
	}
	_ = os.Remove(m.at(m.system.places().program) + ".old")
	return nil
}

var fullMeans = map[string]string{"windows": `
With --full Windows writes each program start and its command line into its
Security log, and 1-SEC reads that. So it also sees programs that end at once.
Administrators can read these lines, and some programs are given a password in
that way. The log fills faster, so old records go sooner. You can go back at any
time: 1sec service install --full=false`, "linux": `
With --full the service runs as root with a list of rights. It then sees what
programs ask the kernel, the files in home folders and which program changes
them. It can stop a program or move a file away, but only if your settings allow
that. A fault in 1-SEC would weigh more than now. You can go back at any
time: sudo 1sec service install --full=false`}

// sees says what the service can look at, where that is a choice.
func (m *serviceManager) sees() string {
	if m.goos == "windows" {
		on, err := m.audited()
		switch {
		case err != nil:
			return "programs. Whether also those that end within two seconds is unknown, because that needs administrator rights"
		case on:
			return "every program start, because Windows records them"
		}
		return "programs, but not those that end within two seconds. To change that: 1sec service install --full"
	}
	path := m.system.places().full
	if path == "" {
		return ""
	}
	if fileThere(m.at(path)) {
		return "the whole computer (installed with --full)"
	}
	return "sign-ins and programs. Not: what programs ask the kernel, home folders, and who changed or read a file. It cannot stop a program. To change that: sudo 1sec service install --full"
}

func (m *serviceManager) uninstall(args []string) error {
	fs := flag.NewFlagSet("service uninstall", flag.ContinueOnError)
	yes := fs.Bool("yes", false, "Do it without asking")
	dryRun := fs.Bool("dry-run", false, "Show every step, and change nothing")
	purge := fs.Bool("purge", false, "Also delete the settings and all data")
	if err := serviceFlags(fs, args); err != nil {
		return err
	}
	if !*dryRun {
		if err := m.needAdministrator(); err != nil {
			return err
		}
	}
	steps, kept, err := m.uninstallPlan(*purge)
	if err != nil {
		return err
	}
	fmt.Fprintln(m.out, "This removes the service:")
	printSteps(m.out, steps, *dryRun)
	for _, what := range kept {
		fmt.Fprintf(m.out, "      Stays: %s\n", what)
	}
	if live, _ := m.blocking(); live {
		fmt.Fprintln(m.out, uninstallBlocks)
	}
	if *dryRun {
		fmt.Fprintln(m.out, "\nNothing was changed.")
		return nil
	}
	if err := m.agreed(*yes); err != nil {
		return err
	}
	if err := runSteps(m.out, steps); err != nil {
		return err
	}
	fmt.Fprintf(m.out, "\n%s The service is removed.\n", green("✓"))
	return nil
}

func (m *serviceManager) startOrStop(word string, args []string) error {
	fs := flag.NewFlagSet("service "+word, flag.ContinueOnError)
	if err := serviceFlags(fs, args); err != nil {
		return err
	}
	if err := m.needAdministrator(); err != nil {
		return err
	}
	now := m.look()
	if !now.Installed {
		return errors.New("there is no 1-SEC service yet. Make one with: 1sec service install")
	}
	if word == "stop" {
		if !now.Running {
			fmt.Fprintln(m.out, "The service does not run.")
			return nil
		}
		if err := runSteps(m.out, m.system.stop()); err != nil {
			return err
		}
		fmt.Fprintln(m.out, "Nothing is watched now. It starts again with the computer, or with: 1sec service start")
		return nil
	}
	if now.Running {
		fmt.Fprintln(m.out, "The service runs already.")
		return nil
	}
	if m.answers(m.base()) {
		return errors.New("another 1-SEC is running. Stop it first with \"1sec stop\" or Ctrl+C in its window")
	}
	if err := runSteps(m.out, m.system.start()); err != nil {
		return err
	}
	return m.reportStart()
}

// serviceReport is the answer of "1sec service status --json".
type serviceReport struct {
	serviceState
	Service  string `json:"service"`
	Answers  bool   `json:"answers"`
	Blocking string `json:"blocking"` // on, off or unknown
	Sees     string `json:"sees,omitempty"`
	Program  string `json:"program"`
	Settings string `json:"settings"`
	Data     string `json:"data"`
	Log      string `json:"log"`
}

func (m *serviceManager) status(args []string) error {
	fs := flag.NewFlagSet("service status", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "Output as JSON")
	if err := serviceFlags(fs, args); err != nil {
		return err
	}
	p := m.system.places()
	report := serviceReport{serviceState: m.look(), Service: p.name, Blocking: "unknown", Program: p.program, Settings: p.settings, Data: p.data, Log: p.log}
	if report.MadeBy == "package" {
		report.Program = packagedProgram
	}
	if report.Installed {
		report.Sees = m.sees()
	}
	report.Answers = report.Running && m.answers(m.base())
	if live, readable := m.blocking(); readable {
		report.Blocking = map[bool]string{true: "on", false: "off"}[live]
	}
	if *asJSON {
		encoder := json.NewEncoder(m.out)
		encoder.SetIndent("", "  ")
		if err := encoder.Encode(report); err != nil {
			return err
		}
	} else {
		report.print(m.out)
	}
	if !report.Running {
		return errNotRunning
	}
	return nil
}

func (r serviceReport) print(out io.Writer) {
	yesNo := func(b bool) string { return map[bool]string{true: "yes", false: "no"}[b] }
	line := func(name, value string) { fmt.Fprintf(out, "%-26s%s\n", name+":", value) }
	if !r.Installed {
		fmt.Fprintln(out, "There is no 1-SEC service. Make one with: 1sec service install")
		return
	}
	line("Service", r.Service+", "+map[string]string{"1sec": "made by 1sec service install", "package": "from the 1sec package", "person": "made by hand"}[r.MadeBy])
	running := yesNo(r.Running)
	if r.PID > 0 {
		running += fmt.Sprintf(", process %d", r.PID)
	}
	line("Runs", running)
	if r.Running {
		line("Answers", yesNo(r.Answers))
	}
	line("Starts with the computer", yesNo(r.AtStart))
	line("Blocks attackers", map[string]string{"on": "yes, as your settings say", "off": "no, it only warns", "unknown": "unknown, this account may not read the settings"}[r.Blocking])
	if r.Sees != "" {
		line("Sees", r.Sees)
	}
	line("Program", r.Program)
	line("Settings", r.Settings)
	line("Data", r.Data)
	line("Log", r.Log)
}
