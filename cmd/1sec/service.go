package main

// "1sec service" lets the system itself start 1-SEC and keep it running:
// systemd on Linux, launchd on macOS, services on Windows. Every change is a
// step that is shown first and can be taken back.

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/1sec-project/1sec/packaging"
)

// servicePlaces are fixed, so nothing that a file says can lead a removal elsewhere.
type servicePlaces struct {
	name     string // how the system calls the service
	program  string // the program that the system starts
	unit     string // the file that describes the service, or ""
	full     string // the file that gives it more rights, or "" where it has them
	settings string
	record   string // serviceRecord, next to the settings
	data     string
	log      string // where a person reads the log
	account  string // the account it runs as, or "" for an administrator
	folders  []serviceFolder
	purge    []string // what --purge deletes
}

type serviceFolder struct {
	path    string
	private bool // closed to other accounts
}

type serviceStep struct {
	text string       // what happens, for a person
	show string       // the content of a file, for --dry-run
	do   func() error // the change
	undo func()       // takes it back after a later step failed
}

type serviceState struct {
	Installed bool   `json:"installed"`
	MadeBy    string `json:"made_by,omitempty"` // 1sec, package or person
	Running   bool   `json:"running"`
	PID       int    `json:"pid,omitempty"`
	AtStart   bool   `json:"starts_with_the_computer"`
}

// systemService is what differs between the systems.
type systemService interface {
	places() servicePlaces
	problem() error // why this system cannot do it
	description() string
	state() serviceState
	prepare() []serviceStep // before the files, for example an account
	register() []serviceStep
	start() []serviceStep
	stop() []serviceStep
	unregister() []serviceStep
	forget() []serviceStep // after everything else, with --purge
}

// serviceManager is the part that is the same everywhere, and its contact with
// the computer. Tests replace the functions.
type serviceManager struct {
	goos       string
	root       string // stands before every path in tests
	self       string // the program that runs now
	run        func(name string, args ...string) (string, error)
	admin      bool
	trusted    func(path string) error // only administrators can change it
	protect    func(path string) error // makes a folder that only administrators can use
	open       func(path string) error // lets an administrator delete what the service made
	hasAccount func(name string) bool
	audited    func() (bool, error) // Windows records each program start
	answers    func(base string) bool
	patience   time.Duration
	in         io.Reader
	terminal   bool
	out        io.Writer
	system     systemService
}

// serviceRecord remembers what install made, next to the settings.
type serviceRecord struct {
	Schema  int    `json:"schema"`
	Service bool   `json:"service"`                  // it is installed now
	Program string `json:"program_sha256,omitempty"` // only if install copied it
	Unit    string `json:"unit_sha256,omitempty"`
	Full    string `json:"full_sha256,omitempty"` // install --full wrote that file
	Account bool   `json:"account,omitempty"`     // install made the account
	// What Windows had before --full, if that was changed.
	StartsBefore string `json:"program_starts_before,omitempty"` // off
	LinesBefore  string `json:"command_lines_before,omitempty"`  // none or 0
}

func (m *serviceManager) at(path string) string {
	if m.root == "" {
		return path
	}
	return filepath.Join(m.root, path)
}

// look adds who made the service, which only the record knows.
func (m *serviceManager) look() serviceState {
	now := m.system.state()
	if now.Installed && now.MadeBy == "" {
		now.MadeBy = "person"
		if record, known, _ := m.record(); known && record.Service {
			now.MadeBy = "1sec"
		}
	}
	return now
}

func (m *serviceManager) record() (r serviceRecord, found bool, err error) {
	data, err := os.ReadFile(m.at(m.system.places().record))
	if errors.Is(err, fs.ErrNotExist) {
		return r, false, nil
	}
	if err == nil {
		err = json.Unmarshal(data, &r)
	}
	if err == nil && r.Schema != 1 {
		err = errors.New("it was written by another version")
	}
	if err != nil {
		return r, false, fmt.Errorf("the record %s cannot be used: %w", m.system.places().record, err)
	}
	return r, true, nil
}

func sumOf(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// fileSum returns "" for a file that does not exist.
func fileSum(path string) (string, error) {
	file, err := os.Open(path)
	if errors.Is(err, fs.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	defer file.Close()
	hash := sha256.New()
	if _, err := io.Copy(hash, file); err != nil {
		return "", err
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}

// put replaces a file in one step.
func put(path string, source io.Reader, mode os.FileMode) error {
	file, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*.tmp")
	if err != nil {
		return err
	}
	defer func() { _ = core.RemovePatiently(file.Name()) }()
	_, err = io.Copy(file, source)
	if err == nil {
		err = file.Chmod(mode)
	}
	if err == nil {
		err = file.Sync()
	}
	if err = errors.Join(err, file.Close()); err != nil {
		return err
	}
	return core.RenameOver(file.Name(), path) // a virus scanner likes to read new programs
}

// writing is a step that replaces a file and can bring the old one back.
func (m *serviceManager) writing(text, path string, content []byte, mode os.FileMode) serviceStep {
	var before []byte
	existed, changed := false, false
	real := m.at(path)
	return serviceStep{
		text: text + " " + path,
		show: string(content),
		do: func() error {
			old, err := os.ReadFile(real)
			if err != nil && !errors.Is(err, fs.ErrNotExist) {
				return err
			}
			before, existed = old, err == nil
			err = put(real, strings.NewReader(string(content)), mode)
			changed = err == nil
			return err
		},
		undo: func() {
			switch {
			case changed && existed:
				_ = put(real, strings.NewReader(string(before)), mode)
			case changed:
				_ = core.RemovePatiently(real)
			}
		},
	}
}

func (m *serviceManager) folder(path string, private bool) serviceStep {
	real, made := m.at(path), false
	text := "Use the folder " + path
	if _, err := os.Lstat(real); errors.Is(err, fs.ErrNotExist) {
		text = "Create the folder " + path
	}
	return serviceStep{
		text: text,
		do: func() error {
			_, err := os.Lstat(real)
			made = errors.Is(err, fs.ErrNotExist)
			if private {
				return m.protect(real)
			}
			if err := os.MkdirAll(real, 0o755); err != nil { // #nosec G301 -- holds no secret itself
				return err
			}
			return m.trusted(real)
		},
		undo: func() {
			if made {
				_ = core.RemovePatiently(real)
			}
		},
	}
}

// command is a step that runs a program of the system.
func (m *serviceManager) command(text, name string, args ...string) serviceStep {
	return serviceStep{text: text + ": " + commandLine(name, args), do: func() error {
		out, err := m.run(name, args...)
		if err != nil {
			return fmt.Errorf("%s: %w: %s", commandLine(name, args), err, shortLine(out, 600))
		}
		return nil
	}}
}

func commandLine(name string, args []string) string {
	words := make([]string, 0, len(args)+1)
	for _, word := range append([]string{name}, args...) {
		if word == "" || strings.ContainsAny(word, " \t\"") {
			word = "'" + word + "'"
		}
		words = append(words, word)
	}
	return strings.Join(words, " ")
}

// programStep copies this program to the place from which the system starts it.
func (m *serviceManager) programStep(record *serviceRecord, known bool) (*serviceStep, error) {
	target := m.system.places().program
	mine, err := fileSum(m.self)
	if err != nil {
		return nil, err
	}
	if mine == "" {
		return nil, fmt.Errorf("the running program %s cannot be read", m.self)
	}
	there, err := fileSum(m.at(target))
	if err != nil {
		return nil, err
	}
	if there == mine {
		return nil, nil
	}
	if there != "" && (!known || record.Program != there) {
		return nil, fmt.Errorf("another 1sec is at %s and this command did not put it there. Run that one: %s service install. Or remove it first", target, quotedPath(target))
	}
	text := "Copy this program to "
	if there != "" {
		text = "Replace the program of the service with this version: "
	}
	record.Program = mine
	real := m.at(target)
	old := real + ".old"
	moved, placed := false, false
	return &serviceStep{
		text: text + target,
		do: func() error {
			source, err := os.Open(m.self)
			if err != nil {
				return err
			}
			defer source.Close()
			_ = core.RemovePatiently(old)
			if there != "" { // Windows cannot overwrite a program that still ends
				if err := core.RenameOver(real, old); err != nil {
					return err
				}
				moved = true
			}
			err = put(real, source, 0o755)
			placed = err == nil
			return err
		},
		undo: func() {
			if placed {
				_ = core.RemovePatiently(real)
			}
			if moved {
				_ = core.RenameOver(old, real)
			}
		},
	}, nil
}

// unitStep writes the description of the service, but not over the changes of a person.
func (m *serviceManager) unitStep(record *serviceRecord, known bool) (*serviceStep, error) {
	path, content := m.system.places().unit, m.system.description()
	if path == "" {
		return nil, nil
	}
	there, err := fileSum(m.at(path))
	if err != nil {
		return nil, err
	}
	wanted := sumOf([]byte(content))
	switch {
	case there == wanted:
		record.Unit = wanted
		return nil, nil
	case there == "" || known && there == record.Unit:
		record.Unit = wanted
		step := m.writing("Write", path, []byte(content), 0o644)
		return &step, nil
	case known && record.Unit != "":
		step := m.writing("Keep your changed "+path+". Write the new version next to it:", path+".new", []byte(content), 0o644)
		return &step, nil
	default:
		return nil, fmt.Errorf("%s exists already and \"1sec service install\" did not write it. Move it away first, or keep using it with: 1sec service start", path)
	}
}

// fullSteps writes the file with more rights, or removes the one that install wrote.
func (m *serviceManager) fullSteps(record *serviceRecord, full *bool) ([]serviceStep, error) {
	path := m.system.places().full
	if m.goos == "windows" {
		return m.auditSteps(record, full)
	}
	if path == "" {
		if full != nil {
			return nil, errors.New("--full is for Linux and Windows. On macOS the service is root already, and macOS announces no program starts")
		}
		return nil, nil
	}
	there, err := fileSum(m.at(path))
	if err != nil {
		return nil, err
	}
	content := []byte(strings.ReplaceAll(packaging.SystemdFull, "\r", ""))
	mine := there != "" && there == record.Full
	want := record.Full != ""
	if full != nil {
		want = *full
	}
	switch {
	case there != "" && !mine && full == nil:
		return nil, nil // a person wrote or changed it
	case there != "" && !mine && there != sumOf(content):
		return nil, fmt.Errorf("%s was written or changed by somebody else. Move it away first", path)
	case want && there == sumOf(content), !want && there == "", there == "" && full == nil:
		record.Full = there // without the file, its owner took the rights back by hand
		return nil, nil
	case want:
		record.Full = sumOf(content)
		return []serviceStep{m.folder(filepath.ToSlash(filepath.Dir(path)), false), m.writing("Let the service see and stop everything:", path, content, 0o644)}, nil
	}
	record.Full = ""
	return []serviceStep{m.deleting("Give the service the small rights again. Delete", path, 0o644)}, nil
}

const (
	auditStarts = "/subcategory:{0CCE922B-69AE-11D9-BED3-505054503030}" // Process Creation, the same number in every language
	auditKey    = `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit`
	auditLines  = "ProcessCreationIncludeCmdLine_Enabled"
)

// auditSteps lets Windows record each program start with its command line, or
// puts back what it did before.
func (m *serviceManager) auditSteps(record *serviceRecord, full *bool) ([]serviceStep, error) {
	want := record.Full != ""
	if full != nil {
		want = *full
	}
	system := m.system.(windowsService).system
	both := func(text, tool string, do, undo []string) serviceStep {
		step := m.command(text, filepath.Join(system, tool), do...)
		if undo != nil {
			step.undo = func() { _, _ = m.run(filepath.Join(system, tool), undo...) }
		}
		return step
	}
	on, off := []string{"/set", auditStarts, "/success:enable"}, []string{"/set", auditStarts, "/success:disable"}
	write := func(value string) []string {
		return []string{"add", auditKey, "/v", auditLines, "/t", "REG_DWORD", "/d", value, "/f"}
	}
	before := func(value string) []string {
		if value == "none" {
			return []string{"delete", auditKey, "/v", auditLines, "/f"}
		}
		return write(value)
	}
	var steps []serviceStep
	if !want {
		if record.StartsBefore != "" {
			steps = append(steps, both("Record program starts as before, not at all", "auditpol.exe", off, on))
		}
		if record.LinesBefore != "" {
			steps = append(steps, both("Record command lines as before, not at all", "reg.exe", before(record.LinesBefore), write("1")))
		}
		record.Full, record.StartsBefore, record.LinesBefore = "", "", ""
		return steps, nil
	}
	audited, err := m.audited()
	if err != nil {
		return nil, fmt.Errorf("Windows does not say what it records: %w", err)
	}
	record.Full = "windows"
	if !audited {
		record.StartsBefore = "off"
		steps = append(steps, both("Let Windows record each program start", "auditpol.exe", on, off))
	}
	if value := m.recordedLines(system); value != "1" {
		if record.LinesBefore == "" {
			record.LinesBefore = value
		}
		steps = append(steps, both("With its command line", "reg.exe", write("1"), before(value)))
	}
	return steps, nil
}

var registryNumber = regexp.MustCompile(`REG_DWORD\s+0x([0-9a-fA-F]+)`)

// recordedLines is the value that puts command lines into the records: 1, 0 or none.
func (m *serviceManager) recordedLines(system string) string {
	out, err := m.run(filepath.Join(system, "reg.exe"), "query", auditKey, "/v", auditLines)
	found := registryNumber.FindStringSubmatch(out)
	switch {
	case err != nil || found == nil:
		return "none"
	case found[1] == "1":
		return "1"
	}
	return "0"
}

// deleting is a step that removes a file and can bring it back.
func (m *serviceManager) deleting(text, path string, mode os.FileMode) serviceStep {
	step := m.writing(text, path, nil, mode)
	empty := step.do
	step.do = func() error {
		if err := empty(); err != nil { // so that the undo knows the old content
			return err
		}
		return core.RemovePatiently(m.at(path))
	}
	return step
}

func (m *serviceManager) remember(record serviceRecord) (serviceStep, error) {
	data, err := json.Marshal(record)
	return m.writing("Remember for \"1sec service uninstall\" what was made:", m.system.places().record, append(data, '\n'), 0o600), err
}

// packagePlan changes only the rights of a service that a package brought.
func (m *serviceManager) packagePlan(full *bool) ([]serviceStep, error) {
	record, _, err := m.record()
	if err != nil {
		return nil, err
	}
	record.Schema = 1
	steps, err := m.fullSteps(&record, full)
	if err != nil || len(steps) == 0 {
		return steps, err
	}
	keep, err := m.remember(record)
	if err != nil {
		return nil, err
	}
	if record == (serviceRecord{Schema: 1}) { // nothing of ours is left
		keep = m.deleting("Delete", m.system.places().record, 0o600)
	}
	steps = append(steps, keep, m.command("Tell systemd", "systemctl", "daemon-reload"))
	if m.system.state().Running {
		steps = append(steps, m.command("Start it again with these rights", "systemctl", "restart", systemdName))
		// The first step is taken back last, when the files are as before.
		files := steps[0].undo
		steps[0].undo = func() {
			if files != nil {
				files()
			}
			_, _ = m.run("systemctl", "daemon-reload")
			_, _ = m.run("systemctl", "restart", systemdName)
		}
	}
	return steps, nil
}

func (m *serviceManager) installPlan(start bool, full *bool) ([]serviceStep, error) {
	places, now := m.system.places(), m.look()
	if now.MadeBy == "package" && full != nil {
		return m.packagePlan(full)
	}
	if now.MadeBy == "package" {
		return nil, errors.New("the 1sec package already brought this service. Start it with: sudo 1sec service start")
	}
	if !now.Running && m.answers(m.base()) {
		return nil, errors.New("another 1-SEC is running. Stop it first with \"1sec stop\" or Ctrl+C in its window")
	}
	record, known, err := m.record()
	if err != nil {
		return nil, err
	}
	// Linux and macOS compare the file that describes the service; Windows has none.
	if now.Installed && now.MadeBy == "person" && !record.Service && places.unit == "" {
		return nil, fmt.Errorf("a service with the name %s exists already and \"1sec service install\" did not make it. Delete it first, or keep using it with: 1sec service start", places.name)
	}
	record.Schema, record.Service = 1, true
	var steps []serviceStep
	if now.Running {
		for _, step := range m.system.stop() {
			step.undo = func() { _ = runSteps(io.Discard, m.system.start()) }
			steps = append(steps, step)
		}
	}
	for _, folder := range places.folders {
		steps = append(steps, m.folder(folder.path, folder.private))
	}
	steps = append(steps, serviceStep{text: "Check that only administrators can change " + places.program, do: func() error { return m.trusted(m.at(places.program)) }})
	program, err := m.programStep(&record, known)
	if err != nil {
		return nil, err
	}
	if program != nil {
		steps = append(steps, *program)
	}
	prepare := m.system.prepare()
	record.Account = record.Account || len(prepare) > 0
	steps = append(steps, prepare...)
	if _, err := os.Lstat(m.at(places.settings)); errors.Is(err, fs.ErrNotExist) {
		settings := m.writing("Write settings that only warn:", places.settings, []byte(m.firstSettings()), 0o600)
		steps = append(steps, settings)
		if places.account != "" {
			steps = append(steps, m.command("Give them to the account of the service", "chown", places.account+":"+places.account, places.settings))
		}
	} else if err != nil {
		return nil, err
	} else {
		steps = append(steps, serviceStep{text: "Keep your settings " + places.settings})
	}
	unit, err := m.unitStep(&record, known)
	if err != nil {
		return nil, err
	}
	if unit != nil {
		steps = append(steps, *unit)
	}
	rights, err := m.fullSteps(&record, full)
	if err != nil {
		return nil, err
	}
	keep, err := m.remember(record)
	if err != nil {
		return nil, err
	}
	steps = append(append(steps, keep), rights...) // remembered first: a power cut in between must not hide what was there before
	check := []string{places.program, "up", "--config", places.settings, "--dry-run", "--quiet", "--no-color"}
	if places.account != "" && record.Full == "" {
		check = append([]string{"runuser", "-u", places.account, "--"}, check...)
	}
	steps = append(steps, m.command("Check the settings", check[0], check[1:]...))
	steps = append(steps, m.system.register()...)
	if start {
		steps = append(steps, m.system.start()...)
	}
	return steps, nil
}

// uninstallPlan takes back what install made. kept says what stays, and why.
func (m *serviceManager) uninstallPlan(purge bool) (steps []serviceStep, kept []string, err error) {
	places, now := m.system.places(), m.look()
	if now.MadeBy == "package" {
		return nil, nil, errors.New("this service belongs to the 1sec package. Remove it with: sudo apt remove 1sec (or sudo dnf remove 1sec)")
	}
	record, known, err := m.record()
	if err != nil {
		return nil, nil, err
	}
	if !now.Installed && !known {
		return nil, nil, errors.New("there is no 1-SEC service to remove")
	}
	if !now.Installed && known && !record.Service && !purge {
		return nil, nil, errors.New("the service is removed already. Settings and data are still there; --purge deletes them")
	}
	if now.Installed && !record.Service {
		return nil, nil, errors.New("this service was not made by \"1sec service install\", so it is not removed. Whoever made it can stop and delete it")
	}
	if now.Installed {
		if now.Running {
			steps = append(steps, m.system.stop()...)
		}
		steps = append(steps, m.system.unregister()...)
	}
	remove := func(path, sum, name string) error {
		there, err := fileSum(m.at(path))
		if err != nil || there == "" || sum == "" {
			if there != "" {
				kept = append(kept, path+" ("+name+" was there before)")
			}
			return err
		}
		if there != sum {
			steps = append(steps, serviceStep{text: fmt.Sprintf("Keep your changed %s as %s.saved", path, path), do: func() error {
				return core.RenameOver(m.at(path), m.at(path)+".saved")
			}})
			return nil
		}
		steps = append(steps, serviceStep{text: "Delete " + path, do: func() (err error) {
			m.waitFor(func() bool { // Windows holds a program for a moment after it ended
				err = os.Remove(m.at(path))
				return err == nil || m.goos != "windows"
			})
			return err
		}})
		return nil
	}
	if places.unit != "" {
		if err := remove(places.unit, record.Unit, "it"); err != nil {
			return nil, nil, err
		}
	}
	if places.full != "" {
		if err := remove(places.full, record.Full, "it"); err != nil {
			return nil, nil, err
		}
	}
	if m.goos == "linux" {
		steps = append(steps, m.command("Tell systemd", "systemctl", "daemon-reload"))
	}
	if m.goos == "windows" {
		back := false
		restore, err := m.auditSteps(&record, &back)
		if err != nil {
			return nil, nil, err
		}
		steps = append(steps, restore...)
	}
	if sum, _ := fileSum(m.at(places.program)); sum != "" && m.goos == "windows" && record.Program != "" && strings.EqualFold(filepath.Clean(m.self), filepath.Clean(m.at(places.program))) {
		kept = append(kept, places.program+" (it runs this command; delete it afterwards)")
	} else if err := remove(places.program, record.Program, "the program"); err != nil {
		return nil, nil, err
	}
	steps = append(steps, serviceStep{text: "Delete empty folders and older copies", do: func() error {
		_ = os.Remove(m.at(places.program) + ".old")
		if places.unit != "" {
			_ = os.Remove(m.at(places.unit) + ".new")
		}
		if places.full != "" {
			_ = os.Remove(filepath.Dir(m.at(places.full))) // fails if something is in it
		}
		for i := len(places.folders) - 1; i > 0; i-- {
			_ = os.Remove(m.at(places.folders[i].path)) // fails if something is in it
		}
		return nil
	}})
	if purge {
		for _, path := range places.purge {
			if _, err := os.Lstat(m.at(path)); errors.Is(err, fs.ErrNotExist) {
				continue
			}
			steps = append(steps, serviceStep{text: "Delete " + path + " and everything in it", do: func() error {
				if err := m.open(m.at(path)); err != nil {
					return err
				}
				return os.RemoveAll(m.at(path))
			}})
		}
		if record.Account {
			steps = append(steps, m.system.forget()...)
		}
		return steps, kept, nil
	}
	for _, path := range []string{places.settings, places.data} {
		if _, err := os.Lstat(m.at(path)); err == nil {
			kept = append(kept, path)
		}
	}
	if record.Account && m.hasAccount(places.account) {
		kept = append(kept, "the account "+places.account+", because the data belongs to it")
	}
	// A later --purge still has to know about the account.
	data, err := json.Marshal(serviceRecord{Schema: 1, Account: record.Account})
	if err != nil {
		return nil, nil, err
	}
	steps = append(steps, serviceStep{text: "Remember what is left", do: func() error {
		return put(m.at(places.record), strings.NewReader(string(data)+"\n"), 0o600)
	}})
	return steps, kept, nil
}

// firstSettings are the settings for somebody who has none. They warn and never block.
func (m *serviceManager) firstSettings() string {
	text := strings.ReplaceAll(packaging.ServiceConfig, "\r", "")
	if m.goos == "linux" {
		return text
	}
	data := filepath.ToSlash(m.system.places().data) + "/nats"
	text = strings.Replace(text, "/var/lib/1sec/data/nats", data, 1)
	sources := "collectors:\n  enabled: true\n  sources:\n    - type: journald\n      tag: sign-ins\n\n"
	if m.goos == "windows" {
		text = strings.Replace(text, "type: journald\n", "type: windows_signins\n      log_path: Security\n", 1)
		text = strings.NewReplacer("sudo 1sec service stop, then sudo 1sec service start", "1sec service stop, then 1sec service start").Replace(text)
	} else {
		text = strings.Replace(text, sources, "# Sign-ins cannot be read on macOS yet.\n\n", 1)
	}
	return strings.Replace(text, "realtime_enabled: true", "realtime_enabled: false", 1)
}

func (m *serviceManager) base() string { return apiBase(m.at(m.system.places().settings), "", 0) }

func printSteps(out io.Writer, steps []serviceStep, files bool) {
	for i, step := range steps {
		fmt.Fprintf(out, "  %2d. %s\n", i+1, step.text)
		if files && step.show != "" {
			for _, line := range strings.Split(strings.TrimRight(step.show, "\n"), "\n") {
				fmt.Fprintln(out, strings.TrimRight("        | "+line, " "))
			}
		}
	}
}

// runSteps stops at the first failure and takes back what was done before it.
func runSteps(out io.Writer, steps []serviceStep) error {
	for i, step := range steps {
		if step.do == nil {
			continue
		}
		if err := step.do(); err != nil {
			fmt.Fprintf(out, "  %s %s\n", red("✗"), step.text)
			back := false
			for j := i; j >= 0; j-- {
				if steps[j].undo != nil {
					steps[j].undo()
					back = true
				}
			}
			if back {
				return fmt.Errorf("%w. What was done before it was taken back", err)
			}
			return err
		}
		fmt.Fprintf(out, "  %s %s\n", green("✓"), step.text)
	}
	return nil
}

// agreed asks a person who did not say --yes.
func (m *serviceManager) agreed(yes bool) error {
	if yes {
		return nil
	}
	if !m.terminal {
		return errors.New("nothing was changed. Look at the list, then run the command again with --yes")
	}
	fmt.Fprint(m.out, "\nType yes to do this: ")
	answer, _ := bufio.NewReader(io.LimitReader(m.in, 100)).ReadString('\n')
	if strings.TrimSpace(strings.ToLower(answer)) != "yes" {
		return errors.New("nothing was changed")
	}
	return nil
}

func (m *serviceManager) waitFor(what func() bool) bool {
	for end := time.Now().Add(m.patience); ; time.Sleep(m.patience / 240) {
		if what() {
			return true
		}
		if time.Now().After(end) {
			return false
		}
	}
}

// reportStart waits until the engine answers and says what it can do.
func (m *serviceManager) reportStart() error {
	places := m.system.places()
	if !m.waitFor(func() bool { return m.answers(m.base()) }) {
		before := ""
		if old := m.at(places.program) + ".old"; fileThere(old) {
			before = ". The version before it is kept as " + old
		}
		return fmt.Errorf("the service was started but does not answer at %s. The reason is in the log: %s%s", m.base(), places.log, before)
	}
	fmt.Fprintf(m.out, "\n%s 1-SEC runs as a service and starts again with the computer.\n", green("✓"))
	if live, _ := m.blocking(); live {
		fmt.Fprintln(m.out, "  Your settings allow it to block.")
	} else {
		fmt.Fprintln(m.out, "  It warns and blocks nothing. To change that, see docs/service.md.")
	}
	fmt.Fprintf(m.out, "  Settings: %s\n  Log:      %s\n  Look at it: 1sec service status, 1sec alerts\n", places.settings, places.log)
	return nil
}

func fileThere(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}

// blocking reports whether the settings ask for real blocks.
func (m *serviceManager) blocking() (live, readable bool) {
	cfg, err := core.LoadConfigWithOptions(m.at(m.system.places().settings), core.LoadConfigOptions{RequireFile: true, AllowUnknownFields: true})
	if err != nil {
		return false, false
	}
	return cfg.Enforcement != nil && cfg.Enforcement.Enabled && !cfg.Enforcement.GetDryRun(), true
}
