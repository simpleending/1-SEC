// Package aitools lists the AI assistants set up on this computer, the MCP
// servers they may start, and risky settings. It reads known settings files
// only: it starts no server, opens no connection and changes nothing.
package aitools

import (
	"cmp"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"unicode"

	"github.com/1sec-project/1sec/internal/redact"
)

const (
	maxFile     = 16 << 20 // Claude Code keeps its whole state in one of these files
	maxServers  = 1000
	maxFindings = 2000
	maxHomes    = 500
)

// Severities of a finding.
const (
	High   = "high"
	Medium = "medium"
	Low    = "low"
)

// Env says where to look. Tests use their own folders.
type Env struct {
	OS      string
	Home    string
	Getenv  func(string) string
	Root    string   // stands before the system folders in tests
	Project string   // a project folder to read too
	Homes   []string // home folders of other users
}

// System reads this computer for the current user.
func System() (Env, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return Env{}, err
	}
	return Env{OS: runtime.GOOS, Home: home, Getenv: os.Getenv}, nil
}

// File is one settings file that exists.
type File struct {
	Assistant string `json:"assistant"`
	Path      string `json:"path"`
	Scope     string `json:"scope"` // user, project or system
	Read      bool   `json:"read"`
	Problem   string `json:"problem,omitempty"`
}

// Server is one MCP server. It holds names and never a value of a variable.
type Server struct {
	Assistant   string   `json:"assistant"`
	Name        string   `json:"name"`
	Scope       string   `json:"scope"`
	File        string   `json:"file"`
	Folder      string   `json:"folder,omitempty"` // the project it is set for
	Transport   string   `json:"transport"`        // local, remote or unknown
	Program     string   `json:"program,omitempty"`
	Package     string   `json:"package,omitempty"`
	Arguments   int      `json:"arguments,omitempty"`
	Address     string   `json:"address,omitempty"`
	Environment []string `json:"environment,omitempty"`
	Headers     []string `json:"headers,omitempty"`
	Disabled    bool     `json:"disabled,omitempty"`
}

// Finding is one setting worth a look.
type Finding struct {
	Assistant string `json:"assistant"`
	Severity  string `json:"severity"`
	Kind      string `json:"kind"`
	Subject   string `json:"subject"`
	File      string `json:"file"`
	Detail    string `json:"detail"`
	Fix       string `json:"fix"`
}

// Assistant sums up one assistant of one user.
type Assistant struct {
	Name    string `json:"name"`
	Files   int    `json:"files"`
	Servers int    `json:"servers"`
	Hooks   int    `json:"hooks"`
	Watched bool   `json:"onesec_hook"` // a settings file names 1sec agent-hook
}

// Report is what was found. LeftOut counts what did not fit.
type Report struct {
	Assistants []Assistant `json:"assistants"`
	Files      []File      `json:"files"`
	Servers    []Server    `json:"servers"`
	Findings   []Finding   `json:"findings"`
	Additions  []Addition  `json:"additions"`
	LeftOut    int         `json:"left_out"`

	items  []Item          // for a repeated check
	unread map[string]bool // files by their path
}

// Count returns how many findings have this severity.
func (r *Report) Count(severity string) (n int) {
	for _, f := range r.Findings {
		if f.Severity == severity {
			n++
		}
	}
	return n
}

// Scan reads the settings files that exist.
func Scan(env Env) *Report {
	if env.Getenv == nil {
		env.Getenv = func(string) string { return "" }
	}
	r := &Report{Assistants: []Assistant{}, Files: []File{}, Servers: []Server{}, Findings: []Finding{}, Additions: []Addition{}, unread: map[string]bool{}}
	seen := map[string]bool{}
	read := func(sources []source, inside string) {
		for _, s := range sources {
			paths := []string{s.path}
			if strings.Contains(s.path, "*") {
				paths = expand(s.path, inside)
			}
			for _, path := range paths {
				if seen[path] {
					continue
				}
				seen[path] = true
				s.path = path
				r.read(s, env, inside)
			}
		}
	}
	read(userFiles(env, env.Home, env.Getenv), "")
	r.list(userAdditions(env.Home, env.Getenv), "")
	for i, home := range env.Homes {
		if i == maxHomes {
			r.LeftOut += len(env.Homes) - i
			break
		}
		none := func(string) string { return "" }
		read(userFiles(env, home, none), home)
		r.list(userAdditions(home, none), home)
	}
	read(systemFiles(env), "")
	r.list(systemAdditions(env), "")
	if env.Project != "" {
		read(projectFiles(env.Project), env.Project)
		r.list(projectAdditions(env.Project), env.Project)
	}
	slices.SortStableFunc(r.Findings, func(a, b Finding) int {
		order := map[string]int{High: 0, Medium: 1, Low: 2}
		return cmp.Compare(order[a.Severity], order[b.Severity])
	})
	return r
}

func (r *Report) read(s source, env Env, inside string) {
	data, err := readFile(s.path, inside, maxFile)
	if errors.Is(err, fs.ErrNotExist) || errors.Is(err, errNotAFile) && inside == "" {
		return
	}
	file := File{Assistant: s.assistant, Path: show(s.path), Scope: s.scope}
	var settings map[string]any
	if err == nil {
		parse := parseJSON
		if strings.HasSuffix(s.path, ".toml") {
			parse = parseTOML
		}
		settings, err = parse(data)
	}
	if err != nil {
		file.Problem = problem(err)
		r.unread[s.path] = true
		r.Files = append(r.Files, file)
		r.assistant(s.assistant).Files++
		return
	}
	file.Read = true
	r.Files = append(r.Files, file)
	r.assistant(s.assistant).Files++
	if s.scope != "project" && openToOthers(s.path) {
		r.find(s, Medium, "open_to_others", "file", "every user of this computer can change this settings file",
			"let only its owner write to it")
	}
	r.judge(s, settings, env)
}

// problem never repeats the path or a part of the file.
func problem(err error) string {
	if errors.Is(err, fs.ErrPermission) {
		return "no right to read it"
	}
	var path *fs.PathError
	if errors.As(err, &path) {
		return "cannot be read"
	}
	return err.Error()
}

func (r *Report) assistant(name string) *Assistant {
	for i := range r.Assistants {
		if r.Assistants[i].Name == name {
			return &r.Assistants[i]
		}
	}
	r.Assistants = append(r.Assistants, Assistant{Name: name})
	return &r.Assistants[len(r.Assistants)-1]
}

func (r *Report) find(s source, severity, kind, subject, detail, fix string) {
	if len(r.Findings) >= maxFindings {
		r.LeftOut++
		return
	}
	f := Finding{s.assistant, severity, kind, show(subject), show(s.path), show(detail), fix}
	r.Findings = append(r.Findings, f)
	r.addItem(Item{Kind: SettingItem, Assistant: f.Assistant, Name: f.Subject, File: f.File, Severity: severity, Detail: f.Detail, Fix: fix, path: s.path, more: digest(kind, detail), mark: severity})
}

var errNotAFile = errors.New("not an ordinary file")

var errLeadsOut = errors.New("a link leads out of this folder, so it is not read")

// openIn opens a file of other people. A link in their folder, or a linked
// folder above the file, could point at anything, so none may lead out of it.
func openIn(folder, path string) (*os.File, error) {
	root, err := os.OpenRoot(folder)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	name, err := filepath.Rel(folder, path)
	if err != nil {
		return nil, err
	}
	info, err := root.Stat(name) // opening a pipe would wait for its other end
	if err == nil && !info.Mode().IsRegular() && !info.IsDir() {
		return nil, errNotAFile
	}
	var f *os.File
	if err == nil {
		f, err = root.Open(name)
	}
	if err != nil && strings.Contains(err.Error(), "escapes from parent") {
		return nil, errLeadsOut
	}
	return f, err
}

// expand finds the files behind a * in the path, at most 100.
func expand(path, inside string) []string {
	if inside == "" {
		paths, _ := filepath.Glob(path)
		return paths[:min(len(paths), 100)]
	}
	before, after, _ := strings.Cut(path, "*")
	folder, err := openIn(inside, filepath.Clean(before))
	if err != nil {
		return []string{filepath.Clean(before)} // for the report, if it is there at all
	}
	defer folder.Close()
	names, _ := folder.Readdirnames(100)
	slices.Sort(names)
	for i, name := range names {
		names[i] = before + name + after
	}
	return names
}

// readFile reads an ordinary file. With a folder, it belongs to other people.
func readFile(path, inside string, most int) ([]byte, error) {
	var f *os.File
	var err error
	if inside != "" {
		f, err = openIn(inside, path)
	} else {
		var info fs.FileInfo
		if info, err = os.Stat(path); err == nil && !info.Mode().IsRegular() {
			return nil, errNotAFile
		}
		if err == nil {
			f, err = os.Open(path)
		}
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if info, err := f.Stat(); err != nil || !info.Mode().IsRegular() {
		return nil, errNotAFile
	}
	data, err := io.ReadAll(io.LimitReader(f, int64(most)+1))
	if err == nil && len(data) > most {
		if most < 1<<20 {
			return nil, fmt.Errorf("larger than %d KB", most>>10)
		}
		return nil, fmt.Errorf("larger than %d MB", most>>20)
	}
	return data, err
}

// show makes text from a settings file safe to print.
func show(text string) string {
	text = strings.Map(func(c rune) rune {
		if !unicode.IsPrint(c) {
			return -1
		}
		return c
	}, strings.ToValidUTF8(redact.Cut(text, 4096), ""))
	return redact.Cut(redact.Text(text), 300)
}

// Homes lists the home folders of this computer, except the given one.
func Homes(goos, root, except string) ([]string, error) {
	var homes []string
	switch goos {
	case "windows":
		drive := os.Getenv("SystemDrive")
		homes, _ = filepath.Glob(filepath.Join(cmp.Or(root, drive+`\`), "Users", "*"))
	case "darwin":
		homes, _ = filepath.Glob(filepath.Join(cmp.Or(root, "/"), "Users", "*"))
	default:
		data, err := os.ReadFile(filepath.Join(cmp.Or(root, "/"), "etc", "passwd"))
		if err != nil {
			return nil, err
		}
		for line := range strings.Lines(string(data)) {
			if field := strings.Split(strings.TrimSpace(line), ":"); len(field) == 7 && filepath.IsAbs(field[5]) && field[5] != "/" {
				homes = append(homes, filepath.Join(root, field[5]))
			}
		}
	}
	slices.Sort(homes)
	homes = slices.Compact(homes)
	return slices.DeleteFunc(homes, func(home string) bool {
		info, err := os.Lstat(home)
		return err != nil || !info.IsDir() || filepath.Clean(home) == filepath.Clean(except)
	}), nil
}
