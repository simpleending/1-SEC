package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"time"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/1sec-project/1sec/internal/exposure"
)

// A package manager runs code of a package while it installs it. So 1sec scan install
// lets the package manager only work out what it would install, checks that list, and
// starts the real command when nothing stands against it.

// plannedInstall is a command line for npm or pip.
type plannedInstall struct {
	name    string   // npm or pip
	program []string // what to start, with the words that come before install
	words   []string // install and everything after it
	planned []string // for npm: the same words as the question what it would install
	global  bool
	sources bool // the user allows packages that only come as source
	env     []string
	// What the real command gets on top, so that it takes the versions that were checked.
	realEnv, realWords []string
}

const (
	maxPlanOutput  = 64 << 10
	maxPlanFolders = 200_000
	maxPlanFiles   = 5000
	maxPlanFile    = 32 << 20
	maxNeedFiles   = 100 // requirements files that name each other
	maxNeedFile    = 4 << 20
)

func scanInstall(args []string, out, notes io.Writer) (int, error) {
	set := flag.NewFlagSet("scan install", flag.ContinueOnError)
	set.SetOutput(notes)
	o := scanOptions{install: true, format: "table"}
	set.StringVar(&o.failOn, "fail-on", "never", "Also stop for known weaknesses from this severity on")
	set.StringVar(&o.dataDir, "data-dir", "", "Folder of the fetched advisory data")
	set.BoolVar(&o.update, "update", false, "Fetch the list of hostile packages first")
	set.IntVar(&o.maxDays, "max-data-days", 7, "Older data counts as not checked")
	set.BoolVar(&o.allowUnchecked, "allow-unchecked", false, "Install although something was not checked")
	set.IntVar(&o.minAge, "min-age-days", 0, "Ask npm or PyPI, and stop for releases younger than this")
	sources := set.Bool("allow-source", false, "Let pip run build code of packages before they are checked")
	only := set.Bool("check-only", false, "Install nothing, only check")
	if err := set.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 1, errors.New("see 1sec help scan")
		}
		return 1, err
	}
	if err := o.check(); err != nil {
		return 1, err
	}
	plan, err := readInstall(set.Args(), *sources)
	if err != nil {
		return 1, err
	}
	dir, err := os.MkdirTemp("", "1sec-install-")
	if err != nil {
		return 1, err
	}
	defer os.RemoveAll(dir)
	// The handler also keeps this program alive while the real command ends itself.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	fmt.Fprintf(notes, "asking %s what it would install; nothing is installed yet\n", plan.name)
	project, err := plan.preview(ctx, dir)
	if err != nil {
		return 1, fmt.Errorf("nothing was installed: %w", err)
	}
	code, err := finishScan(project, []buildIssue{}, o, notes, notes)
	if err != nil {
		return 1, fmt.Errorf("nothing was installed: %w", err)
	}
	switch {
	case ctx.Err() != nil:
		return 1, errors.New("stopped. Nothing was installed")
	case code == scanUnchecked:
		fmt.Fprintln(notes, "Nothing was installed, because a part was not checked. --allow-unchecked installs anyway.")
		return code, nil
	case code != scanClean:
		fmt.Fprintln(notes, "Nothing was installed.")
		return code, nil
	case *only:
		return code, nil
	}
	return plan.run(out, notes)
}

var (
	pipProgram    = regexp.MustCompile(`^pip[0-9.]*$`)
	pythonProgram = regexp.MustCompile(`^(?:python[0-9.]*|py)$`)
	sourcePackage = regexp.MustCompile(`(?i)^(?:git|hg|svn|bzr)\+|@\s*(?:git\+|hg\+|svn\+|bzr\+|https?:|file:)|\.(?:tar(?:\.[a-z0-9]+)?|tgz|tbz|txz|tlz|zip)(?:\[[^\]]*\])?\s*(?:[#?;].*)?$`)
	webAddress    = regexp.MustCompile(`(?i)^(?:https?|file|ftp):`)
	webWheel      = regexp.MustCompile(`(?i)^[^\s;?#]+\.whl(?:#[^\s;]*)?(?:\s*; .*)?$`)
	// The word behind one of these is an address, but no package.
	addressOption = regexp.MustCompile(`^(?:-[a-zA-Z]*[fi]|--(?:index|pypi|extra|find|prox)[a-z-]*)$`)
)

// comesAsSource goes by the word alone. Only a wheel needs no build code.
func comesAsSource(w string) bool {
	return sourcePackage.MatchString(w) || webAddress.MatchString(w) && !webWheel.MatchString(w)
}

// readInstall understands the command behind the options. Everything that it does not
// know is refused, because the check would then look at something else.
func readInstall(words []string, sources bool) (*plannedInstall, error) {
	if len(words) < 2 {
		return nil, errors.New("write the command behind it, such as 1sec scan install npm install express")
	}
	path, err := exec.LookPath(words[0])
	if err != nil {
		return nil, fmt.Errorf("%s was not found", words[0])
	}
	name := strings.ToLower(filepath.Base(words[0]))
	for _, end := range []string{".exe", ".cmd", ".bat"} {
		name = strings.TrimSuffix(name, end)
	}
	p := &plannedInstall{program: []string{path}, words: words[1:], sources: sources}
	switch {
	case name == "npm":
		p.name = "npm"
	case pipProgram.MatchString(name):
		p.name = "pip"
	case pythonProgram.MatchString(name):
		at := slices.Index(words, "-m")
		if at < 0 || at+2 >= len(words) || words[at+1] != "pip" || slices.ContainsFunc(words[1:at], func(s string) bool { return !strings.HasPrefix(s, "-") }) {
			return nil, errors.New("of Python only python -m pip install is understood")
		}
		p.name = "pip"
		p.program, p.words = append(p.program, words[1:at+2]...), words[at+2:]
	default:
		return nil, errors.New("only npm and pip are understood. For others, write the lock file without installing and use 1sec scan project")
	}
	if p.name == "pip" {
		return p, p.readPip()
	}
	return p, p.readNPM()
}

func (p *plannedInstall) readPip() error {
	if p.words[0] != "install" {
		return errors.New("of pip only pip install is understood, with install as the first word")
	}
	files, editable := namedFiles(p.words[1:])
	for i, w := range slices.Concat(p.words, editable) {
		if w == "--" {
			return errors.New("-- is not understood here")
		}
		if p.sources || i == 0 || i < len(p.words) && addressOption.MatchString(p.words[i-1]) {
			continue
		}
		if strings.HasPrefix(w, "--no-bi") || strings.Contains(w, ":none:") || comesAsSource(w) {
			return fmt.Errorf("%s comes as source, and pip runs code of such a package before anybody can check it. If you trust it, add --allow-source", oneLine(w))
		}
		if strings.HasPrefix(w, "--gr") || strings.HasPrefix(w, "--requirements-") {
			return fmt.Errorf("%s names packages in a file that is not understood here, and some can come as source. If you trust it, add --allow-source", oneLine(w))
		}
	}
	if !p.sources {
		for _, name := range []string{"PIP_REQUIREMENT", "PIP_CONSTRAINT"} {
			files = append(files, strings.Fields(os.Getenv(name))...)
		}
		if err := checkNeeds(files); err != nil {
			return err
		}
	}
	p.env = []string{"PIP_NO_INPUT=1", "PIP_DISABLE_PIP_VERSION_CHECK=1"}
	if !p.sources {
		p.env = append(p.env, "PIP_ONLY_BINARY=:all:", "PIP_NO_BINARY=")
	}
	return nil
}

// namedFiles finds the requirements files in the words behind pip install, and the
// packages behind -e.
func namedFiles(words []string) (files, editable []string) {
	for i := 0; i < len(words); i++ {
		kind, value, given := byte(0), "", false
		if w := words[i]; strings.HasPrefix(w, "--") {
			name, rest, cut := strings.Cut(w, "=")
			for _, long := range []string{"--requirement", "--constraint", "--editable"} {
				if len(name) > 3 && strings.HasPrefix(long, name) { // pip takes the start of a name too
					kind, value, given = long[2], rest, cut
				}
			}
		} else if at := strings.IndexAny(w, "rcetfiC"); at > 0 && w[0] == '-' { // such as -Ur file
			kind, value, given = w[at], w[at+1:], at+1 < len(w)
		}
		if kind == 0 {
			continue
		}
		if !given {
			if i++; i == len(words) {
				break // pip says what is missing
			}
			value = words[i]
		}
		switch kind {
		case 'r', 'c':
			files = append(files, value)
		case 'e':
			editable = append(editable, value)
		}
	}
	return files, editable
}

var (
	needComment = regexp.MustCompile(`(?:^|\s+)#.*$`)
	onlyComment = regexp.MustCompile(`^\s*#`)
	needName    = regexp.MustCompile(`\$\{[A-Z0-9_]+\}`)
	needCoding  = regexp.MustCompile(`coding[:=]\s*([-\w.]+)`)
	// A name with its version. Everything else is an address, a path or unknown.
	plainNeed = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*\s*(?:\[[A-Za-z0-9._,\s-]*\]\s*)?(?:\(?\s*[=<>!~][A-Za-z0-9=<>!~.,*+_\s-]*\)?)?$`)
	// pip looks for a file with such a name first.
	archiveName = regexp.MustCompile(`(?i)\.(?:whl|tar(?:\.[a-z0-9]+)?|tgz|tbz|txz|tlz|zip)(?:\[[^\]]*\])?$`)
)

const (
	needRuns  = "can make pip run code before anybody can check it. If you trust it, add --allow-source"
	needIndex = "names another place for packages. Packages from there can make pip run code before anybody can check it. If you trust that place, write it behind pip install and not into the file, or add --allow-source"
)

// checkNeeds reads requirements files as pip does, and refuses what can run code
// while pip only works out what it would install.
func checkNeeds(files []string) error {
	seen := map[string]bool{}
	for len(files) > 0 {
		file := files[0]
		files = files[1:]
		if seen[file] {
			continue
		}
		if seen[file] = true; len(seen) > maxNeedFiles {
			return fmt.Errorf("more than %d requirements files name each other", maxNeedFiles)
		}
		text, err := readNeeds(file)
		if err != nil {
			return fmt.Errorf("%s was not checked for packages that run code: %w. If you trust it, add --allow-source", oneLine(file), err)
		}
		dir, _ := filepath.Split(file)
		for _, line := range needLines(text) {
			inner, why := readNeed(needName.ReplaceAllStringFunc(line.text, func(name string) string {
				if value := os.Getenv(name[2 : len(name)-1]); value != "" {
					return value
				}
				return name
			}))
			if why != "" {
				return fmt.Errorf("%s line %d: %s %s", oneLine(file), line.number, oneLine(core.PlainText(line.text, 200)), why)
			}
			for _, name := range inner { // relative to the file that names it
				if !filepath.IsAbs(name) && !webAddress.MatchString(name) {
					name = dir + name
				}
				files = append(files, name)
			}
		}
	}
	return nil
}

func readNeeds(file string) (string, error) {
	if webAddress.MatchString(file) {
		return "", errors.New("it is a web address")
	}
	// Look before opening: a named pipe would wait, and can be read only once.
	info, err := os.Stat(file) // #nosec G703 -- a file that the person names
	if err != nil || !info.Mode().IsRegular() {
		return "", errors.New("there is no such file")
	}
	if info.Size() > maxNeedFile {
		return "", errors.New("it is too large")
	}
	raw, err := readSmall(file)
	if err != nil {
		return "", errors.New("it cannot be read")
	}
	if rest, ok := bytes.CutPrefix(raw, []byte{0xff, 0xfe}); ok { // as PowerShell writes it
		units := make([]uint16, len(rest)/2)
		for i := range units {
			units[i] = binary.LittleEndian.Uint16(rest[2*i:])
		}
		raw = []byte(string(utf16.Decode(units)))
	}
	raw = bytes.TrimPrefix(raw, []byte("\xef\xbb\xbf"))
	strange := !utf8.Valid(raw) || bytes.IndexByte(raw, 0) >= 0
	for _, line := range bytes.SplitN(raw, []byte("\n"), 3)[:min(2, bytes.Count(raw, []byte("\n"))+1)] {
		if m := needCoding.FindSubmatch(line); m != nil && line[0] == '#' {
			strange = strange || !slices.Contains([]string{"utf-8", "utf8", "ascii"}, strings.ToLower(string(m[1])))
		}
	}
	if strange { // pip would read other letters than this program
		return "", errors.New("it is not written in UTF-8")
	}
	return string(raw), nil
}

type needLine struct {
	text   string
	number int
}

// needLines puts lines together that end in \ and takes the comments away.
func needLines(text string) (lines []needLine) {
	text = strings.Map(func(r rune) rune { // Python ends a line at all of these
		if strings.ContainsRune("\r\v\f\x1c\x1d\x1e\u0085\u2028\u2029", r) {
			return '\n'
		}
		return r
	}, strings.ReplaceAll(text, "\r\n", "\n"))
	var whole []string
	start := 0
	end := func() {
		if line := strings.TrimSpace(needComment.ReplaceAllString(strings.Join(whole, ""), "")); line != "" {
			lines = append(lines, needLine{line, start})
		}
		whole = nil
	}
	number := 0
	for line := range strings.SplitSeq(text, "\n") {
		if number++; len(whole) == 0 {
			start = number
		}
		comment := onlyComment.MatchString(line)
		if strings.HasSuffix(line, `\`) && !comment {
			whole = append(whole, strings.Trim(line, `\`))
			continue
		}
		if comment {
			line = " " + line
		}
		whole = append(whole, line)
		end()
	}
	if len(whole) > 0 {
		end()
	}
	return lines
}

// readNeed reads one line: a package with its hashes, or options. It returns the
// files that the line names, and why the line is refused.
func readNeed(line string) (files []string, why string) {
	words := strings.Split(line, " ")
	at := slices.IndexFunc(words, func(w string) bool { return strings.HasPrefix(w, "-") })
	if at < 0 {
		at = len(words)
	}
	name, _, _ := strings.Cut(strings.Join(words[:at], " "), ";")
	if name = strings.TrimSpace(name); at > 0 && (!plainNeed.MatchString(name) || archiveName.MatchString(name)) {
		return nil, needRuns
	}
	options := strings.Join(words[at:], " ")
	if strings.ContainsAny(options, "\"'\\") { // pip would take these signs away
		return nil, needRuns
	}
	words = strings.FieldsFunc(options, func(r rune) bool { return r == ' ' || r == '\t' })
	for i := 0; i < len(words); i++ {
		name, value, given := strings.Cut(words[i], "=")
		if !strings.HasPrefix(name, "--") { // such as -rfile
			short := min(2, len(words[i]))
			name, value, given = words[i][:short], words[i][short:], len(words[i]) > short
		}
		if slices.Contains([]string{"--pre", "--prefer-binary", "--require-hashes", "--no-index"}, name) && !given {
			continue
		}
		if !given {
			if i++; i == len(words) {
				return nil, needRuns
			}
			value = words[i]
		}
		switch name {
		case "--hash", "--trusted-host", "--use-feature":
		case "--only-binary":
			if strings.Contains(value, ":none:") {
				return nil, needRuns
			}
		case "-r", "--requirement", "-c", "--constraint":
			if value == "" || os.IsPathSeparator(value[0]) && !filepath.IsAbs(value) {
				return nil, needRuns
			}
			files = append(files, value)
		case "-i", "--index-url", "--pypi-url", "--extra-index-url", "-f", "--find-links":
			if strings.TrimRight(value, "/") != "https://pypi.org/simple" {
				return nil, needIndex
			}
		default:
			return nil, needRuns
		}
	}
	return files, ""
}

func (p *plannedInstall) readNPM() error {
	if !slices.Contains([]string{"install", "i", "add", "ci", "clean-install"}, p.words[0]) {
		return errors.New("of npm only npm install, npm add and npm ci are understood, with that word first")
	}
	kept := p.words[:1:1]
	for i, w := range p.words[1:] {
		if w == "--" {
			kept = append(kept, p.words[1+i:]...)
			break
		}
		switch name, _, _ := strings.Cut(w, "="); {
		case w == "-g" || w == "--global" || w == "--global=true" || w == "--location=global":
			p.global = true
			continue
		case name == "-C" || name == "--prefix" || name == "--location" || name == "-L" || name == "--package-lock" || name == "--no-package-lock":
			return fmt.Errorf("%s is not understood here. Start the command in the folder itself", name)
		}
		kept = append(kept, w)
	}
	if p.global && len(kept) == 1 {
		return errors.New("name the packages to install globally")
	}
	// npm then uses the answers that it got for the check, and so the same versions.
	p.realEnv = []string{"npm_config_prefer_offline=true"}
	if runtime.GOOS == "windows" {
		program, err := npmOnWindows(p.program[0])
		if err != nil {
			return err
		}
		p.program = program
	}
	p.planned = kept
	return nil
}

// npmOnWindows goes around npm.cmd, because the command line of Windows changes signs
// such as ^ in a version.
func npmOnWindows(path string) ([]string, error) {
	dir := filepath.Dir(path)
	script := filepath.Join(dir, "node_modules", "npm", "bin", "npm-cli.js")
	if _, err := os.Stat(script); err != nil {
		return nil, errors.New("the program files of npm were not found beside npm.cmd")
	}
	node := filepath.Join(dir, "node.exe")
	if _, err := os.Stat(node); err != nil {
		if node, err = exec.LookPath("node"); err != nil {
			return nil, errors.New("node was not found")
		}
	}
	return []string{node, script}, nil
}

func (p *plannedInstall) command(ctx context.Context, dir string, words ...string) *exec.Cmd {
	c := exec.CommandContext(ctx, p.program[0], append(slices.Clone(p.program[1:]), words...)...) // #nosec G204 -- the command that the user wrote, no shell
	c.Dir, c.Env = dir, append(os.Environ(), p.env...)
	return c
}

// lastText keeps the end of what a program writes.
type lastText struct{ text []byte }

func (l *lastText) Write(b []byte) (int, error) {
	l.text = append(l.text, b...)
	if extra := len(l.text) - maxPlanOutput; extra > 0 {
		l.text = append(l.text[:0], l.text[extra:]...)
	}
	return len(b), nil
}

func (l *lastText) String() string {
	lines := strings.Split(strings.TrimSpace(string(l.text)), "\n")
	out := ""
	for _, line := range lines[max(0, len(lines)-12):] {
		out += "\n  " + oneLine(line)
	}
	return out
}

func (p *plannedInstall) ask(ctx context.Context, dir string, words ...string) error {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Minute)
	defer cancel()
	c := p.command(ctx, dir, words...)
	var said lastText
	c.Stdout, c.Stderr = &said, &said
	c.WaitDelay = 5 * time.Second
	if err := c.Run(); err != nil {
		hint := ""
		if p.name == "pip" && !p.sources {
			hint = "\n  Packages that only exist as source are left out here. --allow-source lets pip run their build code"
		}
		return fmt.Errorf("%s could not work out what to install (%w):%s%s", p.name, err, said.String(), hint)
	}
	return nil
}

func (p *plannedInstall) preview(ctx context.Context, dir string) (*exposure.Project, error) {
	if p.name == "pip" {
		report := filepath.Join(dir, "report.json")
		if err := p.ask(ctx, "", append(slices.Clone(p.words), "--dry-run", "--quiet", "--report", report)...); err != nil {
			return nil, err
		}
		raw, err := readSmall(report)
		if err != nil {
			return nil, errors.New("pip wrote no report")
		}
		project, pins, err := exposure.ReadPipReport(raw)
		if err != nil {
			return nil, err
		}
		if len(pins) > 0 { // the real run may take no other versions
			list := filepath.Join(dir, "checked.txt")
			if err := os.WriteFile(list, []byte(strings.Join(pins, "\n")+"\n"), 0o600); err != nil {
				return nil, err
			}
			p.realWords = []string{"--constraint", list}
		}
		return project, nil
	}

	words := p.planned
	if p.global {
		if err := os.WriteFile(filepath.Join(dir, "package.json"), []byte("{}"), 0o600); err != nil {
			return nil, err
		}
	} else {
		answer, err := p.command(ctx, "", "prefix").Output()
		root := strings.TrimSpace(string(answer))
		if err != nil || !filepath.IsAbs(root) {
			return nil, errors.New("npm does not say which folder it would use")
		}
		if err := copyPlans(root, dir); err != nil {
			return nil, err
		}
	}
	locks := []string{filepath.Join(dir, "package-lock.json"), filepath.Join(dir, "npm-shrinkwrap.json")}
	if words[0] != "ci" && words[0] != "clean-install" {
		own := []string{"--package-lock-only", "--ignore-scripts", "--no-audit", "--no-fund"}
		at := len(words)
		if i := slices.Index(words, "--"); i >= 0 {
			at = i
		}
		if err := p.ask(ctx, dir, slices.Insert(slices.Clone(words), at, own...)...); err != nil {
			return nil, err
		}
	}
	if !slices.ContainsFunc(locks, func(s string) bool { _, err := os.Stat(s); return err == nil }) {
		return nil, errors.New("there is no lock file that says what npm installs")
	}
	return exposure.ScanProject(dir, nil)
}

// copyPlans copies the files that decide what npm installs, and nothing else. npm
// works in the copy, so the project stays as it is when the check says no.
func copyPlans(from, to string) error {
	files, folders := 0, 0
	return filepath.WalkDir(from, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			if d != nil && d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			if folders++; folders > maxPlanFolders {
				return errors.New("the project has too many folders to copy its package files")
			}
			if path != from && (d.Name() == "node_modules" || d.Name() == ".git") {
				return fs.SkipDir
			}
			return nil
		}
		top := filepath.Dir(path) == filepath.Clean(from)
		if !d.Type().IsRegular() || d.Name() != "package.json" && !(top && slices.Contains([]string{"package-lock.json", "npm-shrinkwrap.json", ".npmrc"}, d.Name())) {
			return nil
		}
		if files++; files > maxPlanFiles {
			return errors.New("the project has too many package files")
		}
		rel, err := filepath.Rel(from, path)
		if err != nil {
			return err
		}
		raw, err := readSmall(path)
		if err != nil {
			return fmt.Errorf("%s cannot be read", oneLine(rel))
		}
		target := filepath.Join(to, rel)
		if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
			return err
		}
		return os.WriteFile(target, raw, 0o600)
	})
}

func readSmall(path string) ([]byte, error) {
	f, err := os.Open(path) // #nosec G703 -- a file that the person names
	if err != nil {
		return nil, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, maxPlanFile+1))
	if err == nil && len(raw) > maxPlanFile {
		err = errors.New("too large")
	}
	return raw, err
}

func (p *plannedInstall) run(out, notes io.Writer) (int, error) {
	fmt.Fprintf(notes, "nothing stands against it; starting %s\n", p.name)
	c := p.command(context.Background(), "", append(slices.Clone(p.words), p.realWords...)...)
	c.Env = append(c.Env, p.realEnv...)
	c.Stdin, c.Stdout, c.Stderr = os.Stdin, out, notes
	err := c.Run()
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		if exit.ExitCode() > 0 {
			return exit.ExitCode(), nil
		}
		return 1, fmt.Errorf("%s was stopped", p.name)
	}
	if err != nil {
		return 1, err
	}
	return 0, nil
}
