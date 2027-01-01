package secretscan

import (
	"bufio"
	"bytes"
	"cmp"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// Options choose what is read.
type Options struct {
	Exclude []string
	// History also reads every version that a branch, tag or stash leads to.
	History bool
	// Staged reads only what the next commit adds.
	Staged bool
	// Known are fingerprints that somebody has looked at, with the reason.
	Known map[string]string
}

// Place is where a secret stands. It names no part of the secret.
type Place struct {
	File string `json:"file"`
	Line int    `json:"line"`
	// Commit is set for the history: the oldest commit that holds the secret.
	Commit string    `json:"commit,omitempty"`
	When   time.Time `json:"when,omitzero"`
}

// Finding is one secret, however often it stands somewhere.
type Finding struct {
	Kind        string  `json:"kind"`
	Title       string  `json:"title"`
	Severity    string  `json:"severity"`
	Fingerprint string  `json:"fingerprint"`
	Places      []Place `json:"places"`
	More        int     `json:"more_places,omitempty"`
	// Gone: no longer in the files, but everybody with a copy of the history has it.
	Gone bool `json:"only_in_history,omitempty"`
	// Untracked: in the folder, but not part of the Git project.
	Untracked bool `json:"not_in_git,omitempty"`
}

// Unchecked is something that was not read.
type Unchecked struct {
	Path   string `json:"path,omitempty"`
	Reason string `json:"reason"`
}

// Report is the result of one scan.
type Report struct {
	Findings  []Finding   `json:"findings"`
	Unchecked []Unchecked `json:"unchecked"`
	Files     int         `json:"files"`
	Commits   int         `json:"commits,omitempty"`
	Versions  int         `json:"file_versions,omitempty"`
	Binary    int         `json:"binary_files,omitempty"`
	Skipped   int         `json:"skipped_folders,omitempty"`
	Links     int         `json:"links_not_followed,omitempty"`
	Known     int         `json:"known_findings,omitempty"`

	places map[string]int // fingerprint to its finding
	known  map[string]string
	seen   map[string]bool
	full   bool
}

const (
	maxEntries  = 2_000_000
	maxDepth    = 64
	maxFindings = 20000
	maxPlaces   = 20
	maxListed   = 1000
	maxCommits  = 2_000_000
	maxVersions = 20_000_000
)

// Limits of one scan of the history. Tests make them small.
var maxHistoryBytes = int64(64 << 30)

var skipped = map[string]bool{"node_modules": true, ".git": true, ".hg": true, ".svn": true, "bower_components": true, ".venv": true, "venv": true, "site-packages": true, "__pycache__": true, ".tox": true}

func (r *Report) unchecked(file, format string, args ...any) {
	if len(r.Unchecked) < maxListed {
		r.Unchecked = append(r.Unchecked, Unchecked{plain(file), fmt.Sprintf(format, args...)})
	} else if !r.full {
		r.full = true
		r.Unchecked = append(r.Unchecked, Unchecked{Reason: "more places than this list can hold were not read"})
	}
}

// plain keeps the name of a file on one line.
func plain(name string) string {
	return strings.Map(func(c rune) rune {
		if c < ' ' || c == 0x7f || c >= 0x202a && c <= 0x202e || c >= 0x2066 && c <= 0x2069 {
			return '\uFFFD'
		}
		return c
	}, strings.ToValidUTF8(name, "\uFFFD"))
}

// add puts the hits of one text into the report.
func (r *Report) add(hits []hit, file string, c *commit, tracked bool) {
	for _, h := range hits {
		if _, ok := r.known[h.fingerprint]; ok {
			if !r.seen[h.fingerprint] {
				r.seen[h.fingerprint] = true
				r.Known++
			}
			continue
		}
		p := Place{File: plain(file), Line: h.line}
		if c != nil {
			p.Commit, p.When = c.id.String(), time.Unix(c.when, 0).UTC()
		}
		i, ok := r.places[h.fingerprint]
		if !ok {
			if len(r.Findings) >= maxFindings {
				if !r.full {
					r.full = true
					r.Unchecked = append(r.Unchecked, Unchecked{Reason: fmt.Sprintf("more than %d secrets were found; the rest is not listed", maxFindings)})
				}
				continue
			}
			i = len(r.Findings)
			r.places[h.fingerprint] = i
			r.Findings = append(r.Findings, Finding{Kind: h.rule.id, Title: h.rule.title, Severity: h.severity, Fingerprint: h.fingerprint, Gone: c != nil, Untracked: !tracked})
		}
		f := &r.Findings[i]
		f.Untracked = f.Untracked && !tracked
		if c != nil && slices.ContainsFunc(f.Places, func(o Place) bool { return o.Commit != "" && o.File == p.File }) {
			// The first commit says enough for one file.
		} else if len(f.Places) < maxPlaces {
			f.Places = append(f.Places, p)
		} else {
			f.More++
		}
		if level(h.severity) > level(f.Severity) {
			f.Severity = h.severity
		}
	}
}

func level(s string) int { return slices.Index([]string{"low", "medium", "high", "critical"}, s) }

// Scan reads a folder. It is untrusted: links are not followed, sizes are
// limited, and neither git nor anything from the folder is started.
func Scan(target string, o Options) (*Report, error) {
	full, err := filepath.Abs(target)
	if err != nil {
		return nil, err
	}
	info, err := os.Stat(full)
	if err != nil {
		return nil, errors.New("the folder or file cannot be opened")
	}
	r := &Report{Findings: []Finding{}, Unchecked: []Unchecked{}, places: map[string]int{}, known: o.Known, seen: map[string]bool{}}
	if info.Mode().IsRegular() {
		if o.History || o.Staged {
			return nil, errors.New("the history belongs to a folder, not to one file")
		}
		root, err := os.OpenRoot(filepath.Dir(full))
		if err != nil {
			return nil, errors.New("the file cannot be opened")
		}
		defer root.Close()
		r.file(root, filepath.Base(full), true)
		return r.finish(), nil
	}
	if !info.IsDir() {
		return nil, errors.New("the target is no folder and no ordinary file")
	}
	root, err := os.OpenRoot(full)
	if err != nil {
		return nil, errors.New("the folder cannot be opened")
	}
	defer root.Close()
	git, gitErr := openRepository(root)
	if git != nil {
		defer git.close()
	}
	if o.Staged {
		if gitErr == nil && git == nil {
			gitErr = errors.New("the folder is no Git project")
		}
		if gitErr != nil {
			return nil, gitErr
		}
		if err := r.staged(git, full); err != nil {
			return nil, err
		}
		return r.finish(), nil
	}
	r.walk(root, git, o.Exclude)
	if o.History {
		switch {
		case gitErr != nil:
			r.unchecked(".git", "%v", gitErr)
		case git == nil:
			return nil, errors.New("the folder is no Git project, so there is no history")
		default:
			r.history(git, o.Exclude)
		}
	}
	return r.finish(), nil
}

func (r *Report) finish() *Report {
	slices.SortStableFunc(r.Findings, func(a, b Finding) int {
		return cmp.Or(level(b.Severity)-level(a.Severity), strings.Compare(a.Places[0].File, b.Places[0].File), a.Places[0].Line-b.Places[0].Line)
	})
	return r
}

func excluded(name string, list []string) bool {
	return slices.ContainsFunc(list, func(x string) bool { return name == x || strings.HasPrefix(name, x+"/") })
}

func (r *Report) walk(root *os.Root, git *repository, exclude []string) {
	var inGit map[string]bool
	if git != nil {
		if entries, err := git.index(); err == nil {
			inGit = make(map[string]bool, len(entries))
			for _, e := range entries {
				inGit[e.name] = true
			}
		}
	}
	entries := 0
	_ = fs.WalkDir(root.FS(), ".", func(name string, d fs.DirEntry, err error) error {
		if err != nil {
			r.unchecked(name, "it cannot be opened")
			if d != nil && d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if entries++; entries > maxEntries {
			r.unchecked("", "the folder has more than %d entries; the rest was not read", maxEntries)
			return fs.SkipAll
		}
		leave := excluded(name, exclude)
		switch {
		case d.IsDir() && name != "." && (leave || skipped[d.Name()]):
			r.Skipped++
			return fs.SkipDir
		case d.IsDir() && strings.Count(name, "/") >= maxDepth:
			r.unchecked(name, "the folder lies too deep")
			return fs.SkipDir
		case d.IsDir():
		case leave:
			r.Skipped++
		case d.Type()&(fs.ModeSymlink|fs.ModeIrregular) != 0:
			r.Links++
		case d.Type().IsRegular():
			r.file(root, name, inGit == nil || inGit[name])
		}
		return nil
	})
}

func (r *Report) file(root *os.Root, name string, tracked bool) {
	data, err := readFile(root, name, maxFile)
	switch {
	case errors.Is(err, errTooLarge):
		// A large binary file holds no text to read.
		if head := firstBytes(root, name); head != nil && textOf(head) == nil {
			r.Binary++
			return
		}
		r.unchecked(name, "it is larger than %d MiB", maxFile>>20)
	case err != nil:
		r.unchecked(name, "it cannot be read")
	default:
		r.text(data, name, nil, tracked)
	}
}

func firstBytes(root *os.Root, name string) []byte {
	f, err := root.Open(name)
	if err != nil {
		return nil
	}
	defer f.Close()
	head := make([]byte, 8000)
	n, err := f.Read(head)
	if err != nil {
		return nil
	}
	return head[:n]
}

func (r *Report) text(data []byte, name string, c *commit, tracked bool) {
	text := textOf(data)
	if text == nil && len(data) > 0 {
		r.Binary++
		return
	}
	if c == nil {
		r.Files++
	}
	hits, more := scanText(text, name)
	if more {
		r.unchecked(name, "it has too many places that look like a secret; the rest is not listed")
	}
	r.add(hits, name, c, tracked)
}

func (r *repository) index() ([]indexEntry, error) {
	data, err := readFile(r.git, "index", maxIndex)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, errors.New("the Git index cannot be read")
	}
	return readIndex(data)
}

// staged reads the files that the next commit changes, and leaves out secrets
// that the last commit has in the same file.
func (r *Report) staged(git *repository, folder string) error {
	var entries []indexEntry
	var err error
	// For "git commit <file>" Git prepares another index and names it here.
	if name := os.Getenv("GIT_INDEX_FILE"); name != "" {
		data, readErr := readIndexFile(folder, name)
		if readErr != nil {
			return readErr
		}
		entries, err = readIndex(data)
	} else {
		entries, err = git.index()
	}
	if err != nil {
		return err
	}
	old := map[string]objectID{}
	if head, ok := git.head(); ok {
		c, err := git.commit(head)
		if err != nil {
			return err
		}
		if err := git.files(c.tree, "", 0, old); err != nil {
			return err
		}
	}
	for _, e := range entries {
		before, had := old[e.name]
		if had && before == e.id {
			continue
		}
		_, data, err := git.object(e.id)
		if err != nil {
			r.unchecked(e.name, "%v", err)
			continue
		}
		if len(data) > maxFile && textOf(data) != nil {
			r.unchecked(e.name, "it is larger than %d MiB", maxFile>>20)
			continue
		}
		have := map[string]bool{}
		if had {
			if _, data, err := git.object(before); err == nil && len(data) <= maxFile {
				hits, _ := scanText(textOf(data), e.name)
				for _, h := range hits {
					have[h.fingerprint] = true
				}
			}
		}
		r.Files++
		text := textOf(data)
		if text == nil && len(data) > 0 {
			r.Binary++
			continue
		}
		hits, more := scanText(text, e.name)
		if more {
			r.unchecked(e.name, "it has too many places that look like a secret; the rest is not listed")
		}
		r.add(slices.DeleteFunc(hits, func(h hit) bool { return have[h.fingerprint] }), e.name, nil, true)
	}
	return nil
}

func readIndexFile(folder, name string) ([]byte, error) {
	broken := errors.New("the index that Git prepared cannot be read")
	if !filepath.IsAbs(name) {
		name = filepath.Join(folder, name)
	}
	root, err := os.OpenRoot(filepath.Dir(name))
	if err != nil {
		return nil, broken
	}
	defer root.Close()
	data, err := readFile(root, filepath.Base(name), maxIndex)
	if err != nil {
		return nil, broken
	}
	return data, nil
}

// files lists every file below a tree.
func (r *repository) files(tree objectID, dir string, depth int, out map[string]objectID) error {
	if depth > maxDepth || len(out) > maxEntries {
		return errTooLarge
	}
	kind, data, err := r.object(tree)
	if err != nil || kind != typeTree {
		return errObject
	}
	entries, err := parseTree(data)
	if err != nil {
		return err
	}
	for _, e := range entries {
		switch {
		case e.mode == "40000":
			if err := r.files(e.id, path.Join(dir, e.name), depth+1, out); err != nil {
				return err
			}
		case strings.HasPrefix(e.mode, "100"):
			out[path.Join(dir, e.name)] = e.id
		}
	}
	return nil
}

// history reads every version of every file once, the oldest commit first, so
// that a finding names the commit that brought it in.
func (r *Report) history(git *repository, exclude []string) {
	var commits []commit
	known := map[objectID]bool{}
	// Each commit comes after the ones it is built on. The times in commits are
	// not used for that, because anybody can write any time into them.
	type step struct {
		id   objectID
		done *commit
	}
	var steps []step
	for _, id := range git.heads() {
		steps = append(steps, step{id: id})
	}
	missing := 0
	for len(steps) > 0 {
		next := steps[len(steps)-1]
		steps = steps[:len(steps)-1]
		if next.done != nil {
			commits = append(commits, *next.done)
			continue
		}
		if known[next.id] {
			continue
		}
		known[next.id] = true
		if len(known) > maxCommits {
			r.unchecked(".git", "the history has more than %d commits; the rest was not read", maxCommits)
			break
		}
		c, err := git.commit(next.id)
		if err != nil {
			if !errors.Is(err, errNoCommit) {
				missing++
			}
			continue
		}
		if c.id != next.id { // a tag
			if known[c.id] {
				continue
			}
			known[c.id] = true
		}
		steps = append(steps, step{done: &commit{id: c.id, tree: c.tree, when: c.when, message: bytes.Clone(c.message)}})
		for _, p := range c.parents {
			steps = append(steps, step{id: p})
		}
	}
	if git.shallow {
		r.unchecked(".git", "this copy has only the newest part of the history")
	} else if missing > 0 {
		r.unchecked(".git", "%d commits cannot be read", missing)
	}
	h := historyScan{Report: r, git: git, exclude: exclude, seen: map[objectID]bool{}}
	for i := range commits {
		c := &commits[i]
		h.Commits++
		hits, _ := scanText(c.message, "commit message")
		r.add(hits, "commit message", c, true)
		h.tree(c, c.tree, "", 0)
		if h.stop {
			break
		}
	}
	if h.broken > 0 {
		r.unchecked(".git", "%d file versions or folders of the history cannot be read", h.broken)
	}
	if h.large > 0 {
		r.unchecked(".git", "%d file versions in the history are larger than %d MiB", h.large, maxFile>>20)
	}
}

type historyScan struct {
	*Report
	git           *repository
	exclude       []string
	seen          map[objectID]bool
	bytes         int64
	broken, large int
	stop          bool
}

func (h *historyScan) tree(c *commit, id objectID, dir string, depth int) {
	if h.seen[id] || h.stop {
		return
	}
	h.seen[id] = true
	if depth > maxDepth {
		h.broken++
		return
	}
	kind, data, err := h.git.object(id)
	if err != nil || kind != typeTree {
		h.broken++
		return
	}
	entries, err := parseTree(data)
	if err != nil {
		h.broken++
		return
	}
	for _, e := range entries {
		name := path.Join(dir, e.name)
		if e.mode == "40000" {
			if !skipped[e.name] && !excluded(name, h.exclude) {
				h.tree(c, e.id, name, depth+1)
			}
			continue
		}
		if !strings.HasPrefix(e.mode, "100") || h.seen[e.id] || excluded(name, h.exclude) {
			continue
		}
		h.seen[e.id] = true
		if h.Versions++; h.Versions > maxVersions || h.bytes > maxHistoryBytes {
			h.unchecked(".git", "the history is too large; it was read up to commit %s", c.id)
			h.stop = true
			return
		}
		_, data, err := h.git.object(e.id)
		switch {
		case errors.Is(err, errTooLarge), err == nil && len(data) > maxFile && textOf(data) != nil:
			h.large++
		case err != nil:
			h.broken++
		case len(data) <= maxFile:
			h.bytes += int64(len(data))
			h.text(data, name, c, true)
		}
	}
}

// --- the list of findings that somebody has looked at ---

const knownHead = "# Secrets that were looked at. Each line: fingerprint, then the reason.\n"

// ReadKnown reads such a list. A line without a reason is refused, because
// nobody can check it later.
func ReadKnown(file string) (map[string]string, error) {
	f, err := os.Open(file)
	if err != nil {
		return nil, errors.New("the list of known findings cannot be opened")
	}
	defer f.Close()
	out := map[string]string{}
	s := bufio.NewScanner(f)
	for n := 1; s.Scan(); n++ {
		line := strings.TrimSpace(strings.TrimPrefix(s.Text(), "\ufeff"))
		if line == "" || line[0] == '#' {
			continue
		}
		print, reason, _ := strings.Cut(line, " ")
		if len(print) != 20 || strings.Trim(print, "0123456789abcdef") != "" {
			return nil, fmt.Errorf("line %d of the list of known findings has no fingerprint", n)
		}
		if reason = strings.TrimSpace(reason); reason == "" {
			return nil, fmt.Errorf("line %d of the list of known findings has no reason", n)
		}
		if out[print] = reason; len(out) > 100000 {
			return nil, errors.New("the list of known findings is too long")
		}
	}
	if s.Err() != nil {
		return nil, errors.New("the list of known findings cannot be read")
	}
	return out, nil
}

// WriteKnown makes a list of the present findings. An existing file is kept.
func WriteKnown(file, reason string, findings []Finding) error {
	var b strings.Builder
	b.WriteString(knownHead)
	for _, f := range findings {
		fmt.Fprintf(&b, "%s %s (%s, %s)\n", f.Fingerprint, plain(reason), f.Title, f.Places[0].File)
	}
	out, err := os.OpenFile(file, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
	if err != nil {
		return errors.New("the list cannot be written; an existing one is never replaced")
	}
	_, err = out.WriteString(b.String())
	if closeErr := out.Close(); err == nil {
		err = closeErr
	}
	return err
}

// --- the commit hook ---

// InstallHook writes a pre-commit hook that runs the given program. It never
// replaces a hook.
func InstallHook(target, program string) (string, error) {
	root, err := os.OpenRoot(target)
	if err != nil {
		return "", errors.New("the folder cannot be opened")
	}
	defer root.Close()
	git, err := openRepository(root)
	if err != nil {
		return "", err
	}
	if git == nil {
		return "", errors.New("the folder is no Git project")
	}
	defer git.close()
	if strings.ContainsAny(program, "'\n\r") {
		return "", errors.New("the path of this program has a quote or a line break")
	}
	command := "'" + filepath.ToSlash(program) + "' scan secrets --staged ."
	settings := strings.ToLower(readSmall(git.common, "config"))
	if strings.Contains(settings, "hookspath") {
		return "", fmt.Errorf("this project keeps its hooks elsewhere (core.hooksPath); add this line to its pre-commit hook: %s", command)
	}
	if err := git.common.Mkdir("hooks", 0o755); err != nil && !errors.Is(err, fs.ErrExist) {
		return "", errors.New("the hooks folder cannot be made")
	}
	f, err := git.common.OpenFile("hooks/pre-commit", os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o755)
	if errors.Is(err, fs.ErrExist) {
		return "", fmt.Errorf("there is a pre-commit hook already; add this line to it: %s || exit 1", command)
	}
	if err != nil {
		return "", errors.New("the hook cannot be written")
	}
	_, err = fmt.Fprintf(f, "#!/bin/sh\n# Written by 1sec. Delete this file to take the check out again.\nexec %s\n", command)
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	return filepath.Join(git.common.Name(), "hooks", "pre-commit"), err
}
