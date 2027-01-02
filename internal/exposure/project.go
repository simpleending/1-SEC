package exposure

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
)

// Package is one package of a scanned project or image.
type Package struct {
	Component
	Files    []string `json:"files"`
	Dev      bool     `json:"dev,omitempty"`
	License  string   `json:"license,omitempty"`
	Registry string   `json:"registry,omitempty"`
	Hashes   []string `json:"hashes,omitempty"`

	// LicenseFrom says where the licence comes from, when it is not the file itself.
	LicenseFrom string `json:"license_from,omitempty"`
}

// ReadFile is one file whose packages were read.
type ReadFile struct {
	Path     string `json:"path"`
	Kind     string `json:"kind"`
	Packages int    `json:"packages"`
}

// Unchecked is something that the scan could not judge. An empty list of
// findings says nothing about it.
type Unchecked struct {
	Path   string `json:"path,omitempty"`
	Reason string `json:"reason"`

	// Weakness says that only known weaknesses are in doubt, and no hostile package.
	Weakness bool `json:"-"`
}

// Project is what one scan read. Nothing in the folder was run.
type Project struct {
	Name      string      `json:"name"`
	Artifact  string      `json:"artifact,omitempty"` // the digest of an image
	Platform  string      `json:"platform,omitempty"`
	Packages  []Package   `json:"packages"`
	Files     []ReadFile  `json:"files"`
	Unchecked []Unchecked `json:"unchecked"`
	Skipped   int         `json:"skipped_folders,omitempty"`
	Links     int         `json:"links_not_followed,omitempty"`
	// FromSystem counts packages of a language that came with a system package.
	FromSystem int `json:"covered_by_system_packages,omitempty"`

	// Direct lists the packages of npm and PyPI that project files name themselves.
	Direct []DirectPackage `json:"-"`

	// Workflows holds the build files of GitHub Actions, for the caller to check.
	Workflows map[string]string `json:"-"`

	byComponent map[Component]int
	full        bool
	installed   []string // folders with copies of packages, for their licences
}

const (
	maxProjectEntries  = 1_000_000
	maxProjectDepth    = 64
	maxLockFiles       = 5000
	maxUncheckedListed = 1000
	maxWorkflowFile    = 1 << 20
	maxProjectFile     = 4 << 20
)

// skippedFolders hold copies of other people's packages, already named in the
// lock files, or the data of other tools.
var skippedFolders = map[string]bool{
	"node_modules": true, ".git": true, ".hg": true, ".svn": true, "vendor": true, "bower_components": true,
	".venv": true, "venv": true, "site-packages": true, "__pycache__": true, ".tox": true, ".gradle": true, "target": true,
}

func (p *Project) unchecked(file, format string, args ...any) {
	if len(p.Unchecked) < maxUncheckedListed {
		p.Unchecked = append(p.Unchecked, Unchecked{Path: clean(file, 1024), Reason: fmt.Sprintf(format, args...)})
	} else if !p.full {
		p.full = true
		p.Unchecked = append(p.Unchecked, Unchecked{Reason: "more places than this list can hold were not checked"})
	}
}

// add takes over the packages of one file.
func (p *Project) add(file, kind string, v *inventory) {
	if p.byComponent == nil {
		p.byComponent = map[Component]int{}
	}
	file = clean(file, 1024)
	dropped := 0
	for _, c := range v.components {
		f := v.facts[c]
		i, known := p.byComponent[c]
		if !known {
			if len(p.Packages) >= maxTotal {
				dropped++
				continue
			}
			i = len(p.Packages)
			p.byComponent[c] = i
			p.Packages = append(p.Packages, Package{Component: c, Dev: f.dev, License: f.license, Registry: f.registry, Hashes: f.hashes})
		} else {
			old := &p.Packages[i]
			m := facts{old.Dev, old.License, old.Registry, old.Hashes}.merge(f, true)
			old.Dev, old.License, old.Registry, old.Hashes = m.dev, m.license, m.registry, m.hashes
		}
		if files := p.Packages[i].Files; !slices.Contains(files, file) && len(files) < 100 {
			p.Packages[i].Files = append(files, file)
		}
	}
	p.Files = append(p.Files, ReadFile{file, kind, len(v.components)})
	if v.unsupported > 0 {
		p.unchecked(file, "%d entries name no exact release of a public package (Git, a file, a range or another system)", v.unsupported)
	}
	if v.skipped > 0 {
		p.unchecked(file, "%d entries could not be read", v.skipped)
	}
	if dropped > 0 {
		p.unchecked(file, "%d packages are over the limit of %d", dropped, maxTotal)
	}
}

// ScanProject reads the lock files below a folder, or one lock file or SBOM.
// The folder is untrusted: links are not followed, every size is limited and
// nothing in it is run.
func ScanProject(target string, exclude []string) (*Project, error) {
	info, err := os.Stat(target)
	if err != nil {
		return nil, errors.New("the folder or file cannot be opened")
	}
	full, err := filepath.Abs(target)
	if err != nil {
		return nil, err
	}
	p := &Project{Name: clean(filepath.Base(full), 200), Unchecked: []Unchecked{}, Workflows: map[string]string{}}
	if info.Mode().IsRegular() {
		r, ok := readerFor(filepath.Base(full))
		if !ok && strings.HasSuffix(full, ".json") {
			r, ok = lockReader{kind: "SBOM", read: readSBOM}, true
		}
		if !ok {
			return nil, errors.New("this kind of file is not read; give a folder, a lock file or an SBOM in JSON")
		}
		data, err := readBounded(full, MaxDocument)
		if err != nil {
			return nil, err
		}
		p.readLock(filepath.Base(full), r, data)
		return p, p.finish()
	}
	if !info.IsDir() {
		return nil, errors.New("the target is no folder and no ordinary file")
	}
	// Files opened through the root cannot lead out of it, even when a link
	// takes the place of a file after it was listed.
	root, err := os.OpenRoot(full)
	if err != nil {
		return nil, errors.New("the folder cannot be opened")
	}
	defer root.Close()
	return p, p.walk(root, exclude)
}

func readSBOM(v *inventory, raw []byte) error {
	if v.cycloneDX(raw) == nil {
		return nil
	}
	*v = inventory{anyRegistry: true}
	if v.spdx(raw) != nil {
		return errors.New("document is neither CycloneDX 1.x nor SPDX 2.x JSON")
	}
	return nil
}

func (p *Project) walk(root *os.Root, exclude []string) error {
	entries, locks := 0, 0
	present := map[string]bool{}
	var open []string // files that may miss their lock
	err := fs.WalkDir(root.FS(), ".", func(name string, d fs.DirEntry, err error) error {
		if err != nil {
			p.unchecked(name, "it cannot be opened")
			if d != nil && d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if entries++; entries > maxProjectEntries {
			p.unchecked("", "the folder has more than %d entries; the rest was not read", maxProjectEntries)
			return fs.SkipAll
		}
		if slices.ContainsFunc(exclude, func(x string) bool { return name == x || strings.HasPrefix(name, x+"/") }) {
			p.Skipped++
			if d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			if name != "." && skippedFolders[d.Name()] {
				p.Skipped++
				switch d.Name() {
				case "node_modules", ".venv", "venv", "site-packages", "vendor":
					if len(p.installed) < maxInstalled {
						p.installed = append(p.installed, name)
					}
				}
				return fs.SkipDir
			}
			if strings.Count(name, "/") >= maxProjectDepth {
				p.unchecked(name, "the folder lies too deep")
				return fs.SkipDir
			}
			return nil
		}
		if d.Type()&(fs.ModeSymlink|fs.ModeIrregular) != 0 {
			p.Links++
		}
		r, lock := readerFor(name)
		flow := isWorkflow(name)
		why, unread := unreadLocks[d.Name()]
		_, needs := lockedBy[d.Name()]
		if !lock && !flow && !unread && !needs {
			return nil
		}
		if !d.Type().IsRegular() {
			p.unchecked(name, "it is a link or no ordinary file, so it was not opened")
			return nil
		}
		present[name] = true
		if locks++; locks > maxLockFiles {
			p.unchecked("", "the folder has more than %d package and build files; the rest was not read", maxLockFiles)
			return fs.SkipAll
		}
		switch {
		case unread:
			p.unchecked(name, "%s", why)
		case needs:
			open = append(open, name)
			if base := path.Base(name); base == "package.json" || base == "pyproject.toml" {
				if data, err := readInRoot(root, name, maxProjectFile); err == nil {
					p.readDirect(name, data)
				}
			}
		default:
			limit := int64(MaxDocument)
			if flow {
				limit = maxWorkflowFile
			}
			data, err := readInRoot(root, name, limit)
			if err != nil {
				p.unchecked(name, "%v", err)
			} else if flow {
				p.Workflows[name] = string(data)
			} else {
				p.readLock(name, r, data)
				if r.kind == "pip" {
					p.readDirect(name, data)
				}
			}
		}
		return nil
	})
	if err != nil {
		return errors.New("the folder cannot be read")
	}
	if len(p.Files) == 0 && len(p.Workflows) == 0 && len(open) == 0 && len(p.Unchecked) == 0 {
		p.unchecked("", "no lock file, SBOM or build file was found")
	}
	for _, name := range open {
		if !hasLock(present, name) && asksForPackages(root, name) {
			p.unchecked(name, "no lock file fixes its versions (%s)", strings.Join(lockedBy[path.Base(name)], ", "))
		}
	}
	return p.finish()
}

func hasLock(present map[string]bool, name string) bool {
	for dir := path.Dir(name); ; dir = path.Dir(dir) {
		for _, lock := range lockedBy[path.Base(name)] {
			if present[path.Join(dir, lock)] {
				return true
			}
		}
		if dir == "." {
			return false
		}
	}
}

// asksForPackages leaves out project files that need nothing from others.
func asksForPackages(root *os.Root, name string) bool {
	data, err := readInRoot(root, name, 1<<20)
	if err != nil {
		return true
	}
	switch path.Base(name) {
	case "package.json", "pyproject.toml", "Cargo.toml":
		return strings.Contains(strings.ToLower(string(data)), "dependencies")
	}
	return true
}

func isWorkflow(name string) bool {
	if !strings.HasSuffix(name, ".yml") && !strings.HasSuffix(name, ".yaml") {
		return false
	}
	dir, file := path.Split(name)
	return dir == ".github/workflows/" || strings.TrimSuffix(strings.TrimSuffix(file, ".yaml"), ".yml") == "action"
}

func readInRoot(root *os.Root, name string, limit int64) ([]byte, error) {
	info, err := root.Lstat(name)
	if err != nil || !info.Mode().IsRegular() { // opening a pipe would wait for ever
		return nil, errors.New("it cannot be opened")
	}
	if info.Size() > limit {
		return nil, fmt.Errorf("it is larger than %d MiB", limit>>20)
	}
	f, err := root.Open(name)
	if err != nil {
		return nil, errors.New("it cannot be opened")
	}
	defer f.Close()
	if info, err = f.Stat(); err != nil || !info.Mode().IsRegular() {
		return nil, errors.New("it cannot be opened")
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, errors.New("it cannot be read")
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("it is larger than %d MiB", limit>>20)
	}
	return data, nil
}

func (p *Project) readLock(name string, r lockReader, data []byte) {
	v := &inventory{anyRegistry: true}
	err := r.read(v, data)
	if err == nil {
		err = v.finish()
	}
	if err != nil {
		p.unchecked(name, "%v", err)
		return
	}
	p.add(name, r.kind, v)
	for _, note := range []string{r.note, v.note} {
		if note != "" {
			p.unchecked(name, "%s", note)
		}
	}
}

func (p *Project) finish() error {
	slices.SortStableFunc(p.Packages, func(a, b Package) int {
		return strings.Compare(a.identity()+"\x00"+a.Version, b.identity()+"\x00"+b.Version)
	})
	p.byComponent = nil
	return nil
}

// Ecosystems lists the OSV names of the data that the packages need.
func (p *Project) Ecosystems() (out []string) {
	for i := range p.Packages {
		if name := osvName(p.Packages[i].Scope); name != "" && !slices.Contains(out, name) {
			out = append(out, name)
		}
	}
	slices.Sort(out)
	return out
}
