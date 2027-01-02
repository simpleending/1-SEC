package exposure

import (
	"archive/tar"
	"bytes"
	"cmp"
	"compress/gzip"
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// Most lock files name no licence. So the licence comes from the copy of the
// package on this computer, and only when the user wants it from the public
// registry. What neither of them says clearly stays unknown.

// Where a licence comes from, when it is not the file that names the package.
const (
	LicenseInstalled = "installed copy"
	LicenseText      = "text of the licence file"
	LicenseRegistry  = "registry"
)

const (
	maxLicenseNote   = 4 << 20 // one description of a package
	maxInstalled     = 1000    // folders with installed packages in one project
	maxInstalledRead = 200_000
	maxPomParents    = 8
	maxCrate         = 32 << 20
)

// said is what one place says about the licence of a package.
type said struct{ text, from string }

// clear says whether the answer settles the question.
func (s said) clear() bool { return s.text != "" && readLicense(s.text) != nil }

func readLimited(files fs.FS, name string, limit int64) ([]byte, error) {
	info, err := fs.Stat(files, name)
	if err != nil || !info.Mode().IsRegular() || info.Size() > limit {
		return nil, errors.New("it cannot be read")
	}
	f, err := files.Open(name)
	if err != nil {
		return nil, errors.New("it cannot be read")
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(data)) > limit {
		return nil, errors.New("it cannot be read")
	}
	return data, nil
}

// AddLicenses looks for the licences that the lock files leave open in the
// packages that are installed in the project or kept by the package managers of
// this user. target is the scanned folder, or "" when there is none. Nothing is
// run and nobody is asked.
func (p *Project) AddLicenses(target string) {
	p.addLicenses(target, packageStores())
}

// stores are the folders in which package managers keep what they fetched.
type stores struct{ python, goModules, cargo, nuget, maven, gradle string }

func packageStores() (s stores) {
	home, _ := os.UserHomeDir()
	under := func(name string, parts ...string) string {
		if base := os.Getenv(name); filepath.IsAbs(base) {
			return base
		}
		if home == "" {
			return ""
		}
		return filepath.Join(append([]string{home}, parts...)...)
	}
	if base := os.Getenv("VIRTUAL_ENV"); filepath.IsAbs(base) {
		s.python = base
	}
	s.goModules = os.Getenv("GOMODCACHE")
	if !filepath.IsAbs(s.goModules) {
		base := ""
		if list := filepath.SplitList(os.Getenv("GOPATH")); len(list) > 0 {
			base = list[0]
		}
		if !filepath.IsAbs(base) && home != "" {
			base = filepath.Join(home, "go")
		}
		if s.goModules = ""; base != "" {
			s.goModules = filepath.Join(base, "pkg", "mod")
		}
	}
	if base := under("CARGO_HOME", ".cargo"); base != "" {
		s.cargo = filepath.Join(base, "registry", "src")
	}
	s.nuget = under("NUGET_PACKAGES", ".nuget", "packages")
	if home != "" {
		s.maven = filepath.Join(home, ".m2", "repository")
	}
	if base := under("GRADLE_USER_HOME", ".gradle"); base != "" {
		s.gradle = filepath.Join(base, "caches", "modules-2", "files-2.1")
	}
	return s
}

func (p *Project) addLicenses(target string, at stores) {
	found := map[Component]said{}
	note := func(scope, name, version string, s said) {
		c := Component{Scope: scope, Name: packageName(scope, name), Version: version}
		if old := found[c]; s.text != "" && !old.clear() && (old.text == "" || s.clear()) {
			found[c] = s
		}
	}
	if len(p.installed) > 0 {
		if root, err := os.OpenRoot(target); err == nil {
			defer root.Close()
			left := maxInstalledRead
			for _, dir := range p.installed {
				switch path.Base(dir) {
				case "node_modules":
					installedNode(root.FS(), dir, 0, &left, note)
				case "vendor":
					vendoredGo(root.FS(), dir, note)
				default:
					installedPython(root.FS(), dir, &left, note)
				}
			}
		}
	}
	if at.python != "" {
		left := maxInstalledRead
		installedPython(os.DirFS(at.python), ".", &left, note)
	}
	open := func(dir string) fs.FS {
		if info, err := os.Stat(dir); dir == "" || err != nil || !info.IsDir() {
			return nil
		}
		return os.DirFS(dir)
	}
	goModules, cargo, nuget, maven, gradle := open(at.goModules), open(at.cargo), open(at.nuget), open(at.maven), open(at.gradle)
	var crates []string
	if cargo != nil {
		if list, err := fs.ReadDir(cargo, "."); err == nil {
			for _, e := range list[:min(len(list), 50)] {
				crates = append(crates, e.Name())
			}
		}
	}
	poms := &pomReader{get: func(group, artifact, version string) ([]byte, error) {
		return storedPom(maven, gradle, group, artifact, version)
	}}
	for i := range p.Packages {
		pkg := &p.Packages[i]
		if readLicense(pkg.License) != nil || pkg.Version == "" {
			continue
		}
		s := found[Component{Scope: pkg.Scope, Name: pkg.Name, Version: pkg.Version}]
		if !s.clear() {
			var other said
			switch pkg.Scope {
			case "go":
				if pkg.Name == "stdlib" {
					other = said{"BSD-3-Clause", ""} // the licence of Go itself
				} else if dir, ok := goFolder(pkg.Name, pkg.Version); ok && goModules != nil {
					other = said{folderLicense(goModules, dir), LicenseText}
				}
			case "crates.io":
				for _, index := range crates {
					if other = crateFolder(cargo, path.Join(index, pkg.Name+"-"+pkg.Version)); other.text != "" {
						break
					}
				}
			case "nuget":
				if nuget != nil {
					dir := path.Join(pkg.Name, strings.ToLower(nugetVersion(pkg.Version)))
					if data, err := readLimited(nuget, path.Join(dir, pkg.Name+".nuspec"), maxLicenseNote); err == nil {
						text, file := nuspecLicense(data)
						other = said{text, LicenseInstalled}
						if file {
							other = said{folderLicense(nuget, dir), LicenseText}
						}
					}
				}
			case "maven":
				if group, artifact, ok := strings.Cut(pkg.Name, ":"); ok && (maven != nil || gradle != nil) {
					text, _ := poms.license(group, artifact, pkg.Version)
					other = said{text, LicenseInstalled}
				}
			}
			if other.text != "" && (s.text == "" || other.clear()) {
				s = other
			}
		}
		pkg.take(s)
	}
}

// take keeps a better answer about the licence. Free words in the lock file stay
// when nothing clearer is known.
func (p *Package) take(s said) {
	if l := readLicense(s.text); l != nil {
		p.License, p.LicenseFrom = clean(l.String(), 400), s.from
	} else if s.text != "" && p.License == "" {
		p.License, p.LicenseFrom = clean(s.text, 400), s.from
	}
}

// --- npm ---

type nodeDescription struct {
	Name     string          `json:"name"`
	Version  string          `json:"version"`
	License  json.RawMessage `json:"license"`
	Licenses json.RawMessage `json:"licenses"` // packages from before 2014
}

func (d nodeDescription) license() string {
	return cmp.Or(licenseText(d.License), licenseText(d.Licenses))
}

// installedNode reads the packages in one node_modules folder and in those that
// lie inside its packages. pnpm keeps the real folders below .pnpm.
func installedNode(files fs.FS, dir string, depth int, left *int, note func(scope, name, version string, s said)) {
	entries, err := fs.ReadDir(files, dir)
	if err != nil || depth > 32 {
		return
	}
	for _, e := range entries {
		at := path.Join(dir, e.Name())
		if !e.IsDir() {
			continue
		}
		if *left--; *left < 0 {
			return
		}
		switch {
		case e.Name() == ".pnpm":
			inner, _ := fs.ReadDir(files, at)
			for _, i := range inner {
				if i.IsDir() && i.Name() != "node_modules" {
					installedNode(files, path.Join(at, i.Name(), "node_modules"), depth+1, left, note)
				}
			}
			continue
		case strings.HasPrefix(e.Name(), "."):
			continue
		case strings.HasPrefix(e.Name(), "@"):
			installedNode(files, at, depth+1, left, note)
			continue
		}
		if data, err := readLimited(files, path.Join(at, "package.json"), maxLicenseNote); err == nil {
			var doc nodeDescription
			if decodeOne(bytes.TrimPrefix(data, []byte("\xef\xbb\xbf")), &doc) == nil && doc.Name != "" {
				s := said{doc.license(), LicenseInstalled}
				if !s.clear() {
					if text := folderLicense(files, at); text != "" {
						s = said{text, LicenseText}
					}
				}
				note("npm", doc.Name, strings.TrimPrefix(doc.Version, "v"), s)
			}
		}
		if info, err := fs.Stat(files, path.Join(at, "node_modules")); err == nil && info.IsDir() {
			installedNode(files, path.Join(at, "node_modules"), depth+1, left, note)
		}
	}
}

// --- Python ---

// installedPython reads a virtual environment or a site-packages folder.
func installedPython(files fs.FS, dir string, left *int, note func(scope, name, version string, s said)) {
	places := []string{dir, path.Join(dir, "Lib", "site-packages")}
	if more, err := fs.Glob(files, path.Join(globText(dir), "lib*", "python*", "site-packages")); err == nil {
		places = append(places, more[:min(len(more), 10)]...)
	}
	for _, place := range places {
		entries, err := fs.ReadDir(files, place)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if !e.IsDir() || !strings.HasSuffix(e.Name(), ".dist-info") {
				continue
			}
			if *left--; *left < 0 {
				return
			}
			at := path.Join(place, e.Name())
			data, err := readLimited(files, path.Join(at, "METADATA"), maxLicenseNote)
			if err != nil {
				continue
			}
			d := readPythonNotes(data)
			s := d.license(LicenseInstalled)
			if !s.clear() {
				if text := cmp.Or(folderLicense(files, at), folderLicense(files, path.Join(at, "licenses"))); text != "" {
					s = said{text, LicenseText}
				}
			}
			note("pypi", d.name, d.version, s)
		}
	}
}

func globText(s string) string {
	return strings.NewReplacer(`\`, `\\`, "*", `\*`, "?", `\?`, "[", `\[`).Replace(s)
}

// pythonNotes is the part of a package description that names the licence.
type pythonNotes struct {
	name, version, expression, words string
	classifiers                      []string
}

func readPythonNotes(raw []byte) (d pythonNotes) {
	last := ""
	for line := range strings.Lines(string(raw)) {
		line = strings.TrimRight(line, "\r\n")
		if line == "" {
			break // the description follows
		}
		if line[0] == ' ' || line[0] == '\t' {
			if last == "License" && len(d.words) < maxLicenseText {
				d.words += "\n" + strings.TrimSpace(line)
			}
			continue
		}
		key, value, ok := strings.Cut(line, ":")
		if last = key; !ok {
			continue
		}
		value = strings.TrimSpace(value)
		switch key {
		case "Name":
			d.name = cmp.Or(d.name, value)
		case "Version":
			d.version = cmp.Or(d.version, value)
		case "License-Expression":
			d.expression = cmp.Or(d.expression, value)
		case "License":
			d.words = cmp.Or(d.words, value)
		case "Classifier":
			if len(d.classifiers) < 200 {
				d.classifiers = append(d.classifiers, value)
			}
		}
	}
	return d
}

// license takes the clearest field. Some packages put the whole text of the
// licence into the field for its name.
func (d pythonNotes) license(from string) said {
	if d.expression != "" {
		return said{d.expression, from}
	}
	words := strings.TrimSpace(d.words)
	if strings.Contains(words, "\n") || len(words) > 200 {
		if text := textLicense(words); text != "" {
			return said{text, LicenseText}
		}
		words, _, _ = strings.Cut(words, "\n")
	}
	if s := (said{words, from}); s.clear() {
		return s
	}
	var named []string
	for _, c := range d.classifiers {
		if c, ok := strings.CutPrefix(c, "License :: "); ok && c != "OSI Approved" {
			named = append(named, c[strings.LastIndex(c, ":")+1:])
		}
	}
	if len(named) == 1 {
		if s := (said{strings.TrimSpace(named[0]), from}); s.clear() || words == "" || strings.EqualFold(words, "unknown") {
			return s
		}
	}
	if strings.EqualFold(words, "unknown") {
		words = ""
	}
	return said{words, from}
}

// --- Go ---

// goFolder is the place of a module in the store of Go, which writes a capital
// letter as "!" and the small one.
func goFolder(name, version string) (string, bool) {
	var b strings.Builder
	for _, r := range name + "@" + version {
		if r >= 'A' && r <= 'Z' {
			b.WriteByte('!')
			r += 'a' - 'A'
		}
		b.WriteRune(r)
	}
	return b.String(), fs.ValidPath(b.String()) && !strings.ContainsAny(b.String(), `\:`)
}

// vendoredGo reads the copies of modules in the project itself. modules.txt says
// which version each of them has.
func vendoredGo(files fs.FS, dir string, note func(scope, name, version string, s said)) {
	data, err := readLimited(files, path.Join(dir, "modules.txt"), maxLicenseNote)
	if err != nil {
		return
	}
	for line := range strings.Lines(string(data)) {
		w := strings.Fields(line)
		if len(w) != 3 || w[0] != "#" { // a replaced module has more words
			continue
		}
		if at := path.Join(dir, w[1]); fs.ValidPath(at) {
			note("go", w[1], w[2], said{folderLicense(files, at), LicenseText})
		}
	}
}

// --- Rust ---

// crateFolder reads an unpacked Rust package.
func crateFolder(files fs.FS, dir string) said {
	if files == nil || !fs.ValidPath(dir) {
		return said{}
	}
	data, err := readLimited(files, path.Join(dir, "Cargo.toml"), maxLicenseNote)
	if err != nil {
		return said{}
	}
	if text := crateLicense(string(data)); text != "" {
		return said{text, LicenseInstalled}
	}
	return said{folderLicense(files, dir), LicenseText}
}

func crateLicense(text string) string {
	inside, found := false, ""
	_ = eachLine(text, func(line string) {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "[") {
			inside = line == "[package]"
		}
		if m := tomlText.FindStringSubmatch(line); inside && m != nil && m[1] == "license" && found == "" {
			found = m[2] + m[3]
		}
	})
	return found
}

// --- .NET ---

// nugetVersion leaves out the part behind "+", as the folders and addresses of
// NuGet do.
func nugetVersion(version string) string {
	version, _, _ = strings.Cut(version, "+")
	return version
}

// nuspecLicense reads the description of a .NET package. file means that the
// licence is a file inside the package.
func nuspecLicense(raw []byte) (text string, file bool) {
	var doc struct {
		Metadata struct {
			License struct {
				Kind string `xml:"type,attr"`
				Text string `xml:",chardata"`
			} `xml:"license"`
			URL string `xml:"licenseUrl"`
		} `xml:"metadata"`
	}
	d := xml.NewDecoder(bytes.NewReader(raw))
	d.CharsetReader = func(_ string, in io.Reader) (io.Reader, error) { return in, nil }
	if d.Decode(&doc) != nil {
		return "", false
	}
	m := doc.Metadata
	switch {
	case m.License.Kind == "expression":
		return strings.TrimSpace(m.License.Text), false
	case m.License.Kind == "file":
		return "", true
	case strings.TrimSpace(m.URL) != "":
		return cmp.Or(licenseAddress(m.URL), "see "+strings.TrimSpace(m.URL)), false
	}
	return "", false
}

// --- Java ---

// pomReader follows the parents of a Maven description until one names a
// licence, as Maven does.
type pomReader struct {
	get  func(group, artifact, version string) ([]byte, error)
	seen map[string]pomLicense
}

type pomLicense struct {
	text string
	err  error
}

func (r *pomReader) license(group, artifact, version string) (string, error) {
	var way []string
	out := pomLicense{}
	for range maxPomParents {
		id := group + ":" + artifact + ":" + version
		if known, ok := r.seen[id]; ok {
			out = known
			break
		}
		way = append(way, id)
		raw, err := r.get(group, artifact, version)
		if err != nil {
			out.err = err
			break
		}
		var doc struct {
			Licenses []struct {
				Name string `xml:"name"`
				URL  string `xml:"url"`
			} `xml:"licenses>license"`
			Parent struct {
				Group    string `xml:"groupId"`
				Artifact string `xml:"artifactId"`
				Version  string `xml:"version"`
			} `xml:"parent"`
		}
		d := xml.NewDecoder(bytes.NewReader(raw))
		d.CharsetReader = func(_ string, in io.Reader) (io.Reader, error) { return in, nil }
		if d.Decode(&doc) != nil {
			out.err = errors.New("its description cannot be read")
			break
		}
		if len(doc.Licenses) > 0 {
			var clear, words []string
			for _, l := range doc.Licenses[:min(len(doc.Licenses), 16)] {
				words = append(words, strings.Join(strings.Fields(l.Name), " "))
				if l := readLicense(cmp.Or(namedLicense(l.Name), licenseAddress(l.URL), l.Name)); l != nil {
					clear = append(clear, l.String())
				}
			}
			// Maven says that the user can choose between several.
			if out.text = strings.Join(slices.Compact(clear), " OR "); len(clear) < len(words) {
				out.text = strings.Join(words, "; ")
			}
			break
		}
		if group, artifact, version = strings.TrimSpace(doc.Parent.Group), strings.TrimSpace(doc.Parent.Artifact), strings.TrimSpace(doc.Parent.Version); artifact == "" {
			break
		}
	}
	if r.seen == nil {
		r.seen = map[string]pomLicense{}
	}
	for _, id := range way {
		r.seen[id] = out
	}
	return out.text, out.err
}

var mavenWord = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]*$`)

// pomPath is the place of a description below the top of a Maven repository.
func pomPath(group, artifact, version string) (string, bool) {
	if !mavenWord.MatchString(group) || !mavenWord.MatchString(artifact) || !mavenWord.MatchString(version) || strings.Contains(group, "..") {
		return "", false
	}
	return path.Join(strings.ReplaceAll(group, ".", "/"), artifact, version, artifact+"-"+version+".pom"), true
}

func storedPom(maven, gradle fs.FS, group, artifact, version string) ([]byte, error) {
	at, ok := pomPath(group, artifact, version)
	if !ok {
		return nil, errors.New("its name or version is unusual")
	}
	if maven != nil {
		if data, err := readLimited(maven, at, maxLicenseNote); err == nil {
			return data, nil
		}
	}
	if gradle != nil {
		dir := path.Join(group, artifact, version)
		sums, _ := fs.ReadDir(gradle, dir)
		for _, e := range sums[:min(len(sums), 20)] {
			if data, err := readLimited(gradle, path.Join(dir, e.Name(), path.Base(at)), maxLicenseNote); err == nil {
				return data, nil
			}
		}
	}
	return nil, errors.New("it is not on this computer")
}

// --- asking the registries ---

// AskLicenses asks the public registries for the licences that are still open.
// They learn the names and versions, so only an option may call this. Go has no
// registry that names licences.
func (p *Project) AskLicenses(ctx context.Context, r *Registries) {
	var ask []int
	elsewhere := 0
	for i := range p.Packages {
		pkg := &p.Packages[i]
		if readLicense(pkg.License) != nil || pkg.Version == "" {
			continue
		}
		switch pkg.Scope {
		case "npm", "pypi", "rubygems", "crates.io", "nuget", "maven":
			if pkg.Registry != "" {
				elsewhere++
			} else {
				ask = append(ask, i)
			}
		}
	}
	answers, errs := eachRelease(p, ask, func(pkg *Package) (said, error) { return r.license(ctx, pkg.Component) })
	for n, i := range ask {
		if errs[n] == nil {
			p.Packages[i].take(answers[n])
		}
	}
	p.noteFailures("the licence", ask, errs)
	if elsewhere > 0 {
		p.unchecked("", "the licence of %d releases is not known, because they come from a registry of your own, which is not asked", elsewhere)
	}
}

func (r *Registries) license(ctx context.Context, c Component) (said, error) {
	unusual := errors.New("its name or version is unusual")
	if !releaseVersion.MatchString(c.Version) || len(c.Name) > 256 || len(c.Version) > 256 {
		if c.Scope != "maven" {
			return said{}, unusual
		}
	}
	version := url.PathEscape(c.Version)
	switch c.Scope {
	case "npm":
		if !npmName.MatchString(c.Name) {
			return said{}, unusual
		}
		var doc nodeDescription
		version, _, _ := strings.Cut(c.Version, "+")
		err := r.short(ctx, r.npm+"/"+strings.Replace(c.Name, "/", "%2f", 1)+"/"+url.PathEscape(version), &doc)
		return said{doc.license(), LicenseRegistry}, err
	case "pypi":
		if !gemName.MatchString(c.Name) {
			return said{}, unusual
		}
		var doc struct {
			Info struct {
				Expression  string   `json:"license_expression"`
				License     string   `json:"license"`
				Classifiers []string `json:"classifiers"`
			} `json:"info"`
		}
		err := r.short(ctx, r.pypi+"/pypi/"+c.Name+"/"+version+"/json", &doc)
		return pythonNotes{expression: doc.Info.Expression, words: doc.Info.License, classifiers: doc.Info.Classifiers}.license(LicenseRegistry), err
	case "rubygems":
		if !gemName.MatchString(c.Name) {
			return said{}, unusual
		}
		var doc struct {
			Licenses []string `json:"licenses"`
		}
		err := r.short(ctx, r.gems+"/api/v2/rubygems/"+c.Name+"/versions/"+version+".json", &doc)
		// Several names can mean all of them or a choice, so they stay words.
		return said{strings.Join(doc.Licenses, ", "), LicenseRegistry}, err
	case "crates.io":
		if !gemName.MatchString(c.Name) {
			return said{}, unusual
		}
		return r.crate(ctx, c.Name, c.Version)
	case "nuget":
		if !gemName.MatchString(c.Name) {
			return said{}, unusual
		}
		name := strings.ToLower(c.Name)
		data, err := r.file(ctx, r.nuget+"/v3-flatcontainer/"+name+"/"+url.PathEscape(strings.ToLower(nugetVersion(c.Version)))+"/"+name+".nuspec")
		if err != nil {
			return said{}, err
		}
		text, file := nuspecLicense(data)
		if file {
			text = "see the licence file in the package"
		}
		return said{text, LicenseRegistry}, nil
	}
	group, artifact, _ := strings.Cut(c.Name, ":")
	poms := &pomReader{get: func(group, artifact, version string) ([]byte, error) {
		at, ok := pomPath(group, artifact, version)
		if !ok {
			return nil, unusual
		}
		return r.parents.load(at, func() ([]byte, error) { return r.file(ctx, r.maven+"/maven2/"+at) })
	}}
	text, err := poms.license(group, artifact, c.Version)
	return said{text, LicenseRegistry}, err
}

func (r *Registries) file(ctx context.Context, address string) ([]byte, error) {
	answer, err := r.ask(ctx, http.MethodGet, address)
	if err != nil {
		return nil, err
	}
	defer answer.Body.Close()
	data, err := io.ReadAll(io.LimitReader(answer.Body, maxLicenseNote+1))
	if err != nil || len(data) > maxLicenseNote {
		return nil, errors.New("the answer of the registry cannot be read")
	}
	return data, nil
}

// crate reads the description at the start of a Rust package. The interface of
// crates.io allows one question a second, the files have no such limit.
func (r *Registries) crate(ctx context.Context, name, version string) (said, error) {
	answer, err := r.ask(ctx, http.MethodGet, r.crates+"/crates/"+name+"/"+url.PathEscape(name+"-"+version+".crate"))
	if err != nil {
		return said{}, err
	}
	defer answer.Body.Close()
	broken := errors.New("the answer of the registry cannot be read")
	z, err := gzip.NewReader(io.LimitReader(answer.Body, maxCrate))
	if err != nil {
		return said{}, broken
	}
	t := tar.NewReader(io.LimitReader(z, 8*maxCrate))
	for {
		h, err := t.Next()
		if err != nil {
			return said{}, broken
		}
		if path.Clean(h.Name) != name+"-"+version+"/Cargo.toml" {
			continue
		}
		data, err := io.ReadAll(io.LimitReader(t, maxLicenseNote))
		if err != nil {
			return said{}, broken
		}
		return said{cmp.Or(crateLicense(string(data)), "see the licence file in the package"), LicenseRegistry}, nil
	}
}

// LicenseCount says how many packages are under one licence.
type LicenseCount struct {
	License  string   `json:"license"` // "" when it is not known
	Packages int      `json:"packages"`
	Examples []string `json:"examples,omitempty"`
}

// CountLicenses sums up the licences, the most frequent first and the unknown
// ones last. Words that leave a doubt count as unknown.
func (p *Project) CountLicenses() []LicenseCount {
	at := map[string]int{}
	out := []LicenseCount{}
	for i := range p.Packages {
		pkg := &p.Packages[i]
		name, example := "", EcosystemName(pkg.Scope)+" "+pkg.Name+" "+pkg.Version
		if l := readLicense(pkg.License); l != nil {
			name = l.String()
		} else if pkg.License != "" {
			example += fmt.Sprintf(" (%q)", pkg.License)
		}
		n, ok := at[name]
		if !ok {
			n = len(out)
			at[name] = n
			out = append(out, LicenseCount{License: name})
		}
		if out[n].Packages++; len(out[n].Examples) < 5 {
			out[n].Examples = append(out[n].Examples, example)
		}
	}
	slices.SortStableFunc(out, func(a, b LicenseCount) int {
		if (a.License == "") != (b.License == "") {
			if a.License == "" {
				return 1
			}
			return -1
		}
		return cmp.Or(b.Packages-a.Packages, strings.Compare(a.License, b.License))
	})
	return out
}
