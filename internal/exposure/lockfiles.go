package exposure

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// facts is what a lock file says about a package beside its name and version.
type facts struct {
	dev      bool
	license  string   // as written in the file, or ""
	registry string   // the host, when it is not the public registry
	hashes   []string // "sha256:<hex>"
}

// merge joins two entries of one package. It is for development only when
// every entry says so.
func (f facts) merge(g facts, seen bool) facts {
	if !seen {
		return g
	}
	f.dev = f.dev && g.dev
	if f.license == "" {
		f.license = g.license
	}
	if f.registry == "" {
		f.registry = g.registry
	}
	for _, h := range g.hashes {
		if !slices.Contains(f.hashes, h) && len(f.hashes) < maxHashes {
			f.hashes = append(slices.Clone(f.hashes), h)
		}
	}
	return f
}

const (
	maxHashes   = 64
	maxYAML     = 16 << 20
	maxNesting  = 64
	maxTextLine = 1 << 20
)

var hashSizes = map[string]int{"md5": 16, "sha1": 20, "sha256": 32, "sha384": 48, "sha512": 64}

func hexHash(kind, text string) []string {
	if raw, err := hex.DecodeString(text); err != nil || len(raw) != hashSizes[kind] || len(raw) == 0 {
		return nil
	}
	return []string{kind + ":" + strings.ToLower(text)}
}

// integrityHashes reads the form of npm, such as "sha512-<base64> sha1-<base64>".
func integrityHashes(text string) (out []string) {
	for _, part := range strings.Fields(text) {
		kind, value, _ := strings.Cut(part, "-")
		value, _, _ = strings.Cut(value, "?")
		if raw, err := base64.StdEncoding.DecodeString(value); err == nil {
			out = append(out, hexHash(kind, hex.EncodeToString(raw))...)
		}
	}
	return out
}

// pairHash reads the form of Python tools, "sha256:<hex>".
func pairHash(text string) []string {
	kind, value, _ := strings.Cut(text, ":")
	return hexHash(kind, value)
}

// licenseText reads the forms that lock files use. A list means a choice.
func licenseText(raw json.RawMessage) string {
	var one string
	if json.Unmarshal(raw, &one) == nil {
		return clean(one, 400)
	}
	var object struct {
		Type string `json:"type"`
	}
	if json.Unmarshal(raw, &object) == nil && object.Type != "" {
		return clean(object.Type, 400)
	}
	var list []json.RawMessage
	if json.Unmarshal(raw, &list) != nil || len(list) == 0 || len(list) > 32 {
		return ""
	}
	var all []string
	for _, item := range list {
		if item[0] == '[' {
			return ""
		}
		text := licenseText(item)
		if text == "" {
			return ""
		}
		if strings.Contains(text, " ") && len(list) > 1 {
			text = "(" + text + ")"
		}
		all = append(all, text)
	}
	return strings.Join(all, " OR ")
}

// --- npm, Yarn, pnpm and Bun ---

type npmFacts struct {
	Dev         bool            `json:"dev"`
	DevOptional bool            `json:"devOptional"`
	License     json.RawMessage `json:"license"`
	Integrity   string          `json:"integrity"`
}

func (n npmFacts) facts(registry string) facts {
	return facts{dev: n.Dev || n.DevOptional, license: licenseText(n.License), registry: registry, hashes: integrityHashes(n.Integrity)}
}

type npmV1 struct {
	Version      string           `json:"version"`
	Resolved     string           `json:"resolved"`
	Dependencies map[string]npmV1 `json:"dependencies"`
	npmFacts
}

func (v *inventory) npmV1(list map[string]npmV1, depth int) error {
	if depth > maxNesting {
		return errors.New("npm lockfile nests packages too deeply")
	}
	for name, p := range list {
		version := p.Version
		if alias, ok := strings.CutPrefix(version, "npm:"); ok {
			name, version = splitAt(alias)
		}
		registry, ok := v.npmRegistry(p.Resolved)
		if ok && startsWithDigit(version) {
			v.addWith(Component{Scope: "npm", Name: name, Version: version}, p.npmFacts.facts(registry))
		} else {
			v.unsupported++
		}
		if err := v.npmV1(p.Dependencies, depth+1); err != nil {
			return err
		}
	}
	return nil
}

// npmRegistry says where a package comes from. ok is false for a Git address, a
// file, or a download that is no registry.
func (v *inventory) npmRegistry(resolved string) (registry string, ok bool) {
	if resolved == "" || strings.HasPrefix(resolved, "https://registry.npmjs.org/") || strings.HasPrefix(resolved, "https://registry.yarnpkg.com/") {
		return "", true
	}
	u, err := url.Parse(resolved)
	if !v.anyRegistry || err != nil || u.Scheme != "https" && u.Scheme != "http" || u.Host == "" || !strings.Contains(u.Path, "/-/") && !strings.Contains(u.Path, "/download/") {
		return "", false
	}
	return clean(u.Host, 128), true
}

func startsWithDigit(s string) bool { return s != "" && s[0] >= '0' && s[0] <= '9' }

// splitAt splits "name@version" and keeps the "@" of a scope.
func splitAt(s string) (name, version string) {
	if i := strings.LastIndexByte(s, '@'); i > 0 {
		return s[:i], s[i+1:]
	}
	return s, ""
}

// yarn reads the classic text form and the newer one that looks like YAML.
func (v *inventory) yarn(text string) error {
	berry := strings.Contains(text, "\n__metadata:")
	if !berry && !strings.Contains(text, "# yarn lockfile v1") {
		return errors.New("document is not a Yarn lockfile")
	}
	var key string
	fields := map[string]string{}
	flush := func() {
		defer clear(fields)
		if key == "" || key == "__metadata" {
			return
		}
		spec, _, _ := strings.Cut(key, ",")
		name, want := splitYarn(strings.Trim(strings.TrimSpace(spec), `"`))
		if fields["version"] == "" {
			v.skipped++
			return
		}
		if !berry {
			if alias, ok := strings.CutPrefix(want, "npm:"); ok {
				name, _ = splitAt(alias)
			}
			registry, ok := v.npmRegistry(fields["resolved"])
			if !ok {
				v.unsupported++
				return
			}
			v.addWith(Component{Scope: "npm", Name: name, Version: fields["version"]}, facts{registry: registry, hashes: integrityHashes(fields["integrity"])})
			return
		}
		name, from := splitYarn(fields["resolution"])
		switch {
		case strings.HasPrefix(from, "workspace:"), strings.HasPrefix(from, "link:"), strings.HasPrefix(from, "portal:"):
			return // the project itself
		case strings.HasPrefix(from, "npm:"), strings.HasPrefix(from, "patch:"+name+"@npm"):
			v.addWith(Component{Scope: "npm", Name: name, Version: fields["version"]}, facts{})
		default:
			v.unsupported++
		}
	}
	err := eachLine(text, func(line string) {
		trimmed := strings.TrimSpace(line)
		switch {
		case trimmed == "" || trimmed[0] == '#':
		case line[0] != ' ':
			flush()
			key = strings.TrimSuffix(trimmed, ":")
		case strings.HasPrefix(line, "  ") && line[2] != ' ':
			name, value, ok := strings.Cut(trimmed, " ")
			if name = strings.TrimSuffix(name, ":"); ok && fields[name] == "" {
				fields[name] = strings.Trim(strings.TrimSpace(value), `"`)
			}
		}
	})
	flush()
	return err
}

// splitYarn splits "name@range". The range can hold an "@" itself.
func splitYarn(s string) (name, want string) {
	if s == "" {
		return "", ""
	}
	if i := strings.IndexByte(s[1:], '@'); i >= 0 {
		return s[:i+1], s[i+2:]
	}
	return s, ""
}

func (v *inventory) pnpm(raw []byte) error {
	var doc struct {
		Version  any `yaml:"lockfileVersion"`
		Packages map[string]struct {
			Name       string `yaml:"name"`
			Version    string `yaml:"version"`
			Dev        *bool  `yaml:"dev"`
			Resolution struct {
				Integrity string `yaml:"integrity"`
				Tarball   string `yaml:"tarball"`
				Type      string `yaml:"type"`
				Directory string `yaml:"directory"`
			} `yaml:"resolution"`
		} `yaml:"packages"`
	}
	err := readYAML(raw, &doc)
	if version, bad := strconv.ParseFloat(fmt.Sprint(doc.Version), 64); err != nil || bad != nil || version < 5 {
		return errors.New("document is not a pnpm lockfile")
	}
	for key, p := range doc.Packages {
		name, version := pnpmKey(key)
		if p.Name != "" && p.Version != "" {
			name, version = p.Name, p.Version
		}
		from := p.Resolution
		if from.Directory != "" {
			continue // a folder of the project
		}
		registry, ok := v.npmRegistry(from.Tarball)
		if from.Type != "" || !ok || !startsWithDigit(version) || name == "" {
			v.unsupported++
			continue
		}
		v.addWith(Component{Scope: "npm", Name: name, Version: version}, facts{dev: p.Dev != nil && *p.Dev, registry: registry, hashes: integrityHashes(from.Integrity)})
	}
	return nil
}

// pnpmKey reads "name@1.0.0", "/name@1.0.0(peer@2)" and the older "/name/1.0.0_peer".
func pnpmKey(key string) (name, version string) {
	key, _, _ = strings.Cut(key, "(")
	key = strings.TrimPrefix(key, "/")
	i := strings.LastIndexByte(key, '/')
	version, _, _ = strings.Cut(key[i+1:], "_")
	if i < 0 || !startsWithDigit(version) || strings.Contains(version, "@") {
		return splitAt(key)
	}
	name = key[:i]
	if host, rest, ok := strings.Cut(name, "/"); ok && strings.Contains(host, ".") && !strings.HasPrefix(host, "@") {
		name = rest
	}
	return name, version
}

func (v *inventory) bun(raw []byte) error {
	var doc struct {
		Version  *int                         `json:"lockfileVersion"`
		Packages map[string][]json.RawMessage `json:"packages"`
	}
	if decodeOne(plainJSON(raw), &doc) != nil || doc.Version == nil || doc.Packages == nil {
		return errors.New("document is not a Bun text lockfile")
	}
	for _, entry := range doc.Packages {
		var id, last string
		if len(entry) == 0 || json.Unmarshal(entry[0], &id) != nil {
			v.skipped++
			continue
		}
		name, version := splitYarn(id)
		switch {
		case strings.HasPrefix(version, "workspace:"), strings.HasPrefix(version, "link:"):
			continue
		case !startsWithDigit(version):
			v.unsupported++
			continue
		}
		_ = json.Unmarshal(entry[len(entry)-1], &last)
		v.addWith(Component{Scope: "npm", Name: name, Version: version}, facts{hashes: integrityHashes(last)})
	}
	return nil
}

// plainJSON takes comments and commas before a closing bracket out of JSON.
func plainJSON(in []byte) []byte {
	out := make([]byte, 0, len(in))
	comma := -1 // place of a comma that may be one too many
	for i := 0; i < len(in); i++ {
		c := in[i]
		switch {
		case c == '"':
			end := i + 1
			for end < len(in) && in[end] != '"' {
				if in[end] == '\\' {
					end++
				}
				end++
			}
			end = min(end+1, len(in))
			out = append(out, in[i:end]...)
			i, comma = end-1, -1
			continue
		case c == '/' && i+1 < len(in) && in[i+1] == '/':
			for i < len(in) && in[i] != '\n' {
				i++
			}
			continue
		case c == '/' && i+1 < len(in) && in[i+1] == '*':
			end := bytes.Index(in[i+2:], []byte("*/"))
			if end < 0 {
				return out
			}
			i += end + 3
			continue
		case c == ' ' || c == '\t' || c == '\r' || c == '\n':
		case c == ',':
			comma = len(out)
		case (c == ']' || c == '}') && comma >= 0:
			out[comma] = ' '
			comma = -1
		default:
			comma = -1
		}
		out = append(out, c)
	}
	return out
}

// --- Python ---

var tomlText = regexp.MustCompile(`^([A-Za-z0-9_-]+)\s*=\s*(?:"([^"\\]*)"|'([^']*)')\s*(?:#.*)?$`)

// tomlPackages reads the lock files of Poetry, uv, PDM and pylock. Their tools
// write them with one value in a line, so no full TOML reader is needed.
func (v *inventory) tomlPackages(text string) error {
	var fields map[string]string
	var hashes []string
	var table string
	found := false
	flush := func() {
		if fields == nil {
			return
		}
		name, version, source := fields["name"], fields["version"], fields["source"]
		registry, local, other := "", false, fields["git"] != "" || fields["url"] != "" && fields["type"] != "legacy" || fields["path"] != ""
		for _, word := range []string{"virtual", "editable", "directory", "path"} {
			local = local || strings.HasPrefix(source, word+" =")
		}
		for _, word := range []string{"git", "url"} {
			other = other || strings.HasPrefix(source, word+" =")
		}
		switch fields["type"] {
		case "directory", "file", "git", "url":
			other = true
		}
		for _, at := range []string{fields["url"], strings.TrimPrefix(source, "registry = "), fields["index"]} {
			if u, err := url.Parse(strings.Trim(at, `"`)); !other && err == nil && u.Host != "" && u.Host != "pypi.org" && u.Host != "files.pythonhosted.org" {
				registry = clean(u.Host, 128)
			}
		}
		switch {
		case local:
		case other:
			v.unsupported++
		case name == "" || version == "":
			v.skipped++
		default:
			v.addWith(Component{Scope: "pypi", Name: packageName("pypi", name), Version: version}, facts{dev: fields["category"] == "dev", registry: registry, hashes: hashes})
		}
	}
	err := eachLine(text, func(line string) {
		line = strings.TrimSpace(line)
		switch {
		case line == "[[package]]" || line == "[[packages]]":
			flush()
			fields, hashes, table, found = map[string]string{}, nil, "", true
		case strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") && !strings.ContainsAny(line, "{,"):
			table = strings.Trim(line, "[] ")
			if !strings.HasPrefix(table, "package") {
				flush()
				fields = nil
			}
		case fields == nil:
		default:
			for _, h := range anyHash.FindAllString(line, maxHashes) {
				if len(hashes) < maxHashes {
					hashes = append(hashes, pairHash(strings.Trim(h, `"'`))...)
				}
			}
			if table != "" && table != "package.source" && table != "packages.vcs" && table != "packages.directory" && table != "packages.archive" {
				return
			}
			switch table {
			case "packages.vcs", "packages.directory", "packages.archive":
				fields["git"] = "yes"
			}
			if m := tomlText.FindStringSubmatch(line); m != nil {
				if _, twice := fields[m[1]]; !twice {
					fields[m[1]] = m[2] + m[3]
				}
			} else if rest, ok := strings.CutPrefix(line, "source = {"); ok {
				fields["source"] = strings.TrimSpace(strings.TrimSuffix(rest, "}"))
			}
		}
	})
	flush()
	if err != nil || !found {
		return errors.New("document is not a Python lockfile")
	}
	return nil
}

var anyHash = regexp.MustCompile(`["'](sha256|sha384|sha512):[0-9a-f]+["']`)

func (v *inventory) pipfile(raw []byte) error {
	type pkg struct {
		Version  string   `json:"version"`
		Hashes   []string `json:"hashes"`
		Editable bool     `json:"editable"`
		Path     string   `json:"path"`
		Index    string   `json:"index"`
	}
	var doc struct {
		Meta struct {
			Sources []struct {
				Name string `json:"name"`
				URL  string `json:"url"`
			} `json:"sources"`
		} `json:"_meta"`
		Default map[string]pkg `json:"default"`
		Develop map[string]pkg `json:"develop"`
	}
	if decodeOne(raw, &doc) != nil || doc.Default == nil {
		return errors.New("document is not a Pipfile lockfile")
	}
	hosts := map[string]string{}
	for _, s := range doc.Meta.Sources {
		if u, err := url.Parse(s.URL); err == nil && u.Host != "pypi.org" {
			hosts[s.Name] = clean(u.Host, 128)
		}
	}
	for i, list := range []map[string]pkg{doc.Default, doc.Develop} {
		for name, p := range list {
			version, ok := strings.CutPrefix(p.Version, "==")
			if !ok {
				if p.Path == "" {
					v.unsupported++
				}
				continue
			}
			f := facts{dev: i == 1, registry: hosts[p.Index]}
			for _, h := range p.Hashes[:min(len(p.Hashes), maxHashes)] {
				f.hashes = append(f.hashes, pairHash(h)...)
			}
			v.addWith(Component{Scope: "pypi", Name: packageName("pypi", name), Version: version}, f)
		}
	}
	return nil
}

// --- Go ---

func (v *inventory) goMod(text string) error {
	type module struct{ name, version string }
	var modules []module
	replaced := map[string]module{}
	block, found := "", false
	goVersion, toolchain := "", ""
	err := eachLine(text, func(line string) {
		line, _, _ = strings.Cut(line, "//")
		w := strings.Fields(line)
		if len(w) == 0 {
			return
		}
		for i := range w {
			w[i] = strings.Trim(w[i], "\"`")
		}
		verb := block
		if block == "" {
			verb, w = w[0], w[1:]
			if len(w) == 1 && w[0] == "(" {
				block = verb
				return
			}
		} else if w[0] == ")" {
			block = ""
			return
		}
		switch {
		case verb == "module":
			found = true
		case verb == "go" && len(w) == 1:
			goVersion = w[0]
		case verb == "toolchain" && len(w) == 1:
			toolchain = strings.TrimPrefix(w[0], "go")
		case verb == "require" && len(w) == 2:
			modules = append(modules, module{w[0], w[1]})
		case verb == "require":
			v.skipped++
		case verb == "replace":
			at := slices.Index(w, "=>")
			if at < 1 || at > 2 || len(w) < at+2 {
				v.skipped++
				return
			}
			to := module{name: w[at+1]}
			if len(w) > at+2 {
				to.version = w[at+2]
			}
			replaced[strings.Join(w[:at], "@")] = to
		}
	})
	if err != nil || !found {
		return errors.New("document is not a go.mod file")
	}
	for _, m := range modules {
		to, ok := replaced[m.name+"@"+m.version]
		if !ok {
			to, ok = replaced[m.name]
		}
		if ok {
			if to.version == "" {
				v.unsupported++ // a folder on this computer
				continue
			}
			m = to
		}
		v.add(Component{Scope: "go", Name: m.name, Version: m.version})
	}
	// "go 1.24" names a language, and the newest patch of it builds the program.
	// Only a full number names a release of the standard library.
	if toolchain == "" && strings.Count(goVersion, ".") == 2 {
		toolchain = goVersion
	}
	if n, err := compareGoSemver(goVersion, "1.17"); goVersion == "" || err == nil && n < 0 {
		v.note = "a go.mod for a Go version before 1.17 does not name the packages that other packages bring along"
	}
	if startsWithDigit(toolchain) {
		v.add(Component{Scope: "go", Name: "stdlib", Version: toolchain})
	}
	return nil
}

// --- Ruby ---

var gemLine = regexp.MustCompile(`^    ([A-Za-z0-9][A-Za-z0-9._-]*) \(([^()\s]+)\)$`)

func (v *inventory) gemfile(text string) error {
	section, registry, found := "", "", false
	err := eachLine(text, func(line string) {
		line = strings.TrimRight(line, " \r")
		if line != "" && line[0] != ' ' {
			section, registry = line, ""
			found = found || line == "GEM"
			return
		}
		if at, ok := strings.CutPrefix(line, "  remote: "); ok && section == "GEM" {
			if u, err := url.Parse(at); err == nil && u.Host != "rubygems.org" {
				registry = clean(u.Host, 128)
			}
			return
		}
		m := gemLine.FindStringSubmatch(line)
		switch {
		case m == nil:
		case section == "GEM":
			version, _, _ := strings.Cut(m[2], "-") // the rest names the platform
			v.addWith(Component{Scope: "rubygems", Name: m[1], Version: version}, facts{registry: registry})
		case section == "GIT":
			v.unsupported++
		}
	})
	if err != nil || !found {
		return errors.New("document is not a Bundler lockfile")
	}
	return nil
}

// --- Java ---

func (v *inventory) gradle(text string) error {
	found := false
	err := eachLine(text, func(line string) {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "empty=") || strings.HasPrefix(line, "# This is a Gradle generated file") {
			found = true
		}
		if line == "" || line[0] == '#' || strings.HasPrefix(line, "empty=") {
			return
		}
		id, uses, _ := strings.Cut(line, "=")
		p := strings.Split(id, ":")
		if len(p) != 3 {
			v.skipped++
			return
		}
		found = true
		dev := uses != ""
		for use := range strings.SplitSeq(uses, ",") {
			dev = dev && strings.HasPrefix(strings.ToLower(use), "test")
		}
		v.addWith(Component{Scope: "maven", Name: p[0] + ":" + p[1], Version: p[2]}, facts{dev: dev})
	})
	if err != nil || !found {
		return errors.New("document is not a Gradle lockfile")
	}
	return nil
}

type pomDependency struct {
	Group    string `xml:"groupId"`
	Artifact string `xml:"artifactId"`
	Version  string `xml:"version"`
	Scope    string `xml:"scope"`
}

var pomProperty = regexp.MustCompile(`\$\{([^${}]+)\}`)

// pom reads the packages that a pom.xml names with their version. Everything
// these bring along is only known to Maven, which is not called.
func (v *inventory) pom(raw []byte) error {
	var doc struct {
		XMLName xml.Name `xml:"project"`
		Group   string   `xml:"groupId"`
		Version string   `xml:"version"`
		Parent  struct {
			Group   string `xml:"groupId"`
			Version string `xml:"version"`
		} `xml:"parent"`
		Properties struct {
			List []struct {
				XMLName xml.Name
				Value   string `xml:",chardata"`
			} `xml:",any"`
		} `xml:"properties"`
		Dependencies []pomDependency `xml:"dependencies>dependency"`
		Managed      []pomDependency `xml:"dependencyManagement>dependencies>dependency"`
	}
	d := xml.NewDecoder(bytes.NewReader(raw))
	d.CharsetReader = func(_ string, in io.Reader) (io.Reader, error) { return in, nil }
	if d.Decode(&doc) != nil {
		return errors.New("document is not a pom.xml file")
	}
	firstOf := func(a, b string) string {
		if a != "" {
			return a
		}
		return b
	}
	known := map[string]string{"project.version": firstOf(doc.Version, doc.Parent.Version), "project.groupId": firstOf(doc.Group, doc.Parent.Group), "project.parent.version": doc.Parent.Version}
	for _, p := range doc.Properties.List {
		if value := strings.TrimSpace(p.Value); len(value) <= 256 {
			known[p.XMLName.Local] = value
		}
	}
	fill := func(s string) string {
		s = strings.TrimSpace(s)
		for range 8 {
			if !strings.Contains(s, "${") || len(s) > 1024 {
				break
			}
			s = pomProperty.ReplaceAllStringFunc(s, func(m string) string { return known[m[2:len(m)-1]] })
		}
		return s
	}
	if len(doc.Dependencies) > maxComponents || len(doc.Managed) > maxComponents {
		return errors.New("the pom.xml file names too many packages")
	}
	managed := map[string]string{}
	for _, p := range doc.Managed {
		managed[fill(p.Group)+":"+fill(p.Artifact)] = fill(p.Version)
	}
	for _, p := range doc.Dependencies {
		name := fill(p.Group) + ":" + fill(p.Artifact)
		version := firstOf(fill(p.Version), managed[name])
		// A range leaves the choice to Maven. "[1.2]" is exact.
		if inner, ok := strings.CutPrefix(version, "["); ok && strings.HasSuffix(inner, "]") && !strings.Contains(inner, ",") {
			version = strings.TrimSuffix(inner, "]")
		}
		if strings.ContainsAny(version, "[](),${}") || version == "LATEST" || version == "RELEASE" {
			version = ""
		}
		v.addWith(Component{Scope: "maven", Name: name, Version: version}, facts{dev: strings.TrimSpace(p.Scope) == "test"})
	}
	return nil
}

// --- .NET ---

func (v *inventory) nuget(raw []byte) error {
	var doc struct {
		Version    *int `json:"version"`
		Frameworks map[string]map[string]struct {
			Type     string `json:"type"`
			Resolved string `json:"resolved"`
			Hash     string `json:"contentHash"`
		} `json:"dependencies"`
	}
	if decodeOne(raw, &doc) != nil || doc.Version == nil || doc.Frameworks == nil {
		return errors.New("document is not a NuGet lockfile")
	}
	for _, list := range doc.Frameworks {
		for name, p := range list {
			if p.Type == "Project" {
				continue
			}
			v.addWith(Component{Scope: "nuget", Name: packageName("nuget", name), Version: p.Resolved}, facts{hashes: integrityHashes("sha512-" + p.Hash)})
		}
	}
	return nil
}

func eachLine(text string, each func(string)) error {
	s := bufio.NewScanner(strings.NewReader(text))
	s.Buffer(nil, maxTextLine)
	for s.Scan() {
		each(strings.TrimRight(s.Text(), "\r"))
	}
	return s.Err()
}

func readYAML(raw []byte, out any) error {
	if len(raw) > maxYAML {
		return errors.New("the YAML file is too large")
	}
	return yaml.Unmarshal(raw, out)
}

// lockReader reads one kind of file in a project.
type lockReader struct {
	kind string
	read func(*inventory, []byte) error
	// note is a limit that holds for every file of this kind.
	note string
}

func textLock(read func(*inventory, string) error) func(*inventory, []byte) error {
	return func(v *inventory, raw []byte) error {
		return read(v, string(bytes.TrimPrefix(raw, []byte("\xef\xbb\xbf"))))
	}
}

var lockReaders = map[string]lockReader{
	"package-lock.json":           {kind: "npm", read: (*inventory).npm},
	"npm-shrinkwrap.json":         {kind: "npm", read: (*inventory).npm},
	"yarn.lock":                   {kind: "Yarn", read: textLock((*inventory).yarn)},
	"pnpm-lock.yaml":              {kind: "pnpm", read: (*inventory).pnpm},
	"bun.lock":                    {kind: "Bun", read: (*inventory).bun},
	"poetry.lock":                 {kind: "Poetry", read: textLock((*inventory).tomlPackages)},
	"uv.lock":                     {kind: "uv", read: textLock((*inventory).tomlPackages)},
	"pdm.lock":                    {kind: "PDM", read: textLock((*inventory).tomlPackages)},
	"pylock.toml":                 {kind: "pylock", read: textLock((*inventory).tomlPackages)},
	"Pipfile.lock":                {kind: "Pipenv", read: (*inventory).pipfile},
	"go.mod":                      {kind: "Go", read: textLock((*inventory).goMod)},
	"Gemfile.lock":                {kind: "Bundler", read: textLock((*inventory).gemfile)},
	"gems.locked":                 {kind: "Bundler", read: textLock((*inventory).gemfile)},
	"gradle.lockfile":             {kind: "Gradle", read: textLock((*inventory).gradle)},
	"buildscript-gradle.lockfile": {kind: "Gradle", read: textLock((*inventory).gradle)},
	"pom.xml":                     {kind: "Maven", read: (*inventory).pom, note: "only packages that this file names itself were checked, not what they bring along"},
	"packages.lock.json":          {kind: "NuGet", read: (*inventory).nuget},
	"composer.lock":               {kind: "Composer", read: (*inventory).composer},
	"Cargo.lock":                  {kind: "Cargo", read: textLock((*inventory).cargo)},
}

var requirementsFile = regexp.MustCompile(`(?i)^(requirements[\w.-]*|[\w.-]*requirements)\.txt$`)

// readerFor picks the reader for a file by its name.
func readerFor(file string) (lockReader, bool) {
	name := path.Base(file)
	if r, ok := lockReaders[name]; ok {
		return r, true
	}
	lower := strings.ToLower(name)
	switch {
	case requirementsFile.MatchString(name), path.Base(path.Dir(file)) == "requirements" && strings.HasSuffix(lower, ".txt"):
		return lockReader{kind: "pip", read: textLock((*inventory).pip)}, true
	case lower == "bom.json" || strings.HasSuffix(lower, ".cdx.json"):
		return lockReader{kind: "CycloneDX", read: (*inventory).cycloneDX}, true
	case strings.HasSuffix(lower, ".spdx.json"):
		return lockReader{kind: "SPDX", read: (*inventory).spdx}, true
	}
	return lockReader{}, false
}

// unreadLocks are lock files that no reader here understands.
var unreadLocks = map[string]string{
	"bun.lockb": "the binary form of Bun is not read; save it as text with Bun itself", "mix.lock": "Elixir is not read", "pubspec.lock": "Dart is not read",
	"Package.resolved": "Swift is not read", "Podfile.lock": "CocoaPods is not read", "conan.lock": "Conan is not read", "packages.config": "this old NuGet form is not read",
	"renv.lock": "R is not read", "stack.yaml.lock": "Haskell is not read", "deno.lock": "Deno is not read", "gradle-dependencies.lock": "this Gradle form is not read",
}

// lockedBy names the files that fix the versions of a project file. Without
// one of them next to it or above it, nobody knows what gets installed.
var lockedBy = map[string][]string{
	"package.json": {"package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock", "bun.lockb"},
	"Cargo.toml":   {"Cargo.lock"}, "composer.json": {"composer.lock"}, "Gemfile": {"Gemfile.lock"}, "gems.rb": {"gems.locked"},
	"Pipfile": {"Pipfile.lock"}, "pyproject.toml": {"poetry.lock", "uv.lock", "pdm.lock", "pylock.toml", "requirements.txt"},
	"build.gradle": {"gradle.lockfile"}, "build.gradle.kts": {"gradle.lockfile"},
}
