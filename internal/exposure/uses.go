package exposure

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	gotoken "go/token"
	"io/fs"
	"maps"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"unicode"
)

// How the source of a project uses a package with a finding.
const (
	// UseFunction: the source names a function that the advisory calls weak.
	UseFunction = "weak_function"
	// UsePackage: the source imports the weak part, or the package where the
	// advisory names no part.
	UsePackage = "imported"
	// UseOther: the source imports only parts that the advisory does not name.
	UseOther = "other_parts"
	// UseNone: no import was seen. Another package may still use it.
	UseNone = "no_import_seen"
)

// Use says where the source of a project uses a package. It is a hint for the
// order of work and never a reason to leave a finding out.
type Use struct {
	State     string   `json:"state"`
	Places    []string `json:"places,omitempty"` // file:line, the first few
	Functions []string `json:"functions,omitempty"`
}

// weakImport is a part of a Go module that an advisory names.
type weakImport struct {
	Path    string   `json:"path"`
	Symbols []string `json:"symbols,omitempty"`
}

const (
	maxSourceFiles  = 200_000
	maxSourceFile   = 4 << 20
	maxSourceTotal  = 4 << 30
	maxMentions     = 200_000
	maxUsePlaces    = 5
	maxWeakImports  = 200
	maxWeakSymbols  = 2000
	stdlibComponent = "stdlib"
)

func goWord(s string) bool { return token(s, 256) && !strings.ContainsAny(s, " \t") }

// goImports reads the weak parts of a Go advisory. Other lists write something
// else into this field, and a field that cannot be read must not cost the record.
func goImports(raw json.RawMessage) (out []weakImport) {
	var list []weakImport
	if len(raw) == 0 || json.Unmarshal(raw, &list) != nil {
		return nil
	}
	for _, w := range list[:min(len(list), maxWeakImports)] {
		if !goWord(w.Path) {
			continue
		}
		w.Symbols = slices.DeleteFunc(slices.Clone(w.Symbols[:min(len(w.Symbols), maxWeakSymbols)]), func(s string) bool { return !goWord(s) })
		out = append(out, w)
	}
	return out
}

// weakParts finds what the advisories behind a finding say about the weak parts.
func weakParts(advisories []Advisory) func(f *ProjectFinding) []weakImport {
	byID := map[string][]weakImport{}
	for i := range advisories {
		a := &advisories[i]
		for _, p := range a.Affected {
			if len(p.Imports) == 0 {
				continue
			}
			for _, id := range append([]string{a.ID}, a.Aliases...) {
				byID[p.Name+"\x00"+id] = append(byID[p.Name+"\x00"+id], p.Imports...)
			}
		}
	}
	return func(f *ProjectFinding) (out []weakImport) {
		if f.Scope != "go" {
			return nil
		}
		for _, id := range append([]string{f.ID}, f.Aliases...) {
			for _, w := range byID[f.Name+"\x00"+id] {
				at := slices.IndexFunc(out, func(o weakImport) bool { return o.Path == w.Path })
				if at < 0 {
					out = append(out, weakImport{Path: w.Path})
					at = len(out) - 1
				}
				for _, s := range w.Symbols {
					if !slices.Contains(out[at].Symbols, s) {
						out[at].Symbols = append(out[at].Symbols, s)
					}
				}
			}
		}
		return out
	}
}

// sourceKinds tells the language of a file by its ending.
var sourceKinds = map[string]string{
	".go": "go", ".py": "pypi", ".rs": "crates.io",
	".js": "npm", ".jsx": "npm", ".mjs": "npm", ".cjs": "npm", ".ts": "npm", ".tsx": "npm", ".mts": "npm", ".cts": "npm", ".vue": "npm", ".svelte": "npm",
}

// mention is one import, with the functions of it that a Go file names.
type mention struct {
	name, file string
	line       int
	calls      map[string]int // name to line
}

type sources struct {
	wanted   map[string]map[string]bool // language, then names that matter
	goPaths  map[string]bool            // weak parts of the Go standard library
	folders  map[string]map[string]bool // language, then folders with source
	mentions map[string][]mention
	count    int
	full     bool
	unread   int
}

// AddUses looks for imports of the packages with findings in the source below
// target. Nothing is run, and nothing is left out of the findings.
func (r *Report) AddUses(target string, exclude []string) error {
	s := &sources{wanted: map[string]map[string]bool{}, goPaths: map[string]bool{}, folders: map[string]map[string]bool{}, mentions: map[string][]mention{}}
	languages := slices.Collect(maps.Values(sourceKinds))
	for i := range r.Findings {
		f := &r.Findings[i]
		if !slices.Contains(languages, f.Scope) {
			continue
		}
		if s.wanted[f.Scope] == nil {
			s.wanted[f.Scope] = map[string]bool{}
		}
		if f.Scope == "go" && f.Name == stdlibComponent {
			for _, w := range f.weak {
				s.goPaths[w.Path] = true
			}
			continue
		}
		for _, name := range importNames(f.Scope, f.Name) {
			s.wanted[f.Scope][name] = true
		}
	}
	if len(s.wanted) == 0 {
		return nil
	}
	info, err := os.Stat(target)
	if err != nil || !info.IsDir() {
		return errors.New("--usage needs the folder of the project, not one file")
	}
	full, err := filepath.Abs(target)
	if err != nil {
		return err
	}
	root, err := os.OpenRoot(full)
	if err != nil {
		return errors.New("the folder cannot be opened")
	}
	defer root.Close()
	if err := s.walk(root, exclude); err != nil {
		return err
	}
	modules := []string{}
	for i := range r.Packages {
		if r.Packages[i].Scope == "go" && r.Packages[i].Name != stdlibComponent {
			modules = append(modules, r.Packages[i].Name)
		}
	}
	for i := range r.Findings {
		r.Findings[i].Use = s.use(&r.Findings[i], modules)
	}
	if s.full {
		r.UsageNotes = append(r.UsageNotes, "the source is larger than what is read here, so an import may be missing")
	}
	if s.unread > 0 {
		r.UsageNotes = append(r.UsageNotes, fmt.Sprintf("%d source files could not be read", s.unread))
	}
	return nil
}

func (s *sources) walk(root *os.Root, exclude []string) error {
	files, total := 0, int64(0)
	err := fs.WalkDir(root.FS(), ".", func(name string, d fs.DirEntry, err error) error {
		if err != nil {
			s.unread++
			if d != nil && d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if slices.ContainsFunc(exclude, func(x string) bool { return name == x || strings.HasPrefix(name, x+"/") }) {
			if d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			if name != "." && skippedFolders[d.Name()] || strings.Count(name, "/") >= maxProjectDepth {
				return fs.SkipDir
			}
			return nil
		}
		language := sourceKinds[path.Ext(name)]
		if s.wanted[language] == nil || !d.Type().IsRegular() {
			return nil
		}
		if files++; files > maxSourceFiles || total > maxSourceTotal || s.count > maxMentions {
			s.full = true
			return fs.SkipAll
		}
		data, err := readInRoot(root, name, maxSourceFile)
		if err != nil {
			s.unread++
			return nil
		}
		total += int64(len(data))
		if s.folders[language] == nil {
			s.folders[language] = map[string]bool{}
		}
		for dir := path.Dir(name); !s.folders[language][dir]; dir = path.Dir(dir) {
			s.folders[language][dir] = true
		}
		if language == "go" {
			s.goFile(name, data)
		} else {
			s.textFile(language, name, data)
		}
		return nil
	})
	if err != nil {
		return errors.New("the source cannot be read")
	}
	return nil
}

var (
	scriptImport = regexp.MustCompile(`(?:\bfrom\s*|\bimport\s*\(?\s*|\brequire\s*\(\s*)["']([^"'\s]{1,214})["']`)
	pythonImport = regexp.MustCompile(`(?m)^[ \t]*(?:from[ \t]+([A-Za-z_][\w.]*)[ \t]+import\b|import[ \t]+([A-Za-z_][\w., \t]*))`)
	rustImport   = regexp.MustCompile(`\b(?:extern\s+crate\s+([a-z_][a-z0-9_]*)|([a-z_][a-z0-9_]*)\s*::|use\s+([a-z_][a-z0-9_]*)\s*(?:;|as\b))`)
)

func (s *sources) textFile(language, file string, data []byte) {
	find := map[string]*regexp.Regexp{"npm": scriptImport, "pypi": pythonImport, "crates.io": rustImport}[language]
	line, counted := 1, 0
	looked, comment := 0, false // comment: the line around looked begins as one
	seen := map[string]bool{}
	for _, at := range find.FindAllSubmatchIndex(data, -1) {
		start := 2
		for at[start] < 0 {
			start += 2
		}
		text := string(data[at[start]:at[start+1]])
		line += bytes.Count(data[counted:at[start]], []byte{'\n'})
		counted = at[start]
		// The start of a line is looked at once. A packed file has thousands of imports in one line.
		if begin := looked + bytes.LastIndexByte(data[looked:at[0]], '\n') + 1; begin > looked || looked == 0 {
			comment = beginsAsComment(data[begin:at[0]], language)
		}
		looked = at[0]
		if comment || language == "crates.io" && insideRustPath(data[:at[start]]) {
			continue
		}
		for _, name := range s.importedNames(language, text) {
			if !seen[name] { // the first place in a file is enough
				seen[name] = true
				s.add(language, mention{name: name, file: file, line: line})
			}
		}
	}
}

// beginsAsComment gets the start of a line. Comments of several lines are not
// followed; an import in one of them counts as seen.
func beginsAsComment(start []byte, language string) bool {
	start = bytes.TrimSpace(start)
	return language != "pypi" && (bytes.HasPrefix(start, []byte("//")) || bytes.HasPrefix(start, []byte("*")) || bytes.HasPrefix(start, []byte("/*")))
}

// insideRustPath tells whether a name is a part of something else, such as time
// in std::time::Duration or in use std::{io, time::Duration}.
func insideRustPath(before []byte) bool {
	before = bytes.TrimRight(before[max(0, len(before)-4096):], " \t\r\n")
	part := func(text []byte) bool { // not ::time, which begins at the top
		name, ok := bytes.CutSuffix(text, []byte("::"))
		return ok && len(name) > 0 && (name[len(name)-1] == '_' || name[len(name)-1] == '>' || unicode.IsLetter(rune(name[len(name)-1])) || unicode.IsDigit(rune(name[len(name)-1])))
	}
	if part(before) || bytes.HasSuffix(before, []byte(".")) && !bytes.HasSuffix(before, []byte("..")) {
		return true
	}
	depth := 0
	for i := len(before) - 1; i >= 0; i-- {
		switch before[i] {
		case ';':
			return false
		case '}':
			depth++
		case '{':
			if depth--; depth < 0 {
				if part(bytes.TrimRight(before[:i], " \t\r\n")) {
					return true
				}
				depth = 0 // use {std::{time::Duration}}
			}
		}
	}
	return false
}

// importedNames gives the wanted names that the text of an import stands for.
func (s *sources) importedNames(language, text string) (out []string) {
	wanted := s.wanted[language]
	switch language {
	case "npm":
		if strings.HasPrefix(text, ".") || strings.HasPrefix(text, "/") {
			return nil
		}
		parts := strings.SplitN(text, "/", 3)
		name := parts[0]
		if strings.HasPrefix(name, "@") && len(parts) > 1 {
			name += "/" + parts[1]
		}
		if wanted[name] {
			out = append(out, name)
		}
	case "pypi":
		for part := range strings.SplitSeq(text, ",") {
			words := strings.Fields(part) // "a.b as c"
			if len(words) == 0 {
				continue
			}
			for name := words[0]; name != ""; {
				if wanted[name] {
					out = append(out, name)
				}
				at := strings.LastIndexByte(name, '.')
				name = name[:max(at, 0)]
			}
		}
	default:
		if wanted[text] {
			out = append(out, text)
		}
	}
	return out
}

func (s *sources) add(language string, m mention) {
	if s.count++; s.count <= maxMentions {
		s.mentions[language] = append(s.mentions[language], m)
	}
}

func (s *sources) goFile(file string, data []byte) {
	set := gotoken.NewFileSet()
	head, _ := parser.ParseFile(set, file, data, parser.ImportsOnly)
	if head == nil {
		s.unread++
		return
	}
	wanted := func(spec *ast.ImportSpec) string {
		name := strings.Trim(spec.Path.Value, "\"`")
		if s.goPaths[name] {
			return name
		}
		for dir := name; dir != "." && dir != "/"; dir = path.Dir(dir) {
			if s.wanted["go"][dir] {
				return name
			}
		}
		return ""
	}
	if !slices.ContainsFunc(head.Imports, func(spec *ast.ImportSpec) bool { return wanted(spec) != "" }) {
		return
	}
	// What stands before a mistake in the file is still there.
	whole, _ := parser.ParseFile(set, file, data, parser.SkipObjectResolution)
	if whole == nil {
		whole = head
	}
	called := map[string]map[string]int{} // word before the dot, then the name after it
	ast.Inspect(whole, func(n ast.Node) bool {
		if sel, ok := n.(*ast.SelectorExpr); ok {
			if before, ok := sel.X.(*ast.Ident); ok {
				if called[before.Name] == nil {
					called[before.Name] = map[string]int{}
				}
				if _, known := called[before.Name][sel.Sel.Name]; !known {
					called[before.Name][sel.Sel.Name] = set.Position(sel.Pos()).Line
				}
			}
		}
		return true
	})
	for _, spec := range head.Imports {
		name := wanted(spec)
		if name == "" {
			continue
		}
		m := mention{name: name, file: file, line: set.Position(spec.Pos()).Line, calls: map[string]int{}}
		for _, word := range goPackageNames(spec, name) {
			for function, line := range called[word] {
				m.calls[function] = line
			}
		}
		s.add("go", m)
	}
}

// goPackageNames guesses the word that stands before the dot, because only the
// imported package itself knows its name.
func goPackageNames(spec *ast.ImportSpec, name string) []string {
	if spec.Name != nil {
		return []string{spec.Name.Name}
	}
	last := path.Base(name)
	if digits := strings.TrimPrefix(last, "v"); digits != last && digits != "" && strings.Trim(digits, "0123456789") == "" && strings.Contains(name, "/") {
		last = path.Base(path.Dir(name))
	}
	last, _, _ = strings.Cut(last, ".v") // gopkg.in/yaml.v3
	out := []string{last}
	for _, other := range []string{strings.TrimPrefix(last, "go-"), strings.TrimSuffix(last, "-go"), strings.ReplaceAll(last, "-", "")} {
		if !slices.Contains(out, other) {
			out = append(out, other)
		}
	}
	return out
}

// pythonNames are the import names of packages that are called otherwise.
var pythonNames = map[string][]string{
	"ansible-core": {"ansible"}, "apache-airflow": {"airflow"}, "apache-libcloud": {"libcloud"}, "apache-superset": {"superset"}, "attrs": {"attr", "attrs"},
	"azure-core": {"azure.core"}, "azure-identity": {"azure.identity"}, "azure-storage-blob": {"azure.storage.blob"}, "beautifulsoup4": {"bs4"},
	"discord-py": {"discord"}, "django-allauth": {"allauth"}, "django-anymail": {"anymail"}, "django-axes": {"axes"}, "django-ckeditor": {"ckeditor", "ckeditor_uploader"},
	"django-cors-headers": {"corsheaders"}, "django-debug-toolbar": {"debug_toolbar"}, "django-filter": {"django_filters"}, "django-grappelli": {"grappelli"},
	"django-helpdesk": {"helpdesk"}, "django-mfa2": {"mfa"}, "django-mptt": {"mptt"}, "django-oauth-toolkit": {"oauth2_provider"}, "django-storages": {"storages"},
	"django-tinymce": {"tinymce"}, "django-two-factor-auth": {"two_factor"}, "djangorestframework": {"rest_framework"},
	"djangorestframework-simplejwt": {"rest_framework_simplejwt"}, "dnspython": {"dns"}, "flask-reuploaded": {"flask_uploads"},
	"flask-security-too": {"flask_security"}, "fonttools": {"fontTools"}, "gitpython": {"git"}, "google-api-core": {"google.api_core"},
	"google-auth": {"google.auth", "google.oauth2"}, "google-cloud-storage": {"google.cloud.storage"}, "grpcio": {"grpc"}, "ipython": {"IPython"}, "markdown-it-py": {"markdown_it"},
	"matrix-synapse": {"synapse"}, "msgpack-python": {"msgpack"}, "mysql-connector-python": {"mysql.connector"}, "mysqlclient": {"MySQLdb"},
	"onnxruntime-gpu": {"onnxruntime"}, "opencv-contrib-python": {"cv2"}, "opencv-contrib-python-headless": {"cv2"}, "opencv-python": {"cv2"},
	"opencv-python-headless": {"cv2"}, "paho-mqtt": {"paho"}, "paste": {"paste"}, "pdfminer-six": {"pdfminer"}, "pillow": {"PIL"}, "protobuf": {"google.protobuf"},
	"psycopg-binary": {"psycopg"}, "psycopg2-binary": {"psycopg2"}, "pycrypto": {"Crypto"}, "pycryptodome": {"Crypto"}, "pycryptodomex": {"Cryptodome"},
	"pygithub": {"github"}, "pyinstaller": {"PyInstaller"}, "pyjwt": {"jwt"}, "pymdown-extensions": {"pymdownx"}, "pymongo": {"pymongo", "bson", "gridfs"},
	"pynacl": {"nacl"}, "pyopenssl": {"OpenSSL"}, "pypdf2": {"PyPDF2"}, "pysaml2": {"saml2"}, "pyserial": {"serial"}, "pysocks": {"socks"},
	"python-dateutil": {"dateutil"}, "python-docx": {"docx"}, "python-dotenv": {"dotenv"}, "python-engineio": {"engineio"}, "python-gnupg": {"gnupg"},
	"python-jose": {"jose"}, "python-json-logger": {"pythonjsonlogger"}, "python-keystoneclient": {"keystoneclient"}, "python-ldap": {"ldap"},
	"python-magic": {"magic"}, "python-multipart": {"multipart", "python_multipart"}, "python-socketio": {"socketio"}, "python3-saml": {"onelogin.saml2"},
	"pyxdg": {"xdg"}, "pyyaml": {"yaml"}, "pyzmq": {"zmq"}, "ruamel-yaml": {"ruamel.yaml"}, "scikit-image": {"skimage"}, "scikit-learn": {"sklearn"},
	"setuptools": {"setuptools", "pkg_resources"}, "snowflake-connector-python": {"snowflake.connector"}, "tensorflow-cpu": {"tensorflow"},
	"tensorflow-gpu": {"tensorflow"}, "websocket-client": {"websocket"},
}

// importNames are the names under which a package is imported.
func importNames(scope, name string) []string {
	switch scope {
	case "pypi":
		name = strings.ToLower(strings.NewReplacer("_", "-", ".", "-").Replace(name))
		if known := pythonNames[name]; known != nil {
			return known
		}
		return []string{strings.ReplaceAll(name, "-", "_")}
	case "crates.io":
		return []string{strings.ReplaceAll(strings.ToLower(name), "-", "_")}
	}
	return []string{name}
}

// base is the folder whose source belongs to a lock file: its own, or the next
// one above that holds source of this language.
func (s *sources) base(language, file string) (string, bool) {
	for dir := path.Dir(file); ; dir = path.Dir(dir) {
		if s.folders[language][dir] {
			return dir, true
		}
		if dir == "." || dir == "/" {
			return "", false
		}
	}
}

// use is nil where nothing can be said: another language, or no source here.
func (s *sources) use(f *ProjectFinding, modules []string) *Use {
	if s.wanted[f.Scope] == nil || f.Scope == "go" && f.Name == stdlibComponent && len(f.weak) == 0 {
		return nil
	}
	var bases []string
	for _, file := range f.Files {
		if dir, ok := s.base(f.Scope, file); ok {
			bases = append(bases, dir)
		}
	}
	if len(bases) == 0 {
		return nil
	}
	names := importNames(f.Scope, f.Name)
	use := &Use{State: UseNone}
	rank := map[string]int{UseNone: 0, UseOther: 1, UsePackage: 2, UseFunction: 3}
	note := func(state, file string, line int, function string) {
		if rank[state] < rank[use.State] {
			return
		}
		if rank[state] > rank[use.State] {
			use.State, use.Places, use.Functions = state, nil, nil
		}
		if place := fmt.Sprintf("%s:%d", clean(file, 1024), line); len(use.Places) < maxUsePlaces && !slices.Contains(use.Places, place) {
			use.Places = append(use.Places, place)
		}
		if function != "" && len(use.Functions) < maxUsePlaces && !slices.Contains(use.Functions, function) {
			use.Functions = append(use.Functions, function)
		}
	}
	for _, m := range s.mentions[f.Scope] {
		if !slices.ContainsFunc(bases, func(dir string) bool { return dir == "." || strings.HasPrefix(m.file, dir+"/") }) {
			continue
		}
		if f.Scope != "go" {
			if slices.Contains(names, m.name) {
				note(UsePackage, m.file, m.line, "")
			}
			continue
		}
		weak := slices.IndexFunc(f.weak, func(w weakImport) bool { return w.Path == m.name })
		if f.Name == stdlibComponent && weak < 0 || f.Name != stdlibComponent && moduleOf(m.name, modules) != f.Name {
			continue
		}
		switch {
		case len(f.weak) == 0:
			note(UsePackage, m.file, m.line, "")
		case weak < 0:
			note(UseOther, m.file, m.line, "")
		default:
			found := false
			for _, function := range f.weak[weak].Symbols { // in the order of the advisory
				if line, ok := m.calls[function]; ok {
					found = true
					note(UseFunction, m.file, line, path.Base(m.name)+"."+function)
				}
			}
			if !found {
				note(UsePackage, m.file, m.line, "")
			}
		}
	}
	return use
}

// moduleOf finds the module of an import: the longest name that it begins with.
func moduleOf(name string, modules []string) (best string) {
	for _, m := range modules {
		if (name == m || strings.HasPrefix(name, m+"/")) && len(m) > len(best) {
			best = m
		}
	}
	return best
}
