package exposure

import (
	"archive/tar"
	"archive/zip"
	"bufio"
	"bytes"
	"cmp"
	"compress/gzip"
	"crypto/md5"  // #nosec G501 -- dpkg lists files with it
	"crypto/sha1" // #nosec G505 -- apk lists files with it
	"crypto/sha256"
	"debug/buildinfo"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// Limits of one image. Tests make them small.
var (
	maxImageUnpacked = int64(64 << 30)
	maxImageJars     = int64(16 << 30) // and again from the Java archives in it
	maxImageProgram  = int64(256 << 20)
	maxImageKept     = int64(1 << 30)
)

const (
	maxImageEntries = 5_000_000
	maxImageLayers  = 1000
	maxImageText    = 64 << 20 // one package database
	maxJarDepth     = 2
	maxImageName    = 4096 // the longest path that Linux opens
)

// image is the file system that the layers make together, as far as it names
// packages.
type image struct {
	project *Project
	files   map[string]*imageFile
	dirs    map[string]int // how many kept files lie below a folder
	kept    int64
	read    int64
	jars    int64
	entries int

	longNames int
}

type imageFile struct {
	kind  string
	text  []byte            // a database of the system
	found *inventory        // packages of a language
	owned map[string]string // files that a system package brought, with their checksums
	sums  [3]string         // MD5, SHA-1 and SHA-256 of the contents
	why   string            // not read, and the reason
	note  string            // read, but not all of it
}

// ScanImage reads a saved container image: the file that "docker save" writes,
// or an OCI archive. Nothing in it is run or unpacked to the disk.
func ScanImage(target string) (*Project, error) {
	f, err := os.Open(target)
	if err != nil {
		return nil, errors.New("the image file cannot be opened")
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return nil, errors.New("the image is no ordinary file; save it with docker save -o image.tar <name>")
	}
	outer, err := indexTar(f, info.Size())
	if err != nil {
		return nil, err
	}
	layers, digest, err := imageLayers(f, outer)
	if err != nil {
		return nil, err
	}
	p := &Project{Name: clean(filepath.Base(target), 200), Artifact: digest, Unchecked: []Unchecked{}}
	im := &image{project: p, files: map[string]*imageFile{}, dirs: map[string]int{}}
	for i, name := range layers {
		at, ok := outer[name]
		if !ok {
			p.unchecked(name, "layer %d is not in the file", i+1)
			continue
		}
		if err := im.layer(io.NewSectionReader(f, at.offset, at.size)); err != nil {
			p.unchecked(name, "layer %d was not read to its end: %v", i+1, err)
		}
	}
	im.collect()
	return p, p.finish()
}

type tarPlace struct{ offset, size int64 }

// indexTar notes where each file of the outer archive lies, so that large
// layers are read in place.
func indexTar(f *os.File, size int64) (map[string]tarPlace, error) {
	head := make([]byte, 4)
	if _, err := f.ReadAt(head, 0); err == nil && head[0] == 0x1f && head[1] == 0x8b {
		return nil, errors.New("the image file is packed with gzip; unpack it first with gunzip")
	}
	out := map[string]tarPlace{}
	links := map[string]string{}
	in := io.NewSectionReader(f, 0, size)
	r := tar.NewReader(in)
	for {
		h, err := r.Next()
		if err == io.EOF {
			break
		}
		if err != nil || len(out) > 100_000 {
			return nil, errors.New("the file is no saved container image")
		}
		at, _ := in.Seek(0, io.SeekCurrent)
		name := path.Clean(h.Name)
		switch h.Typeflag {
		case tar.TypeReg:
			out[name] = tarPlace{at, h.Size}
		case tar.TypeSymlink: // older versions of Docker link equal layers
			links[name] = path.Join(path.Dir(name), h.Linkname)
		case tar.TypeLink:
			links[name] = path.Clean(h.Linkname)
		}
	}
	for name, to := range links {
		if at, ok := out[to]; ok {
			out[name] = at
		}
	}
	if len(out) == 0 {
		return nil, errors.New("the file is no saved container image")
	}
	return out, nil
}

// imageLayers reads which layers make the image, the lowest first.
func imageLayers(f *os.File, outer map[string]tarPlace) (layers []string, digest string, err error) {
	document := func(name string, out any) bool {
		at, ok := outer[name]
		if !ok || at.size > 16<<20 {
			return false
		}
		data, err := io.ReadAll(io.NewSectionReader(f, at.offset, at.size))
		return err == nil && decodeOne(data, out) == nil
	}
	var saved []struct {
		Config string
		Layers []string
	}
	if document("manifest.json", &saved) && len(saved) > 0 {
		if len(saved) > 1 {
			return nil, "", fmt.Errorf("the file holds %d images; save one at a time", len(saved))
		}
		config := strings.TrimSuffix(path.Base(saved[0].Config), ".json")
		if imageDigest("sha256:"+config) != "" {
			digest = "sha256:" + config
		}
		layers = saved[0].Layers
	} else {
		type descriptor struct {
			Media    string `json:"mediaType"`
			Digest   string `json:"digest"`
			Platform struct {
				OS   string `json:"os"`
				Arch string `json:"architecture"`
			} `json:"platform"`
		}
		var index struct {
			Manifests []descriptor `json:"manifests"`
			Layers    []descriptor `json:"layers"`
		}
		name := "index.json"
		for range 4 {
			index.Manifests, index.Layers = nil, nil
			if !document(name, &index) {
				return nil, "", errors.New("the file is no saved container image")
			}
			if index.Layers != nil {
				break
			}
			// Records about the build stand beside the image and have no system.
			index.Manifests = slices.DeleteFunc(index.Manifests, func(d descriptor) bool { return d.Platform.OS == "unknown" })
			if len(index.Manifests) != 1 {
				return nil, "", fmt.Errorf("the file holds %d images; save one at a time", len(index.Manifests))
			}
			digest = imageDigest(index.Manifests[0].Digest)
			name = blobPath(index.Manifests[0].Digest)
		}
		for _, l := range index.Layers {
			layers = append(layers, blobPath(l.Digest))
		}
	}
	if len(layers) == 0 || len(layers) > maxImageLayers {
		return nil, "", errors.New("the image has no layers or too many")
	}
	for i := range layers {
		layers[i] = path.Clean(layers[i])
	}
	return layers, digest, nil
}

func blobPath(digest string) string {
	kind, value, _ := strings.Cut(digest, ":")
	return "blobs/" + kind + "/" + value
}

var (
	errTooMuch = errors.New("the image unpacks to more than is allowed")
	errJars    = errors.New("the Java archives of this image unpack to more than is read, so it is not checked completely")
)

// counted stops at the limit for the whole image, whatever the archive claims.
type counted struct {
	r     io.Reader
	total *int64
}

func (c counted) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	if *c.total += int64(n); *c.total > maxImageUnpacked {
		return n, errTooMuch
	}
	return n, err
}

func (im *image) layer(in io.Reader) error {
	b := bufio.NewReaderSize(in, 1<<20)
	head, _ := b.Peek(4)
	var r io.Reader = b
	switch {
	case len(head) > 1 && head[0] == 0x1f && head[1] == 0x8b:
		z, err := gzip.NewReader(b)
		if err != nil {
			return errors.New("it is damaged")
		}
		r = z
	case bytes.Equal(head, []byte{0x28, 0xb5, 0x2f, 0xfd}):
		return errors.New("it is packed with zstd, which is not read here; docker save writes layers that are")
	}
	t := tar.NewReader(counted{r, &im.read})
	added := map[string]*imageFile{}
	gone := map[string]bool{}  // names that this layer takes away or replaces
	empty := map[string]bool{} // folders whose older contents it takes away
	defer func() {
		// This layer acts on the older ones, and never on itself.
		im.remove(gone, empty)
		for name, f := range added {
			im.put(name, f)
		}
	}()
	for {
		h, err := t.Next()
		if err == io.EOF {
			return nil
		}
		if errors.Is(err, errTooMuch) {
			return errTooMuch
		}
		if err != nil {
			return errors.New("it is damaged")
		}
		if im.entries++; im.entries > maxImageEntries {
			return errors.New("the image has too many files")
		}
		name := strings.TrimPrefix(path.Clean("/"+h.Name), "/")
		if len(name) > maxImageName {
			im.longNames++
			continue
		}
		base := path.Base(name)
		if base == ".wh..wh..opq" {
			empty[path.Dir(name)] = true
			continue
		}
		if hidden, ok := strings.CutPrefix(base, ".wh."); ok {
			// "." and ".." would hide the folders around it.
			if hidden != "" && hidden != "." && hidden != ".." {
				gone[path.Join(path.Dir(name), hidden)] = true
			}
			continue
		}
		if h.Typeflag == tar.TypeDir {
			continue
		}
		if im.dirs[name] > 0 || im.files[name] != nil {
			gone[name] = true
		}
		delete(added, name)
		var f *imageFile
		switch h.Typeflag {
		case tar.TypeReg:
			f = im.look(name, h, t)
		case tar.TypeLink:
			if kind := fileKind(name, h); kind != "" && kind != "program" {
				from := path.Clean(strings.TrimPrefix(h.Linkname, "/"))
				if f = cmp.Or(added[from], im.files[from]); f == nil {
					f = &imageFile{kind: kind, why: "it is a second name for a file that was not read"}
				}
			}
		}
		if f != nil {
			added[name] = f
		}
	}
}

func (im *image) put(name string, f *imageFile) {
	if im.files[name] == nil {
		for dir := path.Dir(name); ; dir = path.Dir(dir) {
			im.dirs[dir]++
			if dir == "." {
				break
			}
		}
	}
	im.files[name] = f
}

// remove takes files away in one pass, because a layer can name very many.
func (im *image) remove(gone, empty map[string]bool) {
	if len(gone) == 0 && len(empty) == 0 {
		return
	}
	for file := range im.files {
		hit := gone[file]
		for dir := path.Dir(file); !hit; dir = path.Dir(dir) {
			hit = gone[dir] || empty[dir]
			if dir == "." {
				break
			}
		}
		if !hit {
			continue
		}
		delete(im.files, file)
		for dir := path.Dir(file); ; dir = path.Dir(dir) {
			if im.dirs[dir]--; im.dirs[dir] == 0 {
				delete(im.dirs, dir)
			}
			if dir == "." {
				break
			}
		}
	}
}

var (
	nodePackage  = regexp.MustCompile(`(?:^|/)node_modules/(?:@[^/]+/)?[^/@.][^/]*/package\.json$`)
	pythonInfo   = regexp.MustCompile(`\.(?:dist-info/METADATA|egg-info/PKG-INFO|egg-info)$`)
	gemSpec      = regexp.MustCompile(`(?:^|/)specifications/(?:default/)?[^/]+\.gemspec$`)
	composerList = regexp.MustCompile(`(?:^|/)vendor/composer/installed\.json$`)
	rpmDatabase  = regexp.MustCompile(`^(?:var/lib/rpm|usr/lib/sysimage/rpm|usr/share/rpm)/(?:Packages|Packages\.db|rpmdb\.sqlite(-wal)?)$`)
	javaArchive  = regexp.MustCompile(`(?i)\.(?:jar|war|ear)$`)
)

// fileKind says what a file is good for, or "".
func fileKind(name string, h *tar.Header) string {
	switch name {
	case "etc/os-release", "usr/lib/os-release":
		return "release"
	case "var/lib/dpkg/status":
		return "dpkg"
	case "lib/apk/db/installed", "usr/lib/apk/db/installed":
		return "apk"
	}
	switch {
	case strings.HasPrefix(name, "var/lib/dpkg/") && strings.HasSuffix(name, ".md5sums"):
		return "dpkg files"
	case strings.HasPrefix(name, "var/lib/dpkg/status.d/"):
		return "dpkg part"
	case rpmDatabase.MatchString(name):
		if strings.HasSuffix(name, "-wal") {
			return "rpm log"
		}
		return "rpm"
	case nodePackage.MatchString(name):
		return "npm"
	case pythonInfo.MatchString(name):
		return "Python"
	case gemSpec.MatchString(name):
		return "Ruby"
	case composerList.MatchString(name):
		return "PHP"
	case javaArchive.MatchString(name):
		return "Java"
	case h.Mode&0o111 != 0 && h.Size > 4096:
		return "program"
	}
	return ""
}

// languageFile says whether a file names an installed package of a language.
func languageFile(name string) bool {
	switch fileKind(name, &tar.Header{}) {
	case "npm", "Python", "Ruby", "PHP", "Java":
		return true
	}
	return false
}

func (im *image) look(name string, h *tar.Header, r io.Reader) *imageFile {
	f := &imageFile{kind: fileKind(name, h)}
	limit := int64(4 << 20)
	switch f.kind {
	case "":
		return nil
	case "dpkg", "apk", "dpkg files", "PHP":
		limit = maxImageText
	case "Java", "rpm", "rpm log":
		limit = maxImageProgram
	case "program":
		limit = maxImageProgram
		b := bufio.NewReaderSize(r, 4096)
		if head, _ := b.Peek(4); string(head) != "\x7fELF" {
			return nil
		}
		r = b
	}
	if h.Size > limit {
		f.why = fmt.Sprintf("it is larger than %d MiB", limit>>20)
		return f
	}
	data, err := io.ReadAll(io.LimitReader(r, limit))
	if err != nil || int64(len(data)) != h.Size {
		f.why = "it is damaged"
		return f
	}
	// #nosec G401 -- these compare a file with the lists of dpkg and apk, which use them.
	one, two, three := md5.Sum(data), sha1.Sum(data), sha256.Sum256(data)
	f.sums = [3]string{hex.EncodeToString(one[:]), hex.EncodeToString(two[:]), hex.EncodeToString(three[:])}
	v := &inventory{anyRegistry: true, unpacked: &im.jars}
	switch f.kind {
	case "release", "dpkg", "apk", "dpkg part":
		if im.kept += int64(len(data)); im.kept > maxImageKept {
			f.why = "the image has more package lists than can be held"
			return f
		}
		f.text = data
		return f
	case "rpm":
		found, err := readRPM(bytes.NewReader(data), int64(len(data)))
		if err != nil {
			f.why = err.Error()
			return f
		}
		if im.kept += int64(found.text.Len()); im.kept > maxImageKept {
			f.why = "the image has more package lists than can be held"
			return f
		}
		f.text, f.owned = []byte(found.text.String()), found.files
		if found.broken > 0 {
			f.note = fmt.Sprintf("%d package records are damaged and were not read", found.broken)
		}
		return f
	case "rpm log":
		if sqliteLogPending(bytes.NewReader(data), int64(len(data))) {
			f.note = "it may hold newer changes of the package list, which are not read"
		}
		return f
	case "dpkg files":
		f.owned = map[string]string{}
		for line := range strings.Lines(string(data)) {
			if sum, file, ok := strings.Cut(strings.TrimRight(line, "\r\n"), "  "); ok && languageFile(file) {
				f.owned[strings.TrimPrefix(file, "./")] = sum
			}
		}
		return f
	case "npm":
		err = v.nodePackage(data)
	case "Python":
		err = v.pythonPackage(data)
	case "Ruby":
		err = v.gemPackage(string(data))
	case "PHP":
		err = v.composerInstalled(data)
	case "Java":
		err = v.javaPackages(data, 0)
	case "program":
		if !v.goProgram(data) {
			return nil
		}
	}
	if err == nil {
		err = v.finish()
	}
	if err != nil {
		f.why = err.Error()
	}
	f.found = v
	return f
}

// --- packages of languages, as they lie installed ---

func (v *inventory) nodePackage(raw []byte) error {
	var doc struct {
		Name    string          `json:"name"`
		Version string          `json:"version"`
		License json.RawMessage `json:"license"`
	}
	if decodeOne(bytes.TrimPrefix(raw, []byte("\xef\xbb\xbf")), &doc) != nil {
		return errors.New("the package.json file is no JSON")
	}
	if doc.Name != "" && doc.Version != "" { // others only mark a folder
		v.addWith(Component{Scope: "npm", Name: doc.Name, Version: strings.TrimPrefix(doc.Version, "v")}, facts{license: licenseText(doc.License)})
	}
	return nil
}

func (v *inventory) pythonPackage(raw []byte) error {
	fields := map[string]string{}
	for line := range strings.Lines(string(raw)) {
		line = strings.TrimRight(line, "\r\n")
		if line == "" {
			break // the description follows
		}
		if k, value, ok := strings.Cut(line, ": "); ok && fields[k] == "" {
			fields[k] = strings.TrimSpace(value)
		}
	}
	if fields["Name"] == "" {
		return errors.New("the description of a Python package has no name")
	}
	v.addWith(Component{Scope: "pypi", Name: packageName("pypi", fields["Name"]), Version: fields["Version"]}, facts{license: clean(cmp.Or(fields["License-Expression"], fields["License"]), 400)})
	return nil
}

var (
	gemTitle   = regexp.MustCompile(`(?m)^\s*s\.name\s*=\s*"([^"]+)"`)
	gemNumber  = regexp.MustCompile(`(?m)^\s*s\.version\s*=\s*"([^"]+)"`)
	gemLicense = regexp.MustCompile(`(?m)^\s*s\.licenses\s*=\s*\[([^\]]*)\]`)
	quoted     = regexp.MustCompile(`"([^"]+)"`)
)

func (v *inventory) gemPackage(text string) error {
	name, version := gemTitle.FindStringSubmatch(text), gemNumber.FindStringSubmatch(text)
	if name == nil || version == nil {
		return errors.New("the description of a Ruby package has no name or version")
	}
	var licenses []string
	if m := gemLicense.FindStringSubmatch(text); m != nil {
		for _, q := range quoted.FindAllStringSubmatch(m[1], 16) {
			licenses = append(licenses, q[1])
		}
	}
	v.addWith(Component{Scope: "rubygems", Name: name[1], Version: version[1]}, facts{license: clean(strings.Join(licenses, " OR "), 400)})
	return nil
}

func (v *inventory) composerInstalled(raw []byte) error {
	var doc struct {
		Packages json.RawMessage `json:"packages"`
	}
	list := raw // the older form is only the list
	if decodeOne(raw, &doc) == nil && doc.Packages != nil {
		list = doc.Packages
	}
	return v.composer([]byte(`{"packages":` + string(list) + `}`))
}

// javaPackages reads the notes that Maven leaves in an archive, also in the
// archives inside it.
func (v *inventory) javaPackages(raw []byte, depth int) error {
	z, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		return errors.New("the Java archive is damaged")
	}
	if len(z.File) > 200_000 {
		return errors.New("the Java archive has too many files")
	}
	noted, inner, full := 0, 0, false
	budget := int64(1 << 30)
	if v.unpacked == nil {
		v.unpacked = new(int64)
	}
	read := func(f *zip.File, limit int64) []byte {
		// #nosec G115 -- limits are positive
		if f.UncompressedSize64 > uint64(limit) {
			return nil
		}
		size := int64(f.UncompressedSize64) // #nosec G115 -- at most limit
		if budget -= size; budget < 0 || *v.unpacked+size > maxImageJars {
			full = full || budget >= 0
			return nil
		}
		*v.unpacked += size
		r, err := f.Open()
		if err != nil {
			return nil
		}
		defer r.Close()
		data, err := io.ReadAll(io.LimitReader(r, size+1))
		if err != nil || int64(len(data)) != size {
			return nil
		}
		return data
	}
	for _, f := range z.File {
		if full {
			return errJars
		}
		switch {
		case strings.HasPrefix(f.Name, "META-INF/maven/") && strings.HasSuffix(f.Name, "/pom.properties"):
			fields := map[string]string{}
			for line := range strings.Lines(string(read(f, 64<<10))) {
				if k, value, ok := strings.Cut(strings.TrimSpace(line), "="); ok {
					fields[strings.TrimSpace(k)] = strings.TrimSpace(value)
				}
			}
			if fields["groupId"] == "" || fields["artifactId"] == "" {
				v.skipped++
				continue
			}
			noted++
			v.add(Component{Scope: "maven", Name: fields["groupId"] + ":" + fields["artifactId"], Version: fields["version"]})
		case javaArchive.MatchString(f.Name):
			inner++
			if depth >= maxJarDepth {
				v.skipped++
			} else if data := read(f, maxImageProgram); data == nil {
				v.skipped++
			} else if err := v.javaPackages(data, depth+1); err == errJars {
				return err
			} else if err != nil {
				v.skipped++
			}
		}
	}
	if full {
		return errJars
	}
	if noted == 0 && inner == 0 {
		v.unsupported++ // nobody can say what it is
	}
	return nil
}

// goProgram reads the list of modules that Go writes into each program. It
// gives false for a program of another language.
func (v *inventory) goProgram(raw []byte) (ok bool) {
	defer func() {
		if recover() != nil { // a file made to break the reader
			ok = false
		}
	}()
	info, err := buildinfo.Read(bytes.NewReader(raw))
	if err != nil {
		return false
	}
	v.goModules(info)
	return true
}

func (v *inventory) goModules(info *buildinfo.BuildInfo) {
	if version, _, _ := strings.Cut(strings.TrimPrefix(info.GoVersion, "go"), " "); startsWithDigit(version) {
		v.add(Component{Scope: "go", Name: "stdlib", Version: version})
	} else {
		v.skipped++
	}
	if info.Main.Path != "" && strings.HasPrefix(info.Main.Version, "v") {
		version, _, _ := strings.Cut(info.Main.Version, "+dirty")
		v.add(Component{Scope: "go", Name: info.Main.Path, Version: version})
	}
	for _, m := range info.Deps {
		if m.Replace != nil {
			m = m.Replace
		}
		if !strings.HasPrefix(m.Version, "v") {
			v.unsupported++
			continue
		}
		v.add(Component{Scope: "go", Name: m.Path, Version: m.Version})
	}
}

// --- putting it together ---

func (im *image) collect() {
	p := im.project
	scope, system := "", ""
	for _, name := range []string{"etc/os-release", "usr/lib/os-release"} {
		f := im.files[name]
		if f == nil || f.text == nil {
			continue
		}
		fields := map[string]string{}
		for line := range strings.Lines(string(f.text)) {
			if k, value, ok := strings.Cut(strings.TrimSpace(line), "="); ok {
				fields[k] = strings.Trim(value, `"'`)
			}
		}
		system = clean(strings.TrimSpace(fields["ID"]+" "+fields["VERSION_ID"]), 80)
		scope = osScope(fields["ID"], fields["VERSION_ID"])
		break
	}
	p.Platform = scope
	owned := map[string]string{}
	databases := 0
	var rpm []string
	names := slices.Sorted(maps.Keys(im.files))
	database := func(name, kind string, read func(*inventory, string, string) error, text string) {
		databases++
		if scope == "" {
			p.unchecked(name, "its packages belong to the system %q, which is not known here", system)
			return
		}
		v := &inventory{}
		err := read(v, scope, text)
		if err == nil {
			err = v.finish()
		}
		if err != nil {
			p.unchecked(name, "%v", err)
			return
		}
		p.add(name, kind, v)
	}
	for _, name := range names {
		f := im.files[name]
		if f.why != "" {
			p.unchecked(name, "%s", f.why)
			if f.kind == "dpkg" || f.kind == "apk" || f.kind == "dpkg part" || f.kind == "rpm" {
				databases++
			}
			continue
		}
		if f.note != "" {
			p.unchecked(name, "%s", f.note)
		}
		switch f.kind {
		case "dpkg":
			if len(bytes.TrimSpace(f.text)) > 0 { // small images leave an empty one behind
				database(name, "dpkg", (*inventory).dpkg, string(f.text))
			}
		case "dpkg part":
			database(name, "dpkg", (*inventory).dpkg, dpkgPart(string(f.text)))
		case "apk":
			database(name, "apk", (*inventory).apk, string(f.text))
			dir, file := "", ""
			for line := range strings.Lines(string(f.text)) {
				if value, ok := strings.CutPrefix(line, "F:"); ok {
					dir = strings.TrimSpace(value)
				} else if value, ok := strings.CutPrefix(line, "R:"); ok {
					file = path.Join(dir, strings.TrimSpace(value))
				} else if value, ok := strings.CutPrefix(line, "Z:Q1"); ok && languageFile(file) {
					if sum, err := base64.StdEncoding.DecodeString(strings.TrimSpace(value)); err == nil {
						owned[file] = hex.EncodeToString(sum)
					}
				}
			}
		case "dpkg files":
			maps.Copy(owned, f.owned)
		case "rpm":
			rpm = append(rpm, name)
		}
	}
	// A system that changed to a newer form can leave the older file behind.
	slices.SortStableFunc(rpm, func(a, b string) int {
		return slices.Index(rpmDatabases, path.Base(a)) - slices.Index(rpmDatabases, path.Base(b))
	})
	for i, name := range rpm {
		f := im.files[name]
		if i == 0 {
			database(name, "rpm", (*inventory).rpm, string(f.text))
			maps.Copy(owned, f.owned)
		} else if !bytes.Equal(f.text, im.files[rpm[0]].text) {
			p.unchecked(name, "it is another RPM database than %s, which was used", rpm[0])
		}
	}
	if im.longNames > 0 {
		p.unchecked("", "%d files have a name that is too long and were not read", im.longNames)
	}
	if databases == 0 {
		p.unchecked("", "the image names no system packages")
	}
	// A system repairs its own copy of a Python or Ruby package and keeps the
	// old number. Such a copy is judged by the advisories of the system. The
	// checksum must fit, because a later step can put a newer copy in its place.
	for _, name := range names {
		f := im.files[name]
		if f.found == nil || f.why != "" {
			continue
		}
		if sum := owned[name]; sum != "" && scope != "" && slices.Contains(f.sums[:], sum) {
			p.FromSystem++
			continue
		}
		if len(f.found.components) == 0 && f.found.skipped+f.found.unsupported == 0 {
			continue
		}
		if f.kind == "Java" && len(f.found.components) == 0 {
			p.unchecked(name, "the Java archive does not name its package")
			continue
		}
		kind := f.kind
		if kind == "program" {
			kind = "Go program"
		}
		p.add(name, kind, f.found)
	}
}

// dpkgPart adds the state that small images leave out: what is there is
// installed.
func dpkgPart(text string) string {
	if strings.Contains("\n"+text, "\nStatus:") {
		return text
	}
	return "Status: install ok installed\n" + strings.TrimLeft(text, "\r\n")
}
