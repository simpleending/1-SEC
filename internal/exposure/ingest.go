package exposure

import (
	"bufio"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"
)

// Formats accepted by ImportInventory.
const (
	FormatCycloneDX  = "cyclonedx-json"
	FormatSPDX       = "spdx-json"
	FormatNPM        = "npm-lock"
	FormatComposer   = "composer-lock"
	FormatCargo      = "cargo-lock"
	FormatPip        = "pip-requirements"
	FormatDpkg       = "dpkg-status"
	FormatRPM        = "rpm-list"
	FormatAPK        = "apk-installed"
	FormatContainer  = "container-manifest"
	FormatFirmware   = "firmware-report"
	FormatComponents = "component-list"
)

// Formats lists supported supplied documents in display order.
var Formats = []string{FormatCycloneDX, FormatSPDX, FormatNPM, FormatComposer, FormatCargo, FormatPip, FormatDpkg, FormatRPM, FormatAPK, FormatContainer, FormatFirmware, FormatComponents}

// Import describes one authorised local report. Document holds JSON for JSON
// formats, or a JSON string for text formats.
type Import struct {
	Tenant     string          `json:"tenant,omitempty"`
	Asset      string          `json:"asset"`
	Format     string          `json:"format"`
	Label      string          `json:"label,omitempty"`
	ObservedAt time.Time       `json:"observed_at"`
	Complete   bool            `json:"complete"`
	OS         string          `json:"os,omitempty"`
	OSVersion  string          `json:"os_version,omitempty"`
	Document   json.RawMessage `json:"document"`
}

type inventory struct {
	platform   string
	artifact   string
	components []Component
	// skipped counts rows whose identity could not be used.
	skipped     int
	unsupported int
	duplicates  int
	incomplete  bool
	observed    time.Time
	// facts holds what a file says about a package beside its name. Only a
	// project scan reads them.
	facts map[Component]facts
	// anyRegistry keeps packages that come from another registry, such as a
	// company mirror, and remembers its name.
	anyRegistry bool
	// unpacked counts what came out of archives, for all files of one image.
	unpacked *int64
	// note is a limit that holds for this one file.
	note string
}

func (v *inventory) add(c Component) { v.addWith(c, facts{}) }

func (v *inventory) addWith(c Component, f facts) {
	if len(v.components) > maxComponents {
		return
	}
	if !token(c.Name, 256) || !token(c.Scope, 160) || c.Arch != "" && !token(c.Arch, 64) || c.Source != "" && !token(c.Source, 256) || c.Train != "" && !token(c.Train, 128) {
		v.skipped++
		return
	}
	// Keep the component when only its version is unusable. The match is then
	// reported as unknown instead of being dropped.
	if c.Version != "" && !token(c.Version, 256) {
		c.Version = ""
		v.incomplete = true
	}
	if c.SourceVersion != "" && !token(c.SourceVersion, 256) {
		c.SourceVersion = ""
	}
	if osFamily(family(c.Scope)) && c.Source != "" && c.SourceVersion == "" {
		c.SourceVersion = c.Version
	}
	if c.SourceVersion == unknownVersion {
		c.SourceVersion = ""
	}
	v.components = append(v.components, c)
	if v.facts == nil {
		v.facts = map[Component]facts{}
	}
	old, seen := v.facts[c]
	v.facts[c] = old.merge(f, seen)
}

func (v *inventory) finish() error {
	if len(v.components) > maxComponents {
		return fmt.Errorf("a report can hold at most %d components", maxComponents)
	}
	slices.SortFunc(v.components, func(a, b Component) int {
		if n := strings.Compare(a.identity(), b.identity()); n != 0 {
			return n
		}
		return strings.Compare(a.Version+"\x00"+a.Source+"\x00"+a.SourceVersion, b.Version+"\x00"+b.Source+"\x00"+b.SourceVersion)
	})
	n := len(v.components)
	v.components = slices.Compact(v.components)
	v.duplicates = n - len(v.components)
	if v.skipped > 0 || v.unsupported > 0 {
		v.incomplete = true
	}
	return nil
}

func textDocument(raw json.RawMessage) (string, error) {
	// An explicitly empty string is a report. JSON null is missing evidence;
	// decoding it into a string value would silently turn it into empty text.
	var s *string
	if err := json.Unmarshal(raw, &s); err != nil || s == nil {
		return "", errors.New("this format needs its text in a JSON string")
	}
	return *s, nil
}

func parseInventory(in Import, asset AssetConfig) (*inventory, error) {
	if len(in.Document) == 0 || len(in.Document) > MaxDocument {
		return nil, errors.New("inventory document is empty or too large")
	}
	if in.Format == FormatFirmware && asset.Kind != "device" {
		return nil, errors.New("firmware reports apply only to device assets")
	}
	if in.Format == FormatContainer && asset.Kind != "image" {
		return nil, errors.New("container manifests apply only to image assets")
	}
	v := &inventory{}
	var err error
	switch in.Format {
	case FormatCycloneDX:
		err = v.cycloneDX(in.Document)
	case FormatSPDX:
		err = v.spdx(in.Document)
	case FormatNPM:
		err = v.npm(in.Document)
	case FormatComposer:
		err = v.composer(in.Document)
	case FormatContainer:
		err = v.container(in.Document)
	case FormatFirmware:
		err = v.firmware(in.Document, asset.ID)
	case FormatComponents:
		err = v.list(in.Document)
	case FormatCargo, FormatPip, FormatDpkg, FormatRPM, FormatAPK:
		var text string
		if text, err = textDocument(in.Document); err == nil {
			err = v.text(in, text)
		}
	default:
		err = errors.New("inventory format is unsupported")
	}
	if err != nil {
		return nil, err
	}
	return v, v.finish()
}

func (v *inventory) text(in Import, text string) error {
	switch in.Format {
	case FormatCargo:
		return v.cargo(text)
	case FormatPip:
		return v.pip(text)
	}
	scope := osScope(in.OS, in.OSVersion)
	if scope == "" {
		return errors.New("package databases need a supported os and os_version")
	}
	v.platform = scope
	switch in.Format {
	case FormatDpkg:
		return v.dpkg(scope, text)
	case FormatRPM:
		return v.rpm(scope, text)
	}
	return v.apk(scope, text)
}

type cdxComponent struct {
	Type       string         `json:"type"`
	Name       string         `json:"name"`
	Version    string         `json:"version"`
	PURL       string         `json:"purl"`
	Components []cdxComponent `json:"components"`
	Hashes     []struct {
		Alg     string `json:"alg"`
		Content string `json:"content"`
	} `json:"hashes"`
	Scope    string `json:"scope"`
	Licenses []struct {
		Expression string `json:"expression"`
		License    struct {
			ID   string `json:"id"`
			Name string `json:"name"`
		} `json:"license"`
	} `json:"licenses"`
}

func (c cdxComponent) facts() facts {
	f := facts{dev: c.Scope == "excluded"}
	var all []string
	for _, l := range c.Licenses[:min(len(c.Licenses), 32)] {
		text := cmp.Or(l.Expression, l.License.ID, l.License.Name)
		if len(c.Licenses) > 1 && strings.Contains(text, " ") {
			text = "(" + text + ")"
		}
		all = append(all, text)
	}
	f.license = clean(strings.Join(all, " AND "), 400)
	for _, h := range c.Hashes[:min(len(c.Hashes), maxHashes)] {
		f.hashes = append(f.hashes, hexHash(strings.ToLower(strings.ReplaceAll(h.Alg, "-", "")), h.Content)...)
	}
	return f
}

func (v *inventory) cycloneDX(raw []byte) error {
	var doc struct {
		Format   string `json:"bomFormat"`
		Spec     string `json:"specVersion"`
		Metadata struct {
			Timestamp time.Time    `json:"timestamp"`
			Component cdxComponent `json:"component"`
		} `json:"metadata"`
		Components   []cdxComponent `json:"components"`
		Compositions []struct {
			Aggregate string `json:"aggregate"`
		} `json:"compositions"`
	}
	if decodeOne(raw, &doc) != nil || doc.Format != "CycloneDX" || !strings.HasPrefix(doc.Spec, "1.") {
		return errors.New("document is not CycloneDX 1.x JSON")
	}
	v.observed = doc.Metadata.Timestamp
	v.artifact = imageDigest(doc.Metadata.Component.Version)
	var walk func([]cdxComponent, int) bool
	walk = func(items []cdxComponent, depth int) bool {
		if depth > 16 {
			return false
		}
		for _, c := range items {
			switch {
			case c.Type == "operating-system":
				v.platform = osScope(c.Name, c.Version)
			case c.PURL != "":
				if p, ok := parsePURL(c.PURL); ok {
					if p.Version == "" {
						p.Version = c.Version
					}
					v.addWith(p, c.facts())
				} else {
					v.unsupported++
				}
			case c.Type != "file":
				v.unsupported++
			}
			if !walk(c.Components, depth+1) {
				return false
			}
		}
		return true
	}
	if !walk(doc.Components, 0) {
		return errors.New("document nests components too deeply")
	}
	for _, c := range doc.Compositions {
		if strings.HasPrefix(c.Aggregate, "incomplete") || c.Aggregate == "unknown" {
			v.incomplete = true
		}
	}
	return nil
}

func (v *inventory) spdx(raw []byte) error {
	var doc struct {
		Version  string `json:"spdxVersion"`
		Creation struct {
			Created time.Time `json:"created"`
		} `json:"creationInfo"`
		Packages []struct {
			Name    string `json:"name"`
			Version string `json:"versionInfo"`
			License string `json:"licenseDeclared"`
			Refs    []struct {
				Type    string `json:"referenceType"`
				Locator string `json:"referenceLocator"`
			} `json:"externalRefs"`
		} `json:"packages"`
	}
	if decodeOne(raw, &doc) != nil || !strings.HasPrefix(doc.Version, "SPDX-2.") {
		return errors.New("document is not SPDX 2.x JSON")
	}
	v.observed = doc.Creation.Created
	for _, p := range doc.Packages {
		found := false
		for _, r := range p.Refs {
			if r.Type != "purl" {
				continue
			}
			if c, ok := parsePURL(r.Locator); ok {
				if c.Version == "" {
					c.Version = p.Version
				}
				f := facts{}
				if p.License != "NOASSERTION" && p.License != "NONE" {
					f.license = clean(p.License, 400)
				}
				v.addWith(c, f)
				found = true
				break
			}
		}
		if !found {
			v.unsupported++
		}
	}
	return nil
}

func (v *inventory) npm(raw []byte) error {
	var doc struct {
		Version  int `json:"lockfileVersion"`
		Packages map[string]struct {
			Name     string `json:"name"`
			Version  string `json:"version"`
			Link     bool   `json:"link"`
			Resolved string `json:"resolved"`
			npmFacts
		} `json:"packages"`
		Dependencies map[string]npmV1 `json:"dependencies"`
	}
	if decodeOne(raw, &doc) != nil || doc.Version != 1 && (doc.Version != 2 && doc.Version != 3 || doc.Packages == nil) {
		return errors.New("npm lockfile must use lockfileVersion 1, 2 or 3")
	}
	if doc.Version == 1 {
		return v.npmV1(doc.Dependencies, 0)
	}
	for path, p := range doc.Packages {
		i := strings.LastIndex(path, "node_modules/")
		if i < 0 || p.Link {
			continue // The project itself and local workspace links.
		}
		name := p.Name
		if name == "" {
			name = path[i+len("node_modules/"):]
		}
		// A Git or file dependency has no registry identity.
		registry, ok := v.npmRegistry(p.Resolved)
		if !ok {
			v.unsupported++
			continue
		}
		v.addWith(Component{Scope: "npm", Name: name, Version: p.Version}, p.npmFacts.facts(registry))
	}
	return nil
}

func (v *inventory) composer(raw []byte) error {
	type pkg struct {
		Name    string          `json:"name"`
		Version string          `json:"version"`
		License json.RawMessage `json:"license"`
		Dist    struct {
			SHA1 string `json:"shasum"`
		} `json:"dist"`
	}
	var doc struct {
		Packages *[]pkg `json:"packages"`
		Dev      []pkg  `json:"packages-dev"`
	}
	if decodeOne(raw, &doc) != nil || doc.Packages == nil {
		return errors.New("document is not a Composer lockfile")
	}
	for i, p := range append(*doc.Packages, doc.Dev...) {
		v.addWith(Component{Scope: "packagist", Name: packageName("packagist", p.Name), Version: p.Version},
			facts{dev: i >= len(*doc.Packages), license: licenseText(p.License), hashes: hexHash("sha1", p.Dist.SHA1)})
	}
	return nil
}

var cargoField = regexp.MustCompile(`^(name|version|source|checksum) = "([^"\\]*)"$`)

func (v *inventory) cargo(text string) error {
	var fields map[string]string
	flush := func() {
		switch {
		case fields == nil:
		case fields["source"] == "":
			// Workspace members are the application, not a dependency.
		case !strings.Contains(fields["source"], "crates.io-index") && !strings.HasPrefix(fields["source"], "sparse+https://index.crates.io/"):
			v.unsupported++
		default:
			v.addWith(Component{Scope: "crates.io", Name: fields["name"], Version: fields["version"]}, facts{hashes: hexHash("sha256", fields["checksum"])})
		}
	}
	found := false
	s := bufio.NewScanner(strings.NewReader(text))
	s.Buffer(nil, 1<<20)
	for s.Scan() {
		line := strings.TrimSpace(s.Text())
		if strings.HasPrefix(line, "[") && !strings.HasPrefix(line, "[ ") {
			flush()
			fields = nil
			if line == "[[package]]" {
				fields, found = map[string]string{}, true
			}
			continue
		}
		if m := cargoField.FindStringSubmatch(line); m != nil && fields != nil {
			fields[m[1]] = m[2]
		}
	}
	flush()
	if s.Err() != nil || !found {
		return errors.New("document is not a Cargo lockfile")
	}
	return nil
}

var pinned = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[A-Za-z0-9,._ -]*\])?\s*==\s*([^\s;*]+)$`)

func (v *inventory) pip(text string) error {
	s := bufio.NewScanner(strings.NewReader(text))
	s.Buffer(nil, 1<<20)
	continued := false
	for s.Scan() {
		line := strings.TrimSpace(s.Text())
		skip := continued
		continued = strings.HasSuffix(line, "\\") && line[0] != '#' // pip ends a comment with its line
		line = strings.TrimSpace(strings.TrimSuffix(line, "\\"))
		if i := strings.Index(line, " #"); i >= 0 {
			line = strings.TrimSpace(line[:i])
		}
		if i := strings.Index(line, " --hash"); i >= 0 {
			line = strings.TrimSpace(line[:i])
		}
		if skip || line == "" || line[0] == '#' {
			continue
		}
		requirement, marker, conditional := strings.Cut(line, ";")
		m := pinned.FindStringSubmatch(strings.TrimSpace(requirement))
		// A range or an environment marker cannot prove what is installed.
		// A project scan asks what may get installed somewhere, so there it counts.
		if m == nil || conditional && strings.TrimSpace(marker) != "" && !v.anyRegistry {
			v.unsupported++
			continue
		}
		v.add(Component{Scope: "pypi", Name: packageName("pypi", m[1]), Version: m[2]})
	}
	if s.Err() != nil {
		return errors.New("requirements document is invalid")
	}
	return nil
}

var debianSource = regexp.MustCompile(`^(\S+)(?: \(([^()\s]+)\))?$`)

func (v *inventory) dpkg(scope, text string) error {
	found := false
	for _, block := range strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n\n") {
		f := map[string]string{}
		for _, line := range strings.Split(block, "\n") {
			if line == "" || line[0] == ' ' || line[0] == '\t' {
				continue
			}
			k, val, ok := strings.Cut(line, ":")
			if ok {
				f[k] = strings.TrimSpace(val)
			}
		}
		if len(f) == 0 {
			continue
		}
		if f["Package"] == "" || f["Status"] == "" {
			v.skipped++
			continue
		}
		found = true
		state := strings.Fields(f["Status"])
		if len(state) != 3 || state[2] == "config-files" || state[2] == "not-installed" {
			continue
		}
		c := Component{Scope: scope, Name: f["Package"], Version: f["Version"], Arch: f["Architecture"], Source: f["Package"], SourceVersion: f["Version"]}
		if m := debianSource.FindStringSubmatch(f["Source"]); m != nil {
			c.Source = m[1]
			if m[2] != "" {
				c.SourceVersion = m[2]
			}
		}
		v.add(c)
	}
	if !found {
		return errors.New("document is not a dpkg status database")
	}
	return nil
}

// RPMQueryFormat is the documented read-only query for a supplied RPM list.
const RPMQueryFormat = `%{NAME}\t%{EPOCHNUM}\t%{VERSION}\t%{RELEASE}\t%{ARCH}\t%{SOURCERPM}\n`

// rpm reads that list. A seventh field may hold the module of a package, as in
// "nodejs:18:8090020230:rhel8". The reader of the database writes it.
func (v *inventory) rpm(scope, text string) error {
	var lines [][]string
	epochs := map[string]string{} // of each source package
	for line := range strings.Lines(text) {
		line = strings.TrimRight(line, "\r\n")
		if line == "" {
			continue
		}
		f := strings.Split(line, "\t")
		if len(f) != 6 && len(f) != 7 || !numeric(f[1]) || f[2] == "" || f[3] == "" {
			v.skipped++
			continue
		}
		if f[0] == "gpg-pubkey" {
			continue
		}
		lines = append(lines, f)
		if file := f[5]; isSourceRPM(file) && sourceRelease(file) == f[2]+"-"+f[3] {
			if old, ok := epochs[file]; ok && old != f[1] {
				epochs[file] = "" // they do not agree
			} else {
				epochs[file] = f[1]
			}
		}
	}
	join := func(epoch, release string) string {
		if epoch == "0" {
			return release
		}
		return epoch + ":" + release
	}
	for _, f := range lines {
		c := Component{Scope: scope, Name: f[0], Version: join(f[1], f[2]+"-"+f[3]), Arch: f[4]}
		c.Source, c.SourceVersion = rpmSource(f[5], c.Version)
		// Another package of the same source says which epoch it has.
		if epoch := epochs[f[5]]; c.SourceVersion == unknownVersion && epoch != "" {
			c.SourceVersion = join(epoch, sourceRelease(f[5]))
		}
		if len(f) == 7 {
			if name, rest, ok := strings.Cut(f[6], ":"); ok && name != "" {
				stream, _, _ := strings.Cut(rest, ":")
				c.Train = name + ":" + stream
			}
		}
		v.add(c)
	}
	if len(v.components) == 0 {
		return errors.New("document is not in the documented RPM list format")
	}
	return nil
}

func (v *inventory) apk(scope, text string) error {
	for _, block := range strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n\n") {
		f := map[string]string{}
		for _, line := range strings.Split(block, "\n") {
			if len(line) > 2 && line[1] == ':' && f[line[:1]] == "" {
				f[line[:1]] = strings.TrimSpace(line[2:])
			}
		}
		if len(f) == 0 {
			continue
		}
		if f["P"] == "" {
			v.skipped++
			continue
		}
		source := f["o"]
		if source == "" {
			source = f["P"]
		}
		v.add(Component{Scope: scope, Name: f["P"], Version: f["V"], Arch: f["A"], Source: source})
	}
	if len(v.components) == 0 {
		return errors.New("document is not an apk installed database")
	}
	return nil
}

var sha256Digest = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

func imageDigest(s string) string {
	if sha256Digest.MatchString(s) {
		return s
	}
	return ""
}

// container records the image identity. Contents stay unknown unless a
// matching SBOM is supplied with the manifest.
func (v *inventory) container(raw []byte) error {
	var doc struct {
		Digest   string `json:"digest"`
		Manifest struct {
			Schema int               `json:"schemaVersion"`
			Layers []json.RawMessage `json:"layers"`
		} `json:"manifest"`
		SBOM json.RawMessage `json:"sbom"`
	}
	if decodeOne(raw, &doc) != nil || imageDigest(doc.Digest) == "" || doc.Manifest.Schema != 2 || len(doc.Manifest.Layers) == 0 {
		return errors.New("container report needs a sha256 digest and an OCI image manifest")
	}
	if len(doc.SBOM) > 0 && string(doc.SBOM) != "null" {
		if err := v.cycloneDX(doc.SBOM); err != nil {
			return err
		}
		if v.artifact != doc.Digest {
			return errors.New("the SBOM does not name the supplied image digest")
		}
	} else {
		v.incomplete = true
	}
	v.artifact = doc.Digest
	return nil
}

func (v *inventory) firmware(raw []byte, asset string) error {
	var doc struct {
		Device   string    `json:"device_id"`
		Vendor   string    `json:"vendor"`
		Model    string    `json:"model"`
		Train    string    `json:"release_train"`
		Version  string    `json:"firmware_version"`
		Observed time.Time `json:"observed_at"`
	}
	if decodeOne(raw, &doc) != nil {
		return errors.New("firmware report is not valid JSON")
	}
	vendor := vendorName(doc.Vendor)
	if doc.Device != asset || vendor == "" || !token(doc.Model, 256) {
		return errors.New("firmware report needs this device_id, a vendor and a model")
	}
	v.observed = doc.Observed
	scope := "firmware:" + vendor
	v.platform = scope
	v.add(Component{Scope: scope, Name: packageName(scope, doc.Model), Version: doc.Version, Train: doc.Train})
	return nil
}

// list accepts runtimes, web servers and installed products of Windows and macOS from an
// authorised exporter. Vendor and product must be stated, never guessed.
func (v *inventory) list(raw []byte) error {
	var doc struct {
		Platform   string    `json:"platform"`
		Observed   time.Time `json:"observed_at"`
		Components *[]struct {
			Type      string `json:"type"`
			Vendor    string `json:"vendor"`
			Name      string `json:"name"`
			Version   string `json:"version"`
			Arch      string `json:"arch"`
			ManagedBy string `json:"managed_by"`
		} `json:"components"`
	}
	if decodeOne(raw, &doc) != nil || doc.Components == nil {
		return errors.New("component list is not valid JSON")
	}
	v.observed, v.platform = doc.Observed, clean(doc.Platform, 128)
	for _, c := range *doc.Components {
		scope := ""
		switch c.Type {
		case "runtime":
			scope = "upstream"
		case "windows":
			if vendor := vendorName(c.Vendor); vendor != "" {
				scope = "windows:" + vendor
			}
		case "macos", "homebrew":
			scope = c.Type
		default:
			v.unsupported++
			continue
		}
		if scope == "" || c.ManagedBy != "" && !token(c.ManagedBy, 64) {
			v.skipped++
			continue
		}
		v.add(Component{Scope: scope, Name: packageName(scope, c.Name), Version: c.Version, Arch: c.Arch, ManagedBy: c.ManagedBy})
	}
	return nil
}
