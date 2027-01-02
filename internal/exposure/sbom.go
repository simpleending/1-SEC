package exposure

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"strings"
	"time"
)

// Output formats of WriteSBOM.
const (
	SBOMCycloneDX = "cyclonedx"
	SBOMSPDX      = "spdx"
)

// WriteSBOM writes the list of packages as CycloneDX 1.6 or SPDX 2.3 in JSON.
// The list says of itself whether something could not be read.
func (p *Project) WriteSBOM(w io.Writer, format, version string, now time.Time) error {
	var doc any
	switch format {
	case SBOMCycloneDX:
		doc = p.cycloneDX(version, now)
	case SBOMSPDX:
		doc = p.spdx(version, now)
	default:
		return errors.New("the format of an SBOM is cyclonedx or spdx")
	}
	e := json.NewEncoder(w)
	e.SetEscapeHTML(false)
	e.SetIndent("", "  ")
	return e.Encode(doc)
}

func newUUID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6], b[8] = b[6]&0x0f|0x40, b[8]&0x3f|0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[:4], b[4:6], b[6:8], b[8:10], b[10:])
}

// purl is the reverse of parsePURL.
func (c Component) purl() string {
	// A package URL keeps few signs as they are.
	part := func(s string) string {
		return strings.NewReplacer("+", "%2B", "@", "%40").Replace(url.PathEscape(s))
	}
	kind, name, query := "", c.Name, ""
	switch head, release, _ := strings.Cut(c.Scope, ":"); head {
	case "npm", "pypi", "nuget", "maven":
		kind = head
	case "go":
		kind = "golang"
	case "packagist":
		kind = "composer"
	case "crates.io":
		kind = "cargo"
	case "rubygems":
		kind = "gem"
	case "debian", "ubuntu", "alpine", "rhel", "rocky", "almalinux", "suse", "opensuse":
		kind = map[string]string{"debian": "deb", "ubuntu": "deb", "alpine": "apk"}[head]
		if kind == "" {
			kind = "rpm"
		}
		q := url.Values{}
		if c.Arch != "" {
			q.Set("arch", c.Arch)
		}
		if release != "" {
			q.Set("distro", head+"-"+release)
		}
		if c.Source != "" && c.Source != c.Name || c.SourceVersion != "" && c.SourceVersion != c.Version {
			source := c.Source
			if c.SourceVersion != "" && c.SourceVersion != c.Version {
				source += "@" + c.SourceVersion
			}
			q.Set("upstream", source)
		}
		name, query = head+"/"+c.Name, q.Encode()
	default:
		return ""
	}
	if kind == "maven" {
		name = strings.Replace(name, ":", "/", 1)
	}
	parts := strings.Split(name, "/")
	for i := range parts {
		parts[i] = part(parts[i])
	}
	out := "pkg:" + kind + "/" + strings.Join(parts, "/")
	if c.Version != "" {
		out += "@" + part(c.Version)
	}
	if query != "" {
		out += "?" + query
	}
	return out
}

// oneHash keeps the hashes that stand for the package. A lock file of Python
// lists one for each build, and none of these is that of the package.
func (p *Package) oneHash() (out []string) {
	n := map[string]int{}
	for _, h := range p.Hashes {
		kind, _, _ := strings.Cut(h, ":")
		n[kind]++
	}
	for _, h := range p.Hashes {
		if kind, _, _ := strings.Cut(h, ":"); n[kind] == 1 {
			out = append(out, h)
		}
	}
	return out
}

type object = map[string]any

func (p *Project) cycloneDX(version string, now time.Time) object {
	kind := "application"
	if p.Artifact != "" || p.Platform != "" {
		kind = "container"
	}
	root := object{"type": kind, "bom-ref": "project", "name": p.Name}
	if p.Artifact != "" {
		root["version"] = p.Artifact
	}
	components := []any{}
	refs := []string{}
	if head, release, _ := strings.Cut(p.Platform, ":"); head != "" {
		components = append(components, object{"type": "operating-system", "bom-ref": "system", "name": head, "version": release})
	}
	for i := range p.Packages {
		pkg := &p.Packages[i]
		ref := fmt.Sprintf("package-%d", i+1)
		refs = append(refs, ref)
		c := object{"type": "library", "bom-ref": ref, "name": pkg.Name}
		if head, rest, ok := strings.Cut(pkg.Name, ":"); ok && pkg.Scope == "maven" {
			c["group"], c["name"] = head, rest
		}
		if pkg.Version != "" {
			c["version"] = pkg.Version
		}
		if u := pkg.purl(); u != "" {
			c["purl"] = u
		}
		if pkg.Dev {
			c["scope"] = "excluded"
		}
		var hashes []any
		for _, h := range pkg.oneHash() {
			alg, value, _ := strings.Cut(h, ":")
			hashes = append(hashes, object{"alg": map[string]string{"md5": "MD5", "sha1": "SHA-1", "sha256": "SHA-256", "sha384": "SHA-384", "sha512": "SHA-512"}[alg], "content": value})
		}
		if hashes != nil {
			c["hashes"] = hashes
		}
		if pkg.License != "" {
			l := readLicense(pkg.License)
			switch {
			case l == nil:
				c["licenses"] = []any{object{"license": object{"name": pkg.License}}}
			case l.name != "" && l.with == "" && commonLicenses[strings.ToLower(l.name)] != "":
				c["licenses"] = []any{object{"license": object{"id": l.name}}}
			case l.name != "" && l.with == "":
				c["licenses"] = []any{object{"license": object{"name": l.name}}}
			default:
				c["licenses"] = []any{object{"expression": l.String()}}
			}
		}
		properties := []any{}
		for _, f := range pkg.Files {
			properties = append(properties, object{"name": "1sec:file", "value": f})
		}
		if pkg.Registry != "" {
			properties = append(properties, object{"name": "1sec:registry", "value": pkg.Registry})
		}
		if pkg.LicenseFrom != "" {
			properties = append(properties, object{"name": "1sec:license_from", "value": pkg.LicenseFrom})
		}
		c["properties"] = properties
		components = append(components, c)
	}
	state := "incomplete"
	if len(p.Unchecked) == 0 {
		state = "unknown" // no scan can promise that nothing is missing
	}
	return object{
		"$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json", "bomFormat": "CycloneDX", "specVersion": "1.6", "serialNumber": "urn:uuid:" + newUUID(), "version": 1,
		"metadata": object{"timestamp": now.UTC().Format(time.RFC3339), "component": root,
			"tools": object{"components": []any{object{"type": "application", "name": "1sec", "version": version}}}},
		"components":   components,
		"dependencies": []any{object{"ref": "project", "dependsOn": refs}},
		"compositions": []any{object{"aggregate": state, "assemblies": []string{"project"}}},
	}
}

func (p *Project) spdx(version string, now time.Time) object {
	const none = "NOASSERTION"
	purpose := "APPLICATION"
	if p.Artifact != "" || p.Platform != "" {
		purpose = "CONTAINER"
	}
	root := object{"SPDXID": "SPDXRef-Project", "name": p.Name, "downloadLocation": none, "filesAnalyzed": false, "licenseConcluded": none, "licenseDeclared": none, "copyrightText": none, "primaryPackagePurpose": purpose}
	if p.Artifact != "" {
		root["versionInfo"] = p.Artifact
	}
	packages := []any{root}
	links := []any{object{"spdxElementId": "SPDXRef-DOCUMENT", "relationshipType": "DESCRIBES", "relatedSpdxElement": "SPDXRef-Project"}}
	other := []any{}
	known := map[string]bool{}
	for i := range p.Packages {
		pkg := &p.Packages[i]
		id := fmt.Sprintf("SPDXRef-Package-%d", i+1)
		c := object{"SPDXID": id, "name": pkg.Name, "downloadLocation": none, "filesAnalyzed": false, "licenseConcluded": none, "licenseDeclared": none, "copyrightText": none,
			"sourceInfo": "named in " + strings.Join(pkg.Files, ", ")}
		if pkg.Version != "" {
			c["versionInfo"] = pkg.Version
		}
		if u := pkg.purl(); u != "" {
			c["externalRefs"] = []any{object{"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl", "referenceLocator": u}}
		}
		var hashes []any
		for _, h := range pkg.oneHash() {
			alg, value, _ := strings.Cut(h, ":")
			hashes = append(hashes, object{"algorithm": strings.ToUpper(alg), "checksumValue": value})
		}
		if hashes != nil {
			c["checksums"] = hashes
		}
		if l := readLicense(pkg.License); l != nil {
			c["licenseDeclared"] = l.spdx(func(name string) string {
				// A name that is not of the list needs an entry of its own.
				ref := "LicenseRef-" + strings.NewReplacer("+", "-plus", ":", "-").Replace(strings.TrimPrefix(name, "LicenseRef-"))
				if !known[ref] {
					known[ref] = true
					other = append(other, object{"licenseId": ref, "name": name, "extractedText": "The package names its licence " + name + "."})
				}
				return ref
			})
		} else if pkg.License != "" {
			c["licenseComments"] = "The package says: " + pkg.License
		}
		if pkg.Dev {
			links = append(links, object{"spdxElementId": id, "relationshipType": "DEV_DEPENDENCY_OF", "relatedSpdxElement": "SPDXRef-Project"})
		} else {
			links = append(links, object{"spdxElementId": "SPDXRef-Project", "relationshipType": "DEPENDS_ON", "relatedSpdxElement": id})
		}
		packages = append(packages, c)
	}
	doc := object{
		"spdxVersion": "SPDX-2.3", "dataLicense": "CC0-1.0", "SPDXID": "SPDXRef-DOCUMENT", "name": p.Name,
		"documentNamespace": "https://spdx.org/spdxdocs/1sec-" + newUUID(),
		"creationInfo":      object{"created": now.UTC().Format(time.RFC3339), "creators": []string{"Tool: 1sec-" + version}},
		"packages":          packages, "relationships": links,
	}
	if len(other) > 0 {
		doc["hasExtractedLicensingInfos"] = other
	}
	if n := len(p.Unchecked); n > 0 {
		doc["comment"] = fmt.Sprintf("%d places could not be read, so packages can be missing.", n)
	}
	return doc
}

// spdx writes an expression in which other gives a name for each licence that
// is not in the list here.
func (l *license) spdx(other func(string) string) string {
	if l.name != "" {
		name := l.name
		if commonLicenses[strings.ToLower(name)] == "" {
			name = other(name)
		}
		if l.with != "" {
			return name + " WITH " + l.with
		}
		return name
	}
	var out []string
	for _, p := range l.parts {
		text := p.spdx(other)
		if len(p.parts) > 0 {
			text = "(" + text + ")"
		}
		out = append(out, text)
	}
	if l.any {
		return strings.Join(out, " OR ")
	}
	return strings.Join(out, " AND ")
}
