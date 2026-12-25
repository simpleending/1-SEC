package exposure

import (
	"crypto/sha256"
	"encoding/hex"
	"net/url"
	"strings"
	"unicode"
)

// Component is one installed or reported item. Scope is the namespace in which
// its name and version have meaning, for example "debian:12", "npm" or
// "firmware:acme". Equal names in different scopes are different components.
type Component struct {
	Scope         string `json:"scope"`
	Name          string `json:"name"`
	Version       string `json:"version,omitempty"`
	Source        string `json:"source,omitempty"`
	SourceVersion string `json:"source_version,omitempty"`
	Arch          string `json:"arch,omitempty"`
	Train         string `json:"release_train,omitempty"`
	// ManagedBy says a runtime came from a package manager, whose record is
	// the better evidence for its patch state.
	ManagedBy string `json:"managed_by,omitempty"`
}

func (c Component) identity() string {
	return c.Scope + "\x00" + c.Name + "\x00" + c.Arch + "\x00" + c.Train
}

func digest(parts ...string) string {
	h := sha256.New()
	for _, p := range parts {
		h.Write([]byte(p))
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil)[:16])
}

// clean returns inert single-line text. Control, bidirectional and invisible
// formatting characters are removed so text cannot imitate other content.
func clean(s string, limit int) string {
	if len(s) > 4*limit {
		s = s[:4*limit]
	}
	var b strings.Builder
	n := 0
	for _, r := range strings.TrimSpace(strings.ToValidUTF8(s, "")) {
		if unicode.IsSpace(r) {
			r = ' '
		}
		if !unicode.IsPrint(r) {
			continue
		}
		if n++; n > limit {
			break
		}
		b.WriteRune(r)
	}
	return strings.TrimSpace(b.String())
}

// token accepts an identifier or version unchanged, or reports it invalid.
func token(s string, limit int) bool {
	return s != "" && len(s) <= limit && clean(s, limit) == s && !strings.ContainsAny(s, "<>\"`")
}

// safeLink keeps only plain HTTPS references.
func safeLink(s string) string {
	if len(s) > 512 || clean(s, 512) != s || strings.ContainsAny(s, "<>\"'`\\ ") {
		return ""
	}
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || strings.Contains(u.Host, "%") {
		return ""
	}
	return s
}

func family(scope string) string {
	f, _, _ := strings.Cut(scope, ":")
	return f
}

var languageScopes = map[string]string{
	"npm": "npm", "pypi": "pypi", "go": "go", "packagist": "packagist", "crates.io": "crates.io",
	"nuget": "nuget", "rubygems": "rubygems", "maven": "maven", "upstream": "upstream", "runtime": "upstream",
}

func osFamily(f string) bool {
	switch f {
	case "debian", "ubuntu", "alpine", "rhel", "rocky", "almalinux":
		return true
	}
	return false
}

// osScope builds a distribution scope. A missing release is kept visible as
// "debian:" so it can never satisfy a release-specific advisory.
func osScope(id, release string) string {
	id = strings.ToLower(strings.TrimSpace(id))
	switch id {
	case "redhat", "enterprise_linux":
		id = "rhel"
	case "rockylinux", "rocky linux":
		id = "rocky"
	case "alma":
		id = "almalinux"
	}
	if !osFamily(id) {
		return ""
	}
	release = strings.TrimPrefix(strings.TrimSpace(release), "v")
	parts := strings.Split(release, ".")
	for _, p := range parts {
		if !numeric(p) {
			return id + ":"
		}
	}
	switch id {
	case "debian", "rhel", "rocky", "almalinux":
		release = parts[0]
	default:
		if len(parts) < 2 {
			return id + ":"
		}
		release = parts[0] + "." + parts[1]
	}
	return id + ":" + release
}

// advisoryScope maps an OSV ecosystem name. Unmapped names return "".
func advisoryScope(ecosystem string) string {
	head, rest, _ := strings.Cut(strings.TrimSpace(ecosystem), ":")
	head = strings.ToLower(head)
	if s := languageScopes[head]; s != "" && rest == "" {
		return s
	}
	switch head {
	case "debian", "alpine", "rocky linux", "almalinux":
		if s := osScope(head, rest); s != "" && !strings.HasSuffix(s, ":") {
			return s
		}
	case "ubuntu":
		// Ubuntu:Pro has a separate support entitlement and is not merged. LTS only
		// says that this ordinary release is supported for longer.
		release, _, qualified := strings.Cut(strings.TrimSuffix(rest, ":LTS"), ":")
		if qualified {
			return ""
		} // Unsupported support-entitlement variants never become ordinary Ubuntu matches.
		if s := osScope(head, release); !strings.HasSuffix(s, ":") {
			return s
		}
	case "red hat":
		parts := strings.Split(rest, ":")
		// "enterprise_linux:9::baseos" names the repository after an empty edition.
		if parts[0] == "enterprise_linux" && (len(parts) == 2 || len(parts) == 4 && parts[2] == "") {
			if s := osScope("rhel", parts[1]); !strings.HasSuffix(s, ":") {
				return s
			}
		}
	case "firmware", "windows":
		if v := vendorName(rest); v != "" {
			return head + ":" + v
		}
	}
	return ""
}

// feedScope accepts a full ecosystem or a whole family such as "Debian".
func feedScope(ecosystem string) string {
	if s := advisoryScope(ecosystem); s != "" {
		return s
	}
	head := strings.ToLower(strings.TrimSpace(ecosystem))
	switch head {
	case "red hat":
		return "rhel:"
	case "rocky linux":
		return "rocky:"
	case "debian", "ubuntu", "alpine", "almalinux", "firmware", "windows":
		return head + ":"
	}
	return ""
}

func scopeCovered(allowed []string, scope string) bool {
	for _, a := range allowed {
		s := feedScope(a)
		if s == scope || strings.HasSuffix(s, ":") && strings.HasPrefix(scope, s) {
			return true
		}
	}
	return false
}

func vendorName(s string) string {
	s = strings.ToLower(strings.Join(strings.Fields(s), " "))
	if !token(s, 128) || strings.Contains(s, ":") {
		return ""
	}
	return s
}

// packageName applies only the normalisation each ecosystem defines.
func packageName(scope, name string) string {
	switch family(scope) {
	case "pypi":
		var b strings.Builder
		sep := false
		for _, r := range strings.ToLower(name) {
			if r == '-' || r == '_' || r == '.' {
				sep = true
				continue
			}
			if sep && b.Len() > 0 {
				b.WriteByte('-')
			}
			sep = false
			b.WriteRune(r)
		}
		return b.String()
	case "packagist", "nuget", "upstream", "windows", "firmware":
		return strings.ToLower(strings.Join(strings.Fields(name), " "))
	}
	return name
}

// matchName is the name under which packages are compared. Package URLs write Go
// modules in small letters, while advisories keep the module's own spelling.
func matchName(scope, name string) string {
	if scope == "go" {
		return strings.ToLower(name)
	}
	return name
}

// parsePURL returns false for an unsupported or malformed package URL.
func parsePURL(raw string) (Component, bool) {
	var c Component
	rest, ok := strings.CutPrefix(raw, "pkg:")
	if !ok || len(raw) > 2048 {
		return c, false
	}
	rest, _, _ = strings.Cut(rest, "#")
	rest, query, _ := strings.Cut(rest, "?")
	q, err := url.ParseQuery(query)
	if err != nil {
		return c, false
	}
	version := ""
	if i := strings.LastIndex(rest, "@"); i > strings.LastIndex(rest, "/") {
		if version, err = url.PathUnescape(rest[i+1:]); err != nil {
			return c, false
		}
		rest = rest[:i]
	}
	parts := strings.Split(strings.Trim(rest, "/"), "/")
	for i := range parts {
		if parts[i], err = url.PathUnescape(parts[i]); err != nil || parts[i] == "" {
			return c, false
		}
	}
	if len(parts) < 2 {
		return c, false
	}
	kind, namespace, name := strings.ToLower(parts[0]), strings.Join(parts[1:len(parts)-1], "/"), parts[len(parts)-1]
	c.Version = version
	joined := name
	if namespace != "" {
		joined = namespace + "/" + name
	}
	switch kind {
	case "npm", "pypi", "nuget":
		c.Scope, c.Name = kind, joined
	case "golang":
		c.Scope, c.Name = "go", joined
	case "composer":
		c.Scope, c.Name = "packagist", joined
	case "cargo":
		c.Scope, c.Name = "crates.io", name
	case "gem":
		c.Scope, c.Name = "rubygems", name
	case "maven":
		if namespace == "" {
			return c, false
		}
		c.Scope, c.Name = "maven", strings.ReplaceAll(namespace, "/", ".")+":"+name
	case "deb", "rpm", "apk":
		id, release := namespace, ""
		if d := q.Get("distro"); d != "" {
			if i := strings.LastIndex(d, "-"); i > 0 {
				id, release = d[:i], d[i+1:]
			}
		}
		if c.Scope = osScope(id, release); c.Scope == "" {
			return c, false
		}
		c.Name, c.Arch = name, q.Get("arch")
		if e := q.Get("epoch"); e != "" && kind == "rpm" {
			c.Version = e + ":" + c.Version
		}
		c.Source, c.SourceVersion, _ = strings.Cut(q.Get("upstream"), "@")
		if kind == "rpm" {
			c.Source = rpmSourceName(c.Source)
			c.SourceVersion = ""
		}
	default:
		return c, false
	}
	c.Name = packageName(c.Scope, c.Name)
	return c, true
}

// rpmSourceName turns name-version-release.src.rpm into its source name.
func rpmSourceName(s string) string {
	if !strings.HasSuffix(s, ".src.rpm") {
		return s
	}
	s = strings.TrimSuffix(s, ".src.rpm")
	for i := 0; i < 2; i++ {
		n := strings.LastIndex(s, "-")
		if n <= 0 {
			return ""
		}
		s = s[:n]
	}
	return s
}
