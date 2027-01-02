package exposure

import (
	"encoding/json"
	"maps"
	"path"
	"regexp"
	"slices"
	"strings"
)

// DirectPackage is a package that somebody wrote down by name, and not one that
// another package brought along.
type DirectPackage struct {
	Scope string `json:"ecosystem"`
	Name  string `json:"package"`
	File  string `json:"file"`
}

const maxDirect = 20_000

func (p *Project) direct(file, scope, name string) {
	d := DirectPackage{scope, clean(name, 214), clean(file, 1024)}
	if len(p.Direct) < maxDirect && d.Name != "" && !slices.ContainsFunc(p.Direct, func(o DirectPackage) bool { return o.Scope == scope && o.Name == d.Name }) {
		p.Direct = append(p.Direct, d)
	}
}

var (
	pyList         = regexp.MustCompile(`(?ms)^[ \t]*[\w.-]+[ \t]*=[ \t]*\[(.*?)\][ \t]*(?:#.*)?$`)
	pyItem         = regexp.MustCompile(`["']([A-Za-z0-9][\w.-]*)[^"'\n]*["']`)
	pyKey          = regexp.MustCompile(`(?m)^[ \t]*["']?([A-Za-z0-9][\w.-]*)["']?[ \t]*=`)
	pyDependencies = regexp.MustCompile(`(?m)^[ \t]*dependencies[ \t]*=`)
	pipName        = regexp.MustCompile(`^([A-Za-z0-9][\w.-]*)[ \t]*(?:\[[^\]]*\][ \t]*)?(?:[=<>!~;#]|\r?\n?$)`)
	pyHead         = regexp.MustCompile(`(?m)^[ \t]*\[+([^\]\n]+)\]+`)
)

// readDirect finds the packages that a project file asks for by name.
func (p *Project) readDirect(file string, data []byte) {
	switch path.Base(file) {
	case "package.json":
		var doc struct {
			A map[string]string `json:"dependencies"`
			B map[string]string `json:"devDependencies"`
			C map[string]string `json:"optionalDependencies"`
		}
		if json.Unmarshal(data, &doc) != nil {
			return
		}
		for _, list := range []map[string]string{doc.A, doc.B, doc.C} {
			for _, name := range slices.Sorted(maps.Keys(list)) {
				if want := list[name]; strings.HasPrefix(want, "npm:") { // another name for a package
					name, _ = splitAt(strings.TrimPrefix(want, "npm:"))
				} else if strings.Contains(want, ":") { // a folder, a workspace or Git
					continue
				}
				p.direct(file, "npm", name)
			}
		}
	case "pyproject.toml":
		text := string(data)
		heads := pyHead.FindAllStringSubmatchIndex(text, -1)
		for i, h := range heads {
			end := len(text)
			if i+1 < len(heads) {
				end = heads[i+1][0]
			}
			name, body := strings.ReplaceAll(text[h[2]:h[3]], `"`, ""), text[h[1]:end]
			switch {
			case name == "project.optional-dependencies" || name == "dependency-groups":
				for _, list := range pyList.FindAllStringSubmatch(body, -1) {
					p.pythonItems(file, list[1])
				}
			case name == "project":
				if at := pyDependencies.FindStringIndex(body); at != nil {
					if list := pyList.FindStringSubmatch(body[at[0]:]); list != nil {
						p.pythonItems(file, list[1])
					}
				}
			case name == "tool.poetry.dependencies" || name == "tool.poetry.dev-dependencies" || strings.HasPrefix(name, "tool.poetry.group.") && strings.HasSuffix(name, ".dependencies"):
				for _, key := range pyKey.FindAllStringSubmatch(body, -1) {
					if !strings.EqualFold(key[1], "python") {
						p.direct(file, "pypi", packageName("pypi", key[1]))
					}
				}
			}
		}
	default: // a file for pip. One that a tool wrote says so
		if strings.Contains(string(data), "# via") {
			return
		}
		for line := range strings.Lines(string(data)) {
			if m := pipName.FindStringSubmatch(line); m != nil {
				p.direct(file, "pypi", packageName("pypi", m[1]))
			}
		}
	}
}

func (p *Project) pythonItems(file, list string) {
	for _, item := range pyItem.FindAllStringSubmatch(list, -1) {
		p.direct(file, "pypi", packageName("pypi", item[1]))
	}
}
