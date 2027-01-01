package core

import (
	_ "embed"
	"regexp"
	"slices"
	"strings"
	"sync"
)

// The numbers of known attack techniques: from MITRE ATT&CK, and for attacks on
// AI systems from MITRE ATLAS. Each alert carries them in metadata.techniques.

//go:embed techniques.txt
var techniqueTable string

//go:embed technique_names.txt
var techniqueNameTable string

// AttackVersion is the version of MITRE ATT&CK that the numbers come from.
const AttackVersion = "20.2"

// Technique is one known way to attack, with the alerts that are about it.
type Technique struct {
	ID      string              `json:"id"`
	Matrix  string              `json:"matrix"` // enterprise, ics or atlas
	Name    string              `json:"name"`
	Modules map[string][]string `json:"modules"` // alert types of each module
}

var readTechniques = sync.OnceValue(func() (table struct {
	byAlert map[string][]string // module and type
	inText  map[string][]string // numbers that only some alerts of the type name
	modules map[string]bool
	names   map[string][2]string
}) {
	table.byAlert, table.inText = map[string][]string{}, map[string][]string{}
	table.modules, table.names = map[string]bool{}, map[string][2]string{}
	module := ""
	for line := range strings.Lines(techniqueTable) {
		line = strings.TrimSpace(line)
		if name, ok := strings.CutPrefix(line, "["); ok {
			module = strings.TrimSuffix(name, "]")
			table.modules[module] = true
			continue
		}
		kind, list, ok := strings.Cut(line, ": ")
		if !ok || line[0] == '#' {
			continue
		}
		list, more, _ := strings.Cut(list, "; ")
		if more != "" {
			table.inText[module+" "+kind] = strings.Split(more, ", ")
		}
		table.byAlert[module+" "+kind] = nil
		if list != "-" {
			table.byAlert[module+" "+kind] = strings.Split(list, ", ")
		}
	}
	for line := range strings.Lines(techniqueNameTable) {
		if part := strings.SplitN(strings.TrimSpace(line), "|", 3); len(part) == 3 {
			table.names[part[0]] = [2]string{part[1], part[2]}
		}
	}
	return table
})

var techniqueNumber = regexp.MustCompile(`\b(?:AML\.T\d{4}|T\d{4})(?:\.\d{3})?\b`)

// nameTechniques gives an alert of a built-in module its techniques. Numbers in
// our own words come first, because one type of alert can have several causes.
// Only the end of the description counts: what stands before it can be the text
// of an attacker.
func nameTechniques(alert *Alert) {
	if alert.Metadata["techniques"] != nil {
		return
	}
	table := readTechniques()
	if !table.modules[alert.Module] {
		return
	}
	var found []string
	if at := strings.LastIndex(alert.Description, "MITRE ATT&CK "); at >= 0 {
		rest := alert.Description[at+len("MITRE ATT&CK "):]
		if numbers := techniqueNumber.FindAllString(rest, 8); len(strings.Trim(techniqueNumber.ReplaceAllString(rest, ""), " ,.")) == 0 {
			found = numbers
		}
	}
	if found == nil {
		found = table.byAlert[alert.Module+" "+alert.Type]
	}
	var ids []string
	for _, id := range found {
		if _, ok := table.names[id]; ok && !slices.Contains(ids, id) {
			ids = append(ids, id)
		}
	}
	if len(ids) > 0 {
		if alert.Metadata == nil {
			alert.Metadata = map[string]any{}
		}
		alert.Metadata["techniques"] = strings.Join(ids, ", ")
	}
}

// Techniques lists what the alerts of the built-in modules are about, in order.
func Techniques() []Technique {
	table := readTechniques()
	byID := map[string]*Technique{}
	for alert, ids := range table.byAlert {
		module, kind, _ := strings.Cut(alert, " ")
		for _, id := range slices.Concat(ids, table.inText[alert]) {
			t := byID[id]
			if t == nil {
				t = &Technique{ID: id, Matrix: table.names[id][0], Name: table.names[id][1], Modules: map[string][]string{}}
				byID[id] = t
			}
			t.Modules[module] = append(t.Modules[module], kind)
		}
	}
	list := make([]Technique, 0, len(byID))
	for _, t := range byID {
		for _, kinds := range t.Modules {
			slices.Sort(kinds)
		}
		list = append(list, *t)
	}
	slices.SortFunc(list, func(a, b Technique) int { return strings.Compare(a.ID, b.ID) })
	return list
}
