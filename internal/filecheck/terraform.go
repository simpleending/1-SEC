package filecheck

import (
	"regexp"
	"slices"
	"strings"
)

// terraform reads the output of terraform show -json, of a plan or of a state.
func (s *scan) terraform(src *source, v *value) {
	if v.get("errored").truth() == yes || v.get("complete").truth() == no && v.get("resource_changes") != nil {
		s.note(src.name, 1, true, "the plan says that it is not complete, so resources can be missing here")
	}
	if changes := v.get("resource_changes"); changes != nil {
		written := map[string]*value{}
		configured(v.at("configuration.root_module"), "", written)
		items, _ := changes.each()
		for _, c := range items {
			change := c.get("change")
			actions, _ := change.get("actions").texts()
			if c.get("mode").str() == "data" || change.get("after") == nil && !slices.Contains(actions, "create") || slices.Equal(actions, []string{"forget"}) || c.get("deposed") != nil {
				continue // it is removed, or only read
			}
			after := change.get("after")
			if after == nil {
				after = &value{kind: dict, line: c.line, fields: map[string]*value{}}
			}
			address := c.get("address").str()
			s.resource(src, address, c.get("type").str(), overlay(after, change.get("after_unknown"), written[indexRX.ReplaceAllString(address, "")], true), c)
		}
		return
	}
	s.module(src, v.at("values.root_module"), 0)
}

func (s *scan) module(src *source, m *value, depth int) {
	resources, _ := m.get("resources").each()
	for _, r := range resources {
		if props := r.get("values"); r.get("mode").str() != "data" && props != nil {
			s.resource(src, r.get("address").str(), r.get("type").str(), props, r)
		}
	}
	children, _ := m.get("child_modules").each()
	for _, c := range children {
		s.module(src, c, depth+1)
	}
}

func (s *scan) resource(src *source, address, kind string, props, block *value) {
	s.run(&target{level: "resource", kind: kind, name: address, v: props, block: block, src: src, terraform: true})
}

// indexRX matches the count or for_each part of an address.
var indexRX = regexp.MustCompile(`\[(?:\d+|"(?:[^"\\]|\\.)*")\]`)

// configured lists which settings each resource really has in the source files.
func configured(m *value, prefix string, out map[string]*value) {
	resources, _ := m.get("resources").each()
	for _, r := range resources {
		if e := r.get("expressions"); e != nil {
			out[prefix+r.get("address").str()] = e
		} else {
			out[prefix+r.get("address").str()] = &value{kind: dict}
		}
	}
	calls := m.get("module_calls")
	if calls == nil || calls.kind != dict {
		return
	}
	for _, name := range calls.keys {
		configured(calls.get(name, "module"), prefix+"module."+name+".", out)
	}
}

// overlay marks what Terraform does not know yet. A setting that is unknown but not
// in the source files is left to the provider, which is the same as not set.
func overlay(after, coming, written *value, top bool) *value {
	switch {
	case coming == nil || coming.truth() == no:
		return after
	case coming.truth() == yes:
		line := coming.line
		if after != nil {
			line = after.line
		}
		return unsure(line)
	case after == nil || after.kind != coming.kind:
		if !slices.ContainsFunc(coming.items, func(v *value) bool { return v.kind != dict || len(v.keys) > 0 }) && len(coming.keys) == 0 {
			return after // an empty list or map says that nothing is unknown
		}
		return unsure(coming.line)
	case after.kind == list:
		for i, item := range coming.items {
			if i < len(after.items) {
				after.items[i] = overlay(after.items[i], item, nil, false)
			} else {
				after.items = append(after.items, unsure(after.line))
			}
		}
	case after.kind == dict:
		for _, key := range coming.keys {
			if top && written != nil && written.fields[key] == nil && coming.fields[key].truth() == yes {
				continue
			}
			v := overlay(after.fields[key], coming.fields[key], nil, false)
			if v == nil {
				continue
			}
			if _, ok := after.fields[key]; !ok {
				after.put(key, v.line, v)
			} else {
				after.fields[key] = v
			}
		}
	}
	return after
}

// prop reads a setting by its name in CloudFormation or in Terraform.
func (t *target) prop(cloudFormation, terraform string) *value {
	if t.terraform {
		if terraform == "" {
			return nil
		}
		return t.v.at(terraform)
	}
	if cloudFormation == "" {
		return nil
	}
	return t.v.at(cloudFormation)
}

// label is the name of a setting for people.
func (t *target) label(cloudFormation, terraform string) string {
	if t.terraform {
		return terraform
	}
	return cloudFormation[strings.LastIndex(cloudFormation, ".")+1:]
}
