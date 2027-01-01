package filecheck

import (
	"strings"
)

// isStack finds a template without its version line by the types of its resources.
func isStack(resources *value) bool {
	if resources == nil || resources.kind != dict {
		return false
	}
	for _, r := range resources.fields {
		if strings.Contains(r.get("Type").str(), "::") {
			return true
		}
	}
	return false
}

func (s *scan) cloudFormation(src *source, v *value) {
	parameters := v.get("Parameters")
	resources := v.fields["Resources"]
	if resources == nil || resources.kind != dict {
		s.note(src.name, v.line, true, "the Resources part is missing or is filled in later")
		return
	}
	r := resolver{resources: resources}
	block := func(part *value, i int) *value {
		return &value{line: part.lines[i], end: max(part.lines[i], part.fields[part.keys[i]].end)}
	}
	if parameters != nil && parameters.kind == dict {
		for i, name := range parameters.keys {
			s.run(&target{level: "parameter", name: "parameter " + name, namespace: name, v: parameters.fields[name], block: block(parameters, i), src: src})
		}
	}
	if v.get("Transform") != nil || resources.open {
		s.note(src.name, v.line, false, "this template has a Transform. What AWS adds with it is not seen here. AWS::Serverless resources are not checked")
	}
	for i, name := range resources.keys {
		res := resources.fields[name]
		b := block(resources, i)
		if strings.HasPrefix(name, "Fn::") || res.kind != dict {
			s.note(src.name, b.line, false, "the resources of %s are made later, so they are not checked", name)
			continue
		}
		props := res.get("Properties").change(r.resolve)
		if props == nil {
			props = &value{kind: dict, line: b.line}
		}
		s.run(&target{level: "resource", kind: res.get("Type").str(), name: res.get("Type").str() + " " + name, v: props, block: b, src: src})
	}
}

// resolver works out the functions of a template where the file alone decides.
// Everything else is filled in later: parameters can have any value, also when
// they have a default.
type resolver struct{ resources *value }

func (r resolver) resolve(v *value) *value {
	if v.kind == scalar && strings.Contains(v.text, "{{resolve:") {
		return template(v, "{{")
	}
	if v.kind != dict || len(v.keys) != 1 {
		return v
	}
	arg := v.fields[v.keys[0]]
	out := unsure(v.line)
	out.end = v.end
	switch v.keys[0] {
	case "Ref":
		name := arg.str()
		if name == "AWS::NoValue" {
			return &value{line: v.line}
		}
		out.ref = strings.HasPrefix(name, "AWS::") || r.resources.fields[name] != nil
	case "Fn::GetAtt":
		out.ref = true
	case "Fn::Sub":
		if arg != nil && arg.kind == list && len(arg.items) > 0 {
			arg = arg.items[0]
		}
		if arg == nil || arg.kind != scalar {
			return out
		}
		// ${!x} is how a template writes ${x} itself.
		text := *arg
		text.line = v.line
		if !strings.Contains(strings.ReplaceAll(text.text, "${!", ""), "${") {
			text.text = strings.ReplaceAll(text.text, "${!", "${")
			return &text
		}
		return template(&text, "${")
	case "Fn::Join":
		return join(arg, out)
	case "Fn::If":
		// Both ways can be the same.
		if arg != nil && arg.kind == list && len(arg.items) == 3 {
			if a, b := arg.items[1], arg.items[2]; a.kind == scalar && b.kind == scalar && a.text == b.text {
				return a
			}
		}
	case "Condition":
	default:
		if !strings.HasPrefix(v.keys[0], "Fn::") {
			return v
		}
	}
	return out
}

func join(arg, out *value) *value {
	if arg == nil || arg.kind != list || len(arg.items) != 2 || arg.items[0].kind != scalar || arg.items[1].kind != list {
		return out
	}
	sep, parts := arg.items[0].text, arg.items[1].items
	var text strings.Builder
	known := true
	for i, p := range parts {
		if i > 0 {
			text.WriteString(sep)
		}
		if p.kind != scalar {
			if known {
				out.text = text.String() + p.text
			}
			known = false
			text.Reset()
			text.WriteString(p.suffix)
			continue
		}
		text.WriteString(p.text)
	}
	if known {
		return &value{kind: scalar, line: out.line, end: out.end, text: text.String()}
	}
	out.suffix = text.String()
	return out
}
