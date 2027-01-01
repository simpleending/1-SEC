package filecheck

import (
	"cmp"
	"fmt"
	"path"
	"path/filepath"
	"slices"
	"strings"
)

// This file checks Terraform source files with the checks for a plan. Fixed values,
// the defaults of variables, locals and references inside one folder are worked out.
// Functions, count, for_each and everything that the provider or a caller decides are
// filled in later, so they are never a pass.

const (
	maxTerraform = 4 << 20   // one source file
	maxWorked    = 1_000_000 // values worked out in one folder
	maxWorkText  = 1 << 20   // one text that is put together
)

var terraformEnds = []string{".tf", ".tofu", ".tf.json", ".tofu.json"}

func isTerraform(name string) bool {
	name = strings.ToLower(name)
	return slices.ContainsFunc(terraformEnds, func(end string) bool { return strings.HasSuffix(name, end) })
}

// isTerraformValues says if Terraform reads the values in this file by itself.
func isTerraformValues(name string) bool {
	base := path.Base(filepath.ToSlash(name))
	return base == "terraform.tfvars" || base == "terraform.tfvars.json" || strings.HasSuffix(base, ".auto.tfvars") || strings.HasSuffix(base, ".auto.tfvars.json")
}

// terraformFolder is all source files of one folder, which belong together.
type terraformFolder struct {
	name      string // as shown
	files     []*terraformFile
	values    []*terraformFile
	variables map[string]*expr // nil without a default, or when somebody else decides
	locals    map[string]*expr
	blocks    map[string]*hclBlock // by type and name; of data with data. before it
	blind     bool                 // a file with values could not be read
	worked    int
	busy      map[string]bool
}

type terraformFile struct {
	src  *source
	body *hclBody
}

// override says if the file changes what other files of the folder say.
func (f *terraformFile) override() bool {
	name := strings.ToLower(path.Base(f.src.name))
	for _, end := range terraformEnds {
		if base, ok := strings.CutSuffix(name, end); ok {
			return base == "override" || strings.HasSuffix(base, "_override")
		}
	}
	return false
}

// terraformFile keeps one source file until the whole folder is known.
func (s *scan) terraformFile(folder, name string, data []byte) {
	values := isTerraformValues(name)
	f := s.terraformFolders[folder]
	if f == nil {
		f = &terraformFolder{name: path.Dir(name), variables: map[string]*expr{}, locals: map[string]*expr{}, blocks: map[string]*hclBlock{}, busy: map[string]bool{}}
		s.terraformFolders[folder] = f
	}
	text, err := plainText(data)
	if err == nil && len(text) > maxTerraform {
		err = fmt.Errorf("larger than %d MiB", maxTerraform>>20)
	}
	if err == nil && s.sourceValues > maxKept {
		err = fmt.Errorf("a run keeps at most %d values of Terraform files. Check parts of the folder on their own", maxKept)
	}
	if err != nil {
		s.note(name, 0, true, "not read: %v", err)
		f.blind = f.blind || values
		return
	}
	file := &terraformFile{src: &source{name: name, lines: strings.Split(string(text), "\n")}}
	count := 0
	if strings.HasSuffix(strings.ToLower(name), ".json") {
		file.body, count, err = jsonBody(text, values)
	} else {
		file.body, count, err = parseHCL(text)
		if !values {
			file.src.readSkips(0, len(file.src.lines))
		}
	}
	s.sourceValues += count
	if err != nil {
		s.note(name, 0, true, "not read to the end: %v", err)
		f.blind = f.blind || values
	}
	switch {
	case values:
		f.values = append(f.values, file)
	case len(file.body.blocks) == 0:
		s.report.Other++
	default:
		s.read("terraform", file.src)
		f.files = append(f.files, file)
	}
}

// terraformSources checks the folders after all files are read.
func (s *scan) terraformSources() {
	if len(s.terraformFolders) == 0 {
		return
	}
	var names []string
	for name, f := range s.terraformFolders {
		names = append(names, name)
		f.collect()
	}
	slices.Sort(names)
	for _, name := range names {
		for _, file := range s.terraformFolders[name].files {
			for _, b := range file.body.blocks {
				if b.kind == "module" {
					s.terraformModule(name, file.src, b)
				}
			}
		}
	}
	for _, name := range names {
		f := s.terraformFolders[name]
		for _, file := range f.files {
			if file.override() {
				continue
			}
			for _, b := range file.body.blocks {
				if b.kind == "resource" && len(b.labels) == 2 {
					s.terraformResource(f, file.src, b)
				}
			}
			s.checkSkips(file.src)
		}
		if f.worked > maxWorked {
			s.note(f.name, 0, true, "not everything is worked out: the references of this folder lead to more than %d values", maxWorked)
		}
	}
}

// terraformModule finds out who fills in the variables of another folder.
func (s *scan) terraformModule(folder string, src *source, b *hclBlock) {
	from := b.body.attribute("source")
	if from == nil || from.kind != exprText {
		s.note(src.name, b.line, false, "the source of module %s is not a fixed text, so it is not checked", b.label(0))
		return
	}
	if !strings.HasPrefix(from.text, "./") && !strings.HasPrefix(from.text, "../") {
		s.note(src.name, b.line, false, "module %s comes from elsewhere, so it is not checked", b.label(0))
		return
	}
	to := s.terraformFolders[path.Join(folder, from.text)]
	if to == nil || len(to.files) == 0 {
		s.note(src.name, b.line, false, "the folder of module %s is not part of this check", b.label(0))
		return
	}
	for _, a := range b.body.attributes {
		if _, ok := to.variables[a.name]; ok {
			to.variables[a.name] = nil
		}
	}
}

// collect makes the lists of names. A name that stands twice has no certain value.
func (f *terraformFolder) collect() {
	slices.SortFunc(f.files, func(a, b *terraformFile) int { return cmp.Compare(a.src.name, b.src.name) })
	for _, changes := range []bool{false, true} { // files that change others come last
		for _, file := range f.files {
			if file.override() != changes {
				continue
			}
			for _, b := range file.body.blocks {
				f.collectBlock(b, changes)
			}
		}
	}
	slices.SortFunc(f.values, func(a, b *terraformFile) int {
		x, y := path.Base(a.src.name), path.Base(b.src.name)
		return cmp.Or(cmp.Compare(valuesOrder(x), valuesOrder(y)), cmp.Compare(x, y))
	})
	for _, file := range f.values {
		for _, a := range file.body.attributes {
			if _, ok := f.variables[a.name]; ok {
				f.variables[a.name] = a.value
			}
		}
	}
}

func valuesOrder(name string) int {
	switch name {
	case "terraform.tfvars":
		return 0
	case "terraform.tfvars.json":
		return 1
	}
	return 2
}

func (f *terraformFolder) collectBlock(b *hclBlock, override bool) {
	switch {
	case b.kind == "variable" && len(b.labels) == 1:
		value := b.body.attribute("default")
		old, twice := f.variables[b.labels[0]]
		switch {
		case twice && override && value == nil:
			value = old
		case twice && !override:
			value = nil
		}
		f.variables[b.labels[0]] = value
	case b.kind == "locals":
		for _, a := range b.body.attributes {
			if _, twice := f.locals[a.name]; twice && !override {
				a.value = &expr{line: a.line}
			}
			f.locals[a.name] = a.value
		}
	case (b.kind == "resource" || b.kind == "data") && len(b.labels) == 2:
		name := strings.Join(b.labels, ".")
		if b.kind == "data" {
			name = "data." + name
		}
		old, twice := f.blocks[name]
		switch {
		case twice && override:
			if old != nil {
				old.body = overridden(old.body, b.body)
			}
		case twice:
			f.blocks[name] = nil
		default:
			f.blocks[name] = b
		}
	}
}

// overridden is a block with the changes of an override file. What the change says
// replaces the whole setting. It is unknown here, because its line is in another file.
func overridden(old, change *hclBody) *hclBody {
	out := &hclBody{}
	replaced := map[string]bool{}
	replace := func(name string) {
		if !replaced[name] {
			replaced[name] = true
			out.attributes = append(out.attributes, hclAttribute{name: name, value: &expr{}})
		}
	}
	for _, a := range change.attributes {
		replace(a.name)
	}
	for _, b := range change.blocks {
		if b.kind == "dynamic" {
			replace(b.label(0))
		} else if b.kind != "lifecycle" {
			replace(b.kind)
		}
	}
	for _, a := range old.attributes {
		if !replaced[a.name] {
			out.attributes = append(out.attributes, a)
		}
	}
	for _, b := range old.blocks {
		if !replaced[b.kind] && (b.kind != "dynamic" || !replaced[b.label(0)]) {
			out.blocks = append(out.blocks, b)
		}
	}
	return out
}

func (s *scan) terraformResource(f *terraformFolder, src *source, b *hclBlock) {
	if s.timeUp() {
		s.late++
		return
	}
	made := yes
	for _, name := range []string{"count", "for_each"} {
		e := b.body.attribute(name)
		if e == nil {
			continue
		}
		v := f.work(e, 0)
		n, known := v.number()
		if name == "for_each" {
			n, known = int64(len(v.items)+len(v.keys)), yes
			if v.kind != list && v.kind != dict || v.open {
				known = unclear
			}
		}
		switch {
		case known != yes:
			made = unclear
		case n <= 0:
			return
		}
	}
	v := f.body(b.body, b.line, 0)
	v.line, v.end = b.line, b.end
	if options := v.fields["domain_endpoint_options"]; options != nil && options.get() != nil {
		// The provider turns it on when the block is there.
		if d := firstOf(options); d.kind == dict && !d.open && d.fields["enforce_https"] == nil {
			d.put("enforce_https", d.line, &value{kind: scalar, line: d.line, text: "true"})
		}
	}
	s.run(&target{level: "resource", kind: b.labels[0], name: strings.Join(b.labels, "."), v: v, block: v, src: src, terraform: true, written: true, perhaps: made != yes})
}

// firstOf is the only entry of a list, or the value itself.
func firstOf(v *value) *value {
	if v.kind == list && len(v.items) == 1 {
		return v.items[0]
	}
	return v
}

// settingsOfTerraform are no settings of the resource.
var settingsOfTerraform = []string{"count", "for_each", "depends_on", "provider", "lifecycle", "connection", "provisioner"}

// body works out the inside of a block. Blocks with the same name become a list, as in
// a plan. at is the line to report, or 0 for the line of each part.
func (f *terraformFolder) body(b *hclBody, line, at int) *value {
	v := &value{kind: dict, line: cmp.Or(at, line), fields: map[string]*value{}}
	for _, a := range b.attributes {
		switch {
		case slices.Contains(settingsOfTerraform, a.name):
		case a.name == "dynamic" && a.value.kind == exprObject: // the JSON form
			for i := 0; i+1 < len(a.value.args); i += 2 {
				v.add(a.value.args[i].text, unsure(cmp.Or(at, a.line)))
			}
		default:
			item := f.work(a.value, at)
			if a.line == 0 { // from an override file
				item = unsure(v.line)
			}
			v.put(a.name, item.line, item)
		}
	}
	for _, block := range b.blocks {
		switch {
		case block.kind == "dynamic":
			v.add(block.label(0), unsure(cmp.Or(at, block.line)))
		case !slices.Contains(settingsOfTerraform, block.kind):
			item := f.body(block.body, block.line, at)
			item.end = cmp.Or(at, block.end)
			v.add(block.kind, item)
		}
	}
	return v
}

// add puts one more entry into the list with this name.
func (v *value) add(key string, item *value) {
	old := v.fields[key]
	if old == nil || old.kind != list {
		v.put(key, item.line, &value{kind: list, line: item.line, items: []*value{item}})
		return
	}
	old.items = append(old.items, item)
}

// spend counts the work. Names that lead to each other can make endless values from a
// short file.
func (f *terraformFolder) spend(n int) bool {
	f.worked += n
	return f.worked <= maxWorked
}

// work finds the value of an expression.
func (f *terraformFolder) work(e *expr, at int) *value {
	line := cmp.Or(at, e.line)
	if !f.spend(1) {
		return unsure(line)
	}
	switch e.kind {
	case exprNull:
		return &value{line: line}
	case exprText:
		return &value{kind: scalar, line: line, text: e.text}
	case exprTemplate:
		return f.template(e, line, at)
	case exprList:
		v := &value{kind: list, line: line}
		for _, a := range e.args {
			v.items = append(v.items, f.work(a, at))
		}
		return v
	case exprObject:
		v := &value{kind: dict, line: line, fields: map[string]*value{}}
		for i := 0; i+1 < len(e.args); i += 2 {
			if key := f.work(e.args[i], at); key.kind == scalar {
				v.put(key.text, key.line, f.work(e.args[i+1], at))
			} else {
				v.open = true
			}
		}
		return v
	case exprName:
		return f.reference(e, line)
	case exprCall:
		// The checks read a policy as a tree, so the JSON text itself is not made.
		if (e.text == "jsonencode" || e.text == "toset") && len(e.args) == 1 {
			if v := f.work(e.args[0], at); v.kind == dict || v.kind == list {
				return v
			}
		}
	case exprIf:
		a, b := f.work(e.args[1], at), f.work(e.args[2], at)
		switch f.work(e.args[0], at).truth() {
		case yes:
			return a
		case no:
			return b
		}
		if a.kind == scalar && b.kind == scalar && a.text == b.text {
			return a
		}
	case exprNot:
		switch f.work(e.args[0], at).truth() {
		case yes:
			return &value{kind: scalar, line: line, text: "false"}
		case no:
			return &value{kind: scalar, line: line, text: "true"}
		}
	}
	return unsure(line)
}

func (f *terraformFolder) template(e *expr, line, at int) *value {
	if len(e.args) == 1 {
		return f.work(e.args[0], at)
	}
	parts := &value{kind: list, line: line}
	size := 0
	for _, a := range e.args {
		part := f.work(a, at)
		size += len(part.text) + len(part.suffix) + len(part.sample)
		parts.items = append(parts.items, part)
	}
	if size > maxWorkText || !f.spend(size/256) {
		return unsure(line)
	}
	return join(&value{kind: list, items: []*value{{kind: scalar}, parts}}, unsure(line))
}

// reference follows a name to what stands behind it in the same folder. Its value gets
// the line of the name, because the other place can be in another file.
func (f *terraformFolder) reference(e *expr, line int) *value {
	next := func(i int) string {
		if i < len(e.steps) {
			return e.steps[i].name
		}
		return ""
	}
	follow := func(name string, to *expr, from int) *value {
		if to == nil || f.busy[name] || len(f.busy) > maxDepth {
			return unsure(line)
		}
		f.busy[name] = true
		defer delete(f.busy, name)
		return f.walk(f.work(to, line), e.steps[from:], line)
	}
	switch e.text {
	case "var":
		if f.blind {
			return unsure(line)
		}
		return follow("var."+next(0), f.variables[next(0)], min(1, len(e.steps)))
	case "local":
		return follow("local."+next(0), f.locals[next(0)], min(1, len(e.steps)))
	case "each", "count", "self", "path", "terraform", "module":
		return unsure(line)
	}
	name, from := e.text+"."+next(0), 1
	if e.text == "data" {
		name, from = "data."+next(0)+"."+next(1), 2
	}
	b := f.blocks[name]
	if b == nil {
		return unsure(line)
	}
	if from < len(e.steps) && e.steps[from].key != nil {
		from++ // one of several that count or for_each makes
	}
	attribute := next(from)
	if attribute == "" {
		return unsure(line)
	}
	if e.text == "data" {
		if b.label(0) == "aws_iam_policy_document" && (attribute == "json" || attribute == "minified_json") && !f.busy[name] {
			f.busy[name] = true
			defer delete(f.busy, name)
			return f.document(b.body, line)
		}
	} else if written := b.body.attribute(attribute); written != nil && written.kind != exprNull {
		return follow(name+"."+attribute, written, from+1)
	}
	out := unsure(line)
	out.sample = terraformSample(e.text == "data", b.label(0), attribute)
	out.ref = out.sample != ""
	return out
}

// walk takes the steps into a known value.
func (f *terraformFolder) walk(v *value, steps []step, line int) *value {
	for _, s := range steps {
		name := s.name
		if s.key != nil {
			key := f.work(s.key, line)
			if key.kind != scalar {
				return unsure(line)
			}
			name = key.text
		}
		switch v.kind {
		case dict:
			v = v.fields[name]
		case list:
			n, known := (&value{kind: scalar, text: name}).number()
			if known != yes || n < 0 || n >= int64(len(v.items)) {
				return unsure(line)
			}
			v = v.items[n]
		default:
			return unsure(line)
		}
		if v == nil {
			return unsure(line)
		}
	}
	return v
}

// terraformSample shows what an attribute that the provider fills in looks like. It is
// empty when it can be anything.
func terraformSample(data bool, kind, attribute string) string {
	const account = "123456789012"
	if data {
		return map[string]string{"aws_caller_identity.account_id": account, "aws_partition.partition": "aws", "aws_region.name": "us-east-1", "aws_region.region": "us-east-1",
			"aws_partition.dns_suffix": "amazonaws.com"}[kind+"."+attribute]
	}
	if !strings.HasPrefix(kind, "aws_") {
		return ""
	}
	arn := attribute == "arn" || strings.HasSuffix(attribute, "_arn")
	switch {
	case arn && kind == "aws_s3_bucket":
		return "arn:aws:s3:::name"
	case arn && kind == "aws_iam_role":
		return "arn:aws:iam::" + account + ":role/name"
	case arn, attribute == "id" && slices.Contains([]string{"aws_sns_topic", "aws_iam_policy", "aws_secretsmanager_secret"}, kind):
		return "arn:aws:x:us-east-1:" + account + ":name"
	case attribute == "id" && kind == "aws_vpc":
		return "vpc-1"
	case attribute == "id" && kind == "aws_vpc_endpoint":
		return "vpce-1"
	case attribute == "id", attribute == "name", attribute == "bucket", attribute == "key_id":
		return "name"
	}
	return ""
}

// document builds the policy that data aws_iam_policy_document makes.
func (f *terraformFolder) document(b *hclBody, line int) *value {
	in := f.body(b, line, line)
	for _, name := range []string{"override_json", "override_policy_documents"} {
		if in.get(name) != nil {
			return unsure(line) // it can change each statement
		}
	}
	of := func(v *value, key string) []*value {
		items, known := v.get(key).each()
		if !known {
			items = []*value{unsure(line)}
		}
		return items
	}
	statements := &value{kind: list, line: line}
	out := &value{kind: dict, line: line, fields: map[string]*value{}}
	out.put("Statement", line, statements)
	for _, s := range of(in, "statement") {
		if s.kind != dict {
			statements.items = append(statements.items, unsure(line))
			continue
		}
		made := &value{kind: dict, line: line, fields: map[string]*value{}}
		if s.get("effect") == nil {
			made.put("Effect", line, &value{kind: scalar, line: line, text: "Allow"})
		}
		for _, names := range [][2]string{{"effect", "Effect"}, {"actions", "Action"}, {"not_actions", "NotAction"}, {"resources", "Resource"}, {"not_resources", "NotResource"}} {
			if item := s.get(names[0]); item != nil {
				made.put(names[1], line, item)
			}
		}
		for _, names := range [][2]string{{"principals", "Principal"}, {"not_principals", "NotPrincipal"}} {
			if s.get(names[0]) == nil {
				continue
			}
			who := &value{kind: dict, line: line, fields: map[string]*value{}}
			for _, p := range of(s, names[0]) {
				kind := p.get("type").str()
				if kind == "" {
					who = unsure(line)
					break
				}
				for _, id := range of(p, "identifiers") {
					who.add(kind, id)
				}
			}
			made.put(names[1], line, who)
		}
		if s.get("condition") != nil {
			tests := &value{kind: dict, line: line, fields: map[string]*value{}}
			for _, c := range of(s, "condition") {
				test, variable := c.get("test").str(), c.get("variable").str()
				if test == "" || variable == "" {
					tests.open = true
					continue
				}
				if tests.fields[test] == nil {
					tests.put(test, line, &value{kind: dict, line: line, fields: map[string]*value{}})
				}
				values := c.get("values")
				if values == nil {
					values = unsure(line)
				}
				tests.fields[test].put(variable, line, values)
			}
			made.put("Condition", line, tests)
		}
		statements.items = append(statements.items, made)
	}
	for _, name := range []string{"source_json", "source_policy_documents"} {
		if in.get(name) != nil {
			statements.items = append(statements.items, unsure(line)) // more statements
		}
	}
	return out
}

// jsonBody reads the JSON form of a source file, or a file with values.
func jsonBody(text []byte, values bool) (*hclBody, int, error) {
	out, r := &hclBody{}, &reader{}
	docs, err := r.readJSON(text)
	if err != nil {
		return out, r.count, err
	}
	if len(docs) != 1 {
		return out, r.count, fmt.Errorf("%d JSON values instead of one", len(docs))
	}
	if values {
		out.attributes = jsonAttributes(docs[0], false)
		return out, r.count, nil
	}
	tops, _ := docs[0].each()
	for _, top := range tops {
		for _, kind := range top.keys {
			if n, ok := jsonLabels[kind]; ok {
				jsonBlocks(out, kind, nil, n, top.fields[kind])
			}
		}
	}
	return out, r.count, nil
}

// jsonLabels says how many names each kind of block has.
var jsonLabels = map[string]int{"resource": 2, "data": 2, "variable": 1, "module": 1, "locals": 0, "output": 1, "provider": 1, "terraform": 0}

// jsonBlocks finds the blocks below the objects that have their names.
func jsonBlocks(out *hclBody, kind string, labels []string, deeper int, v *value) {
	items, _ := v.each()
	for _, item := range items {
		if item.kind != dict {
			continue
		}
		if deeper == 0 {
			b := &hclBlock{kind: kind, labels: labels, line: item.line, end: item.line, body: &hclBody{}}
			b.body.attributes = jsonAttributes(item, kind != "variable")
			out.blocks = append(out.blocks, b)
			continue
		}
		for _, name := range item.keys {
			jsonBlocks(out, kind, append(slices.Clone(labels), name), deeper-1, item.fields[name])
		}
	}
}

func jsonAttributes(v *value, templates bool) (out []hclAttribute) {
	for i, name := range v.keys {
		if name != "//" { // a comment
			out = append(out, hclAttribute{name, v.lines[i], jsonExpr(v.fields[name], templates)})
		}
	}
	return out
}

// jsonExpr turns a JSON value into an expression. Its texts can hold ${ }.
func jsonExpr(v *value, templates bool) *expr {
	e := &expr{line: v.line}
	switch v.kind {
	case null:
		e.kind = exprNull
	case scalar:
		if templates {
			return parseTemplate(v.text, v.line)
		}
		e.kind, e.text = exprText, v.text
	case list:
		e.kind = exprList
		for _, item := range v.items {
			e.args = append(e.args, jsonExpr(item, templates))
		}
	case dict:
		e.kind = exprObject
		for i, key := range v.keys {
			name := &expr{kind: exprText, line: v.lines[i], text: key}
			if templates {
				name = parseTemplate(key, v.lines[i])
			}
			e.args = append(e.args, name, jsonExpr(v.fields[key], templates))
		}
	}
	return e
}
