package filecheck

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

const (
	maxFile    = 16 << 20
	maxYAML    = 4 << 20 // also for a Dockerfile; the YAML reader needs far more memory than the text
	maxTotal   = 256 << 20
	maxEntries = 200_000
	maxFolders = 40        // deep
	maxKept    = 1_500_000 // values of all Kubernetes objects
	maxSkips   = 1000      // comments in one file
	maxDocs    = 20_000    // YAML documents in one file
)

// Folders that hold copies of other projects or of tools.
var passedOver = []string{".git", "node_modules", ".terraform"}

const (
	terraformSource = "Terraform source files are not read. Run: terraform plan -out=plan.bin, then terraform show -json plan.bin > plan.json, and check plan.json"
	templateFile    = "a template that is not filled in is not read. For a Helm chart run: helm template CHART | 1sec check --files -"
)

// Files checks one file, or all files in a folder. Links that leave the folder
// are not followed.
func Files(ctx context.Context, name string) (*Report, error) {
	info, err := os.Stat(name)
	if err != nil {
		return nil, err
	}
	s := newScan()
	if !info.IsDir() {
		if !info.Mode().IsRegular() {
			return nil, fmt.Errorf("%s is not an ordinary file", name)
		}
		f, err := os.Open(name)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		data, err := readAll(f)
		if err != nil {
			return nil, err
		}
		if isTerraform(name) {
			s.note(shownName(name), 0, false, terraformSource)
		} else if !s.file(shownName(name), data, true) {
			s.report.Other++
		}
		return s.finish(), nil
	}
	root, err := os.OpenRoot(name)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	if err := s.walk(ctx, root, shownFolder(name)); err != nil {
		return nil, err
	}
	return s.finish(), nil
}

// Stream checks a text, for example the output of helm template.
func Stream(r io.Reader, name string) (*Report, error) {
	data, err := readAll(r)
	if err != nil {
		return nil, err
	}
	s := newScan()
	if !s.file(shownName(name), data, true) {
		s.report.Other++
	}
	return s.finish(), nil
}

// shownFolder is the start of each file name. It is the folder as it was given, so
// that a report made at the top of a repository has paths of the repository.
func shownFolder(name string) string {
	name = filepath.ToSlash(filepath.Clean(name))
	if filepath.IsLocal(name) {
		return name
	}
	return "."
}

func readAll(r io.Reader) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, maxFile+1))
	if err == nil && len(data) > maxFile {
		err = errTooBig
	}
	return data, err
}

var errTooBig = fmt.Errorf("larger than %d MiB", maxFile>>20)

func (s *scan) walk(ctx context.Context, root *os.Root, shown string) error {
	entries, total := 0, 0
	terraform := map[string]int{}
	var links []string
	var read []fs.FileInfo
	open := func(name string) {
		at := shownName(path.Join(shown, name))
		f, err := root.Open(name)
		if err != nil {
			s.note(at, 0, true, "could not be opened: %v", plain(err))
			return
		}
		defer f.Close()
		info, err := f.Stat()
		if err != nil || !info.Mode().IsRegular() {
			s.note(at, 0, true, "is not an ordinary file")
			return
		}
		read = append(read, info)
		data, err := readAll(f)
		total += len(data)
		if err != nil {
			s.note(at, 0, isDockerfile(name) || looksRight(data), "not read: %v", plain(err))
			return
		}
		if !s.file(at, data, false) {
			s.report.Other++
		}
	}
	err := fs.WalkDir(root.FS(), ".", func(name string, d fs.DirEntry, err error) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		at := shownName(path.Join(shown, name))
		if err != nil {
			if name == "." {
				return err
			}
			s.note(at, 0, true, "could not be read: %v", plain(err))
			return fs.SkipDir
		}
		if entries++; entries > maxEntries || total > maxTotal || s.timeUp() {
			s.note(at, 0, true, "stopped here: a run reads at most %d files and folders and %d MiB, and takes at most %v. Check parts of the folder on their own", maxEntries, maxTotal>>20, maxTime)
			return fs.SkipAll
		}
		switch {
		case d.IsDir():
			if slices.Contains(passedOver, d.Name()) && name != "." {
				s.note(at, 0, false, "this folder is passed over")
				return fs.SkipDir
			}
			if strings.Count(name, "/") >= maxFolders {
				s.note(at, 0, true, "folders deeper than %d levels are not read", maxFolders)
				return fs.SkipDir
			}
		case d.Type()&(fs.ModeSymlink|fs.ModeIrregular) != 0: // a junction of Windows is irregular
			links = append(links, name)
		case isTerraform(name):
			terraform[path.Dir(at)]++
		case !readable(name) || !d.Type().IsRegular():
			s.report.Other++
		default:
			open(name)
		}
		return nil
	})
	if err != nil {
		return err
	}
	for _, name := range links {
		info, err := root.Stat(name) // refuses a link that leaves the folder
		switch {
		case err != nil:
			s.note(shownName(path.Join(shown, name)), 0, readable(name), "a broken link, or a link that leaves the folder, is not followed")
		case isTerraform(name) && info.Mode().IsRegular():
			terraform[path.Dir(shownName(path.Join(shown, name)))]++
		case !info.Mode().IsRegular() || !readable(name):
			// A folder is read at its own place.
		case total > maxTotal:
			s.note(shownName(path.Join(shown, name)), 0, true, "not read: the limit of %d MiB is reached", maxTotal>>20)
		case !slices.ContainsFunc(read, func(other fs.FileInfo) bool { return os.SameFile(info, other) }):
			open(name)
		}
	}
	for _, dir := range slices.Sorted(maps.Keys(terraform)) {
		s.note(dir, 0, false, "%d %s", terraform[dir], strings.Replace(terraformSource, "files are", "file(s) are", 1))
	}
	return nil
}

// plain leaves out the path, which the note already has.
func plain(err error) error {
	var p *fs.PathError
	if errors.As(err, &p) {
		return p.Err
	}
	return err
}

func isTerraform(name string) bool {
	name = strings.ToLower(name)
	return slices.ContainsFunc([]string{".tf", ".tofu", ".tf.json", ".tofu.json"}, func(end string) bool { return strings.HasSuffix(name, end) })
}

func isDockerfile(name string) bool {
	base := strings.ToLower(path.Base(filepath.ToSlash(name)))
	for _, word := range []string{"dockerfile", "containerfile"} {
		if base == word || strings.HasSuffix(base, "."+word) || strings.HasPrefix(base, word+".") && !strings.HasSuffix(base, "ignore") {
			return true
		}
	}
	return false
}

func readable(name string) bool {
	return isDockerfile(name) || slices.Contains([]string{".yaml", ".yml", ".json", ".template"}, strings.ToLower(path.Ext(name)))
}

var deploymentMark = regexp.MustCompile(`(?m)^\s*apiVersion\s*:|"apiVersion"\s*:|AWSTemplateFormatVersion|"?Type"?\s*:\s*["']?AWS::|"resource_changes"\s*:`)

// looksRight says if a broken or too large file looks like one that should be read.
func looksRight(data []byte) bool {
	if text, err := plainText(data); err == nil {
		data = text
	}
	return deploymentMark.Match(data)
}

var composeNameRX = regexp.MustCompile(`(?:^|[._-])compose(?:[._-]|$)`)

// expected says if somebody would miss this file in the result.
func expected(name string, data []byte) bool {
	return isDockerfile(name) || composeNameRX.MatchString(strings.ToLower(path.Base(filepath.ToSlash(name)))) || looksRight(data)
}

// file reads one file and runs the checks. It is false for a file of another kind.
func (s *scan) file(name string, data []byte, named bool) bool {
	if s.timeUp() {
		s.late++
		return true
	}
	text, err := plainText(data)
	if err != nil {
		if bytes.HasPrefix(data, []byte("PK\x03\x04")) && named {
			s.note(name, 0, true, "this looks like a plan in Terraform's own format. Run: terraform show -json %s > plan.json", path.Base(name))
			return true
		}
		if named || expected(name, data) {
			s.note(name, 0, true, "not read: %v", err)
			return true
		}
		return false
	}
	start := bytes.TrimLeft(text, " \t\r\n")
	isJSON := len(start) > 0 && (start[0] == '{' || start[0] == '[') && !strings.HasSuffix(strings.ToLower(name), "ml") && !isDockerfile(name)
	if len(text) > maxYAML && !isJSON {
		s.note(name, 0, named || expected(name, text), "not read: larger than %d MiB", maxYAML>>20)
		return true
	}
	src := &source{name: name, lines: strings.Split(string(text), "\n")}
	if isDockerfile(name) {
		src.lines = strings.Split(strings.ToValidUTF8(string(text), "\uFFFD"), "\n") // names from it become a part of search patterns
		return s.dockerfile(src, path.Base(strings.ToLower(name)) == "dockerfile")
	}
	r := &reader{}
	if isJSON {
		docs, err := r.readJSON(text)
		found := false
		for _, v := range docs {
			v.setEnds(len(src.lines))
			found = s.document(src, v) || found
		}
		if err != nil && (named || expected(name, text)) {
			s.note(name, 0, true, "not read to the end: %v", err)
			return true
		}
		return found
	}
	found := false
	docCount := 0
	for start := 0; start < len(src.lines); {
		if docCount++; docCount > maxDocs || s.timeUp() {
			s.note(name, start+1, named || found || expected(name, text), "not read from here on: a file has at most %d documents, and a run takes at most %v", maxDocs, maxTime)
			found = true
			break
		}
		end := start + 1
		for end < len(src.lines) && !newDocument(src.lines[end]) {
			end++
		}
		part := strings.Join(src.lines[start:end], "\n")
		docs, err := r.readYAML([]byte(part), start)
		src.readSkips(start, end)
		for _, v := range docs {
			v.setEnds(end)
			found = s.document(src, v) || found
		}
		switch {
		case err == nil || strings.TrimSpace(stripDirectives(part)) == "":
		case errors.Is(err, errDeep) || errors.Is(err, errLarge):
			s.note(name, start+1, true, "not read: %v", err)
			return true
		case strings.Contains(part, "{{"):
			s.note(name, start+1, false, templateFile)
			found = true
		case named || expected(name, []byte(part)):
			s.note(name, start+1, true, "not read: %v", strings.TrimPrefix(err.Error(), "yaml: "))
			found = true
		}
		start = end
	}
	if found {
		s.checkSkips(src)
	}
	return found
}

func newDocument(line string) bool {
	rest, ok := strings.CutPrefix(line, "---")
	return ok && (rest == "" || strings.ContainsAny(rest[:1], " \t\r"))
}

// stripDirectives leaves out the lines that can stand before a document.
func stripDirectives(part string) string {
	var out []string
	for _, line := range strings.Split(part, "\n") {
		if !strings.HasPrefix(line, "%") && !strings.HasPrefix(strings.TrimSpace(line), "#") {
			out = append(out, line)
		}
	}
	return strings.Join(out, "\n")
}

// document finds out what one document is.
func (s *scan) document(src *source, v *value) bool {
	if v == nil || v.kind != dict {
		return false
	}
	// Each form that the keys allow is read, so that an extra key cannot hide the rest.
	found := false
	if v.get("apiVersion") != nil && v.get("kind") != nil {
		found = true
		s.read("kubernetes", src)
		s.kubernetes(src, v.change(func(v *value) *value {
			if v.tagged {
				return unsure(v.line)
			}
			return template(v, "{{", "${", "<%")
		}))
	}
	if v.get("format_version") != nil {
		switch {
		case v.get("resource_changes") != nil, v.get("values", "root_module") != nil:
			s.read("terraform plan", src)
			s.terraform(src, v)
			return true
		case v.get("planned_values") != nil:
			s.note(src.name, v.line, true, "this plan has no resource_changes part, so it is not read. Use the whole output of terraform show -json")
			return true
		}
	}
	switch {
	case v.get("AWSTemplateFormatVersion") != nil || isStack(v.fields["Resources"]):
		s.read("cloudformation", src)
		s.cloudFormation(src, v)
	case found:
	case v.get("apiVersion") != nil && v.get("name") != nil && v.get("version") != nil:
		s.note(src.name, v.line, false, "%s", templateFile)
	case isCompose(src.name, v):
		s.read("docker compose", src)
		s.compose(src, v)
	default:
		return false
	}
	return true
}

// read counts a file once for each kind.
func (s *scan) read(what string, src *source) {
	if src.kind != what {
		src.kind = what
		s.report.Read[what]++
	}
}

// source is a file with its comments that skip a check.
type source struct {
	name    string
	kind    string
	lines   []string
	skips   []skip
	byCheck map[string]*accepted // made from the first sorted skips
	sorted  int
	// tooMany is set when comments beyond the limit have no effect.
	tooMany bool
}

type skip struct {
	check, reason string
	from, to      int // the lines it covers, when it stands before everything else
	at            int // the line it belongs to
}

var (
	skipRX   = regexp.MustCompile(`(?:^|\s)#\s*1sec:skip\b[ \t:]*([^\s:]*)[ \t:]*(.*?)\s*$`)
	reasonRX = regexp.MustCompile(`\pL.*\pL.*\pL`)
)

// readSkips reads the comments in these lines. A comment on its own line belongs to
// the next line with content. Before the first content it covers the whole document.
func (f *source) readSkips(start, end int) {
	first, next := 0, 0
	content := func(i int) bool {
		line := strings.TrimSpace(f.lines[i])
		return line != "" && line[0] != '#' && line[0] != '%' && !newDocument(f.lines[i])
	}
	for i := start; i < end; i++ {
		if content(i) {
			first = i + 1
			break
		}
	}
	for i := end - 1; i >= start; i-- {
		if content(i) {
			next = i + 1
		}
		m := skipRX.FindStringSubmatch(f.lines[i])
		if m == nil {
			continue
		}
		k := skip{check: m[1], reason: clip(m[2], 200), at: next}
		if k.at == 0 {
			k.at = i + 1
		}
		if k.at == first {
			k.from, k.to = first, end
		}
		if f.skips = append(f.skips, k); len(f.skips) > maxSkips {
			f.skips, f.tooMany = f.skips[:maxSkips], true
			return
		}
	}
}

// checkSkips reports comments that do nothing.
func (s *scan) checkSkips(src *source) {
	if src.tooMany {
		s.note(src.name, 0, true, "more than %d comments skip a check, so some have no effect", maxSkips)
	}
	known := IDs()
	for _, k := range src.skips {
		switch {
		case !slices.Contains(known, k.check):
			s.note(src.name, k.at, false, "the comment 1sec:skip names no check: %q. It has no effect", clip(k.check, 60))
		case !reasonRX.MatchString(k.reason):
			s.note(src.name, k.at, false, "the comment 1sec:skip %s gives no reason, so it has no effect", k.check)
		}
	}
}

// accepted are the working comments for one check.
type accepted struct{ single, whole []skip }

// skip returns the reason of a comment that accepts this check for this block.
func (f *source) skip(id string, block *value) string {
	if block == nil || len(f.skips) == 0 {
		return ""
	}
	if f.sorted != len(f.skips) {
		f.byCheck = map[string]*accepted{}
		for _, k := range f.skips {
			if !reasonRX.MatchString(k.reason) {
				continue
			}
			a := f.byCheck[k.check]
			if a == nil {
				a = &accepted{}
				f.byCheck[k.check] = a
			}
			a.single = append(a.single, k)
			if k.from > 0 {
				a.whole = append(a.whole, k)
			}
		}
		for _, a := range f.byCheck {
			slices.SortStableFunc(a.single, func(a, b skip) int { return a.at - b.at })
			slices.SortStableFunc(a.whole, func(a, b skip) int { return a.from - b.from })
		}
		f.sorted = len(f.skips)
	}
	a := f.byCheck[id]
	if a == nil {
		return ""
	}
	if i, _ := slices.BinarySearchFunc(a.single, block.line, func(k skip, line int) int { return k.at - line }); i < len(a.single) && a.single[i].at <= block.end {
		return a.single[i].reason
	}
	// The documents of a file follow each other, so only the last one before counts.
	i, _ := slices.BinarySearchFunc(a.whole, block.line+1, func(k skip, line int) int { return k.from - line })
	if i > 0 && block.line <= a.whole[i-1].to {
		return a.whole[i-1].reason
	}
	return ""
}
