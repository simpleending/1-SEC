// Package sigma reads detection rules in the open Sigma format and checks
// events against them. A rule that needs something this package does not
// support is refused with the reason, never loaded half.
package sigma

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

const (
	maxRuleFile  = 1 << 20
	maxRuleFiles = 20000
	maxRules     = 20000
	maxDepth     = 40
)

// Rule is one loaded detection.
type Rule struct {
	ID, Name, Title, Description, Level, File string
	Tags, FalsePositives                      []string
	Source                                    LogSource

	match node
}

// LogSource says which events a rule is meant for. Empty parts mean any.
type LogSource struct {
	Category string `yaml:"category"`
	Product  string `yaml:"product"`
	Service  string `yaml:"service"`
}

// Refused is a rule that was not loaded.
type Refused struct {
	File   string `json:"file"`
	Rule   string `json:"rule,omitempty"`
	Reason string `json:"reason"`
}

type document struct {
	ID             string         `yaml:"id"`
	Name           string         `yaml:"name"`
	Title          string         `yaml:"title"`
	Description    string         `yaml:"description"`
	Level          string         `yaml:"level"`
	Tags           []string       `yaml:"tags"`
	FalsePositives any            `yaml:"falsepositives"`
	LogSource      LogSource      `yaml:"logsource"`
	Detection      map[string]any `yaml:"detection"`
	Correlation    *correlation   `yaml:"correlation"`
	Filter         any            `yaml:"filter"`
	Action         string         `yaml:"action"`
	Status         string         `yaml:"status"`
}

// Load reads every .yml and .yaml file under the given files and folders.
// It fails only when a path cannot be read; a bad rule is listed as refused.
func Load(paths []string, skip []string) (*Set, []Refused, error) {
	files, refused, err := ruleFiles(paths)
	if err != nil {
		return nil, nil, err
	}
	s := &Set{bySource: map[LogSource][]*Rule{}, byID: map[string]*Rule{}}
	var linked []loadedCorrelation
	for _, file := range files {
		docs, err := readDocuments(file)
		if err != nil {
			refused = append(refused, Refused{File: file, Reason: err.Error()})
			continue
		}
		for _, doc := range docs {
			if slices.Contains(skip, doc.ID) && doc.ID != "" {
				s.Skipped++
				continue
			}
			label := doc.Title
			if label == "" {
				label = doc.ID
			}
			if doc.Correlation != nil {
				linked = append(linked, loadedCorrelation{file, doc})
				continue
			}
			rule, err := compile(file, doc)
			if err == nil {
				err = s.add(rule)
			}
			if err != nil {
				refused = append(refused, Refused{File: file, Rule: label, Reason: err.Error()})
			}
		}
	}
	for _, c := range linked {
		if err := s.addCorrelation(c); err != nil {
			refused = append(refused, Refused{File: c.file, Rule: c.doc.Title, Reason: err.Error()})
		}
	}
	return s, refused, nil
}

// ruleFiles lists each file once, also when links give it several names.
func ruleFiles(paths []string) (files []string, empty []Refused, err error) {
	seen := map[string]bool{}
	add := func(path string) {
		real, err := filepath.EvalSymlinks(path)
		if err != nil {
			real = path // reading it will say why
		}
		if !seen[real] {
			seen[real] = true
			files = append(files, path)
		}
	}
	for _, path := range paths {
		info, err := os.Stat(path)
		if err != nil {
			return nil, nil, err
		}
		if !info.IsDir() {
			add(path)
			continue
		}
		root, err := filepath.EvalSymlinks(path) // the walk does not follow a link
		if err != nil {
			return nil, nil, err
		}
		before := len(files)
		err = filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
			if err != nil && p == root {
				return err
			}
			if err != nil { // the other rules still load
				empty = append(empty, Refused{File: p, Reason: "cannot be read"})
				if d != nil && d.IsDir() {
					return filepath.SkipDir
				}
				return nil
			}
			ext := strings.ToLower(filepath.Ext(p))
			if ext != ".yml" && ext != ".yaml" {
				return nil
			}
			regular := d.Type().IsRegular()
			if d.Type()&os.ModeSymlink != 0 {
				info, err := os.Stat(p)
				regular = err == nil && info.Mode().IsRegular()
			}
			if regular {
				if add(p); len(files) > maxRuleFiles {
					return fmt.Errorf("more than %d rule files", maxRuleFiles)
				}
			}
			return nil
		})
		if err != nil {
			return nil, nil, err
		}
		if len(files) == before {
			empty = append(empty, Refused{File: path, Reason: "holds no .yml or .yaml file that is not read already"})
		}
	}
	return files, empty, nil
}

func readDocuments(file string) ([]document, error) {
	f, err := os.Open(file) // #nosec G304 -- the operator names the rule folder
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxRuleFile+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxRuleFile {
		return nil, fmt.Errorf("larger than %d KiB", maxRuleFile>>10)
	}
	var docs []document
	for dec := yaml.NewDecoder(bytes.NewReader(data)); ; {
		var doc document
		err := dec.Decode(&doc)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("not valid YAML for a rule: %w", err)
		}
		docs = append(docs, doc)
	}
	if len(docs) == 0 {
		return nil, errors.New("holds no rule")
	}
	return docs, nil
}

var levels = []string{"informational", "low", "medium", "high", "critical"}

func describe(file string, doc document) (*Rule, error) {
	level := strings.ToLower(doc.Level)
	if level == "" {
		level = "medium"
	}
	switch {
	case strings.TrimSpace(doc.Title) == "":
		return nil, errors.New("has no title")
	case !slices.Contains(levels, level):
		return nil, fmt.Errorf("unknown level %q", doc.Level)
	case doc.Action != "":
		return nil, errors.New("rule collections with \"action\" are not supported")
	case doc.Filter != nil:
		return nil, errors.New("filter documents are not supported; list rule IDs under rules.disable instead")
	}
	rule := &Rule{ID: doc.ID, Name: doc.Name, Title: doc.Title, Description: strings.TrimSpace(doc.Description), Level: level, File: file, Tags: doc.Tags,
		Source: LogSource{strings.ToLower(doc.LogSource.Category), strings.ToLower(doc.LogSource.Product), strings.ToLower(doc.LogSource.Service)}}
	switch f := doc.FalsePositives.(type) {
	case string:
		rule.FalsePositives = []string{f}
	case []any:
		for _, v := range f {
			rule.FalsePositives = append(rule.FalsePositives, fmt.Sprint(v))
		}
	}
	return rule, nil
}

func compile(file string, doc document) (*Rule, error) {
	rule, err := describe(file, doc)
	if err != nil {
		return nil, err
	}
	if len(doc.Detection) == 0 {
		return nil, errors.New("has no detection")
	}
	selections := map[string]node{}
	for name, value := range doc.Detection {
		switch name {
		case "condition":
			continue
		case "timeframe":
			return nil, errors.New("\"timeframe\" is not supported; use a correlation rule")
		}
		n, err := compileSelection(value, 0)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		selections[name] = n
	}
	var conditions []string
	switch c := doc.Detection["condition"].(type) {
	case string:
		conditions = []string{c}
	case []any:
		for _, v := range c {
			conditions = append(conditions, fmt.Sprint(v))
		}
	}
	if len(conditions) == 0 {
		return nil, errors.New("has no condition")
	}
	var any anyOf
	for _, c := range conditions {
		n, err := parseCondition(c, selections)
		if err != nil {
			return nil, fmt.Errorf("condition: %w", err)
		}
		any = append(any, n)
	}
	if rule.match = any; len(any) == 1 {
		rule.match = any[0]
	}
	return rule, nil
}

// Set holds the loaded rules by log source. It may be used by many goroutines.
type Set struct {
	Skipped  int
	rules    []*Rule
	bySource map[LogSource][]*Rule
	byID     map[string]*Rule
	linked   []*linkedRule
}

func (s *Set) add(rule *Rule) error {
	if len(s.rules) >= maxRules {
		return fmt.Errorf("more than %d rules", maxRules)
	}
	for _, key := range []string{rule.ID, rule.Name} {
		if key != "" && s.byID[key] != nil {
			return fmt.Errorf("the same ID or name is used in %s", s.byID[key].File)
		}
	}
	for _, key := range []string{rule.ID, rule.Name} {
		if key != "" {
			s.byID[key] = rule
		}
	}
	s.rules = append(s.rules, rule)
	s.bySource[rule.Source] = append(s.bySource[rule.Source], rule)
	return nil
}

// Len is the number of loaded rules, correlations included.
func (s *Set) Len() int { return len(s.rules) + len(s.linked) }

// Sources counts the rules per log source, most rules first.
func (s *Set) Sources() []SourceCount {
	out := make([]SourceCount, 0, len(s.bySource))
	for source, rules := range s.bySource {
		out = append(out, SourceCount{source, len(rules)})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Rules != out[j].Rules {
			return out[i].Rules > out[j].Rules
		}
		return fmt.Sprint(out[i].LogSource) < fmt.Sprint(out[j].LogSource)
	})
	return out
}

// SourceCount is the number of rules for one log source.
type SourceCount struct {
	LogSource
	Rules int
}

// Match returns the rules that the event fits. at is the time of the event.
func (s *Set) Match(event *Event, at time.Time) []*Rule {
	var out []*Rule
	for source, rules := range s.bySource {
		if !event.From(source) {
			continue
		}
		for _, rule := range rules {
			if rule.match.eval(event) {
				out = append(out, rule)
			}
		}
	}
	for _, c := range s.linked {
		if c.observe(event, out, at) {
			out = append(out, c.rule)
		}
	}
	if !slices.ContainsFunc(out, func(r *Rule) bool { return s.hidden(r) }) {
		return out
	}
	return slices.DeleteFunc(out, s.hidden)
}
