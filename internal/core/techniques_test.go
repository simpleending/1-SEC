package core

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

func TestTechniquesOfAlerts(t *testing.T) {
	alert := func(module, kind, text string) string {
		a := &Alert{Module: module, Type: kind, Description: text}
		nameTechniques(a)
		ids, _ := a.Metadata["techniques"].(string)
		return ids
	}
	for _, c := range []struct{ module, kind, text, want string }{
		{"ransomware", "mass_encryption", "Files changed.", "T1486"},
		{"runtime_watcher", "protection_disabled", "A log is gone. MITRE ATT&CK T1685.006.", "T1685.006"},
		{"runtime_watcher", "protection_disabled", "MITRE ATT&CK T1486. was the name of the file", "T1685"},
		{"runtime_watcher", "protection_disabled", "A file T1003 was opened.", "T1685"},
		{"runtime_watcher", "registry_guarded", "Value. MITRE ATT&CK T1112, T1546, T1547.", "T1112, T1546, T1547"},
		{"llm_firewall", "llm_threat_detected", "A prompt", "AML.T0051"},
		{"network_guardian", "rate_limit", "Too many", ""},
		{"custom", "mass_encryption", "MITRE ATT&CK T1486.", ""},
	} {
		if got := alert(c.module, c.kind, c.text); got != c.want {
			t.Errorf("%s %s %q: %q, want %q", c.module, c.kind, c.text, got, c.want)
		}
	}
	a := &Alert{Module: "ransomware", Type: "mass_encryption", Metadata: map[string]any{"techniques": "T1"}}
	if nameTechniques(a); a.Metadata["techniques"] != "T1" {
		t.Error("the techniques of another tool were replaced")
	}
}

// Every alert type that the modules write out needs a line in techniques.txt,
// and every number must be one that MITRE still uses.
func TestEveryAlertTypeHasATechniqueOrNone(t *testing.T) {
	table := readTechniques()
	kinds := map[string]bool{}
	for alert, ids := range table.byAlert {
		_, kind, _ := strings.Cut(alert, " ")
		kinds[kind] = true
		for _, id := range ids {
			if table.names[id][1] == "" {
				t.Errorf("%s: %s is not a known number", alert, id)
			}
		}
	}
	listed := map[string]bool{}
	for _, technique := range Techniques() {
		listed[technique.ID] = true
	}
	numbers := regexp.MustCompile(`MITRE ATT&CK ((?:T\d{4}(?:\.\d{3})?(?:, )?)+)`)
	files := token.NewFileSet()
	err := filepath.WalkDir("../modules", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return err
		}
		file, err := parser.ParseFile(files, path, nil, 0)
		if err != nil {
			return err
		}
		ast.Inspect(file, func(n ast.Node) bool {
			if text, ok := n.(*ast.BasicLit); ok && text.Kind == token.STRING {
				for _, m := range numbers.FindAllStringSubmatch(text.Value, -1) {
					for id := range strings.SplitSeq(strings.TrimSuffix(m[1], ", "), ", ") {
						if table.names[id][1] == "" {
							t.Errorf("%s: %s is not a known number", files.Position(text.Pos()), id)
						} else if !listed[id] {
							t.Errorf("%s: %s is in no line of techniques.txt", files.Position(text.Pos()), id)
						}
					}
				}
			}
			call, ok := n.(*ast.CallExpr)
			if !ok || len(call.Args) < 4 {
				return true
			}
			name, _ := call.Fun.(*ast.SelectorExpr)
			kind, isText := call.Args[len(call.Args)-1].(*ast.BasicLit)
			if name == nil || name.Sel.Name != "raiseAlert" || !isText || kind.Kind != token.STRING {
				return true
			}
			if text, _ := strconv.Unquote(kind.Value); !kinds[text] {
				t.Errorf("%s: the alert type %s has no line in techniques.txt", files.Position(call.Pos()), text)
			}
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
