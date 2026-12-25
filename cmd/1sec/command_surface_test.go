package main

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// dispatchedCommands reads the last subcommand switch in main.go, so a command
// added there cannot be left out of help, usage, suggestions or completions.
func dispatchedCommands(t *testing.T) []string {
	t.Helper()
	file, err := parser.ParseFile(token.NewFileSet(), "main.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	var last *ast.SwitchStmt
	ast.Inspect(file, func(n ast.Node) bool {
		if s, ok := n.(*ast.SwitchStmt); ok {
			if tag, ok := s.Tag.(*ast.Ident); ok && tag.Name == "subcmd" {
				last = s
			}
		}
		return true
	})
	if last == nil {
		t.Fatal("subcommand switch not found in main.go")
	}
	var names []string
	for _, clause := range last.Body.List {
		for _, expr := range clause.(*ast.CaseClause).List {
			name, err := strconv.Unquote(expr.(*ast.BasicLit).Value)
			if err != nil {
				t.Fatal(err)
			}
			names = append(names, name)
		}
	}
	if len(names) < 30 {
		t.Fatalf("read only %d commands from main.go", len(names))
	}
	return names
}

func TestEveryCommandIsDiscoverable(t *testing.T) {
	plain := func(s string) string { return s }
	discard := func(string, ...any) (int, error) { return 0, nil }
	catalog := map[string]bool{}
	for _, entry := range commandCatalog {
		if catalog[entry.name] {
			t.Errorf("%s is listed twice in usage", entry.name)
		}
		catalog[entry.name] = true
	}
	bash := regexp.MustCompile(`commands="([^"]+)"`).FindStringSubmatch(bashCompletions())
	if bash == nil {
		t.Fatal("bash command list not found")
	}
	surfaces := []struct{ shell, text, entry string }{
		{"bash", " " + bash[1] + " ", " %s "},
		{"zsh", zshCompletions(), "\n        '%s:"},
		{"fish", fishCompletions(), "'__fish_use_subcommand' -a %s -d "},
		{"powershell", powershellCompletions(), "\n        '%s' = "},
	}
	for _, name := range append(dispatchedCommands(t), "help") {
		if !catalog[name] {
			t.Errorf("%s is missing from usage and the console", name)
		}
		if !renderCommandHelp(name, discard, plain, plain) {
			t.Errorf("1sec help %s reports an unknown command", name)
		}
		if got := suggest(name); got != name {
			t.Errorf("suggest(%q) = %q", name, got)
		}
		for _, s := range surfaces {
			if n := strings.Count(s.text, fmt.Sprintf(s.entry, name)); n != 1 {
				t.Errorf("%s completion lists %s %d times, want 1", s.shell, name, n)
			}
		}
	}
}
