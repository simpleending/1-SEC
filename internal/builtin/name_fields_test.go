package builtin

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/1sec-project/1sec/internal/core"
)

// plainFields are the fields of events that a person looked at and that name no
// person, account, computer or resource. All others get the mark in the stories.
var plainFields = func() map[string]bool {
	text, err := os.ReadFile("testdata/plain_fields.txt")
	if err != nil {
		panic(err)
	}
	fields := map[string]bool{}
	for line := range strings.Lines(string(text)) {
		if !strings.HasPrefix(line, "#") {
			for _, field := range strings.Fields(line) {
				fields[field] = true
			}
		}
	}
	return fields
}()

func TestEveryFieldOfAnEventIsANameOrPlain(t *testing.T) {
	var unknown []string
	for field, place := range fieldsInCode(t) {
		if core.NameKind(field) == "" && !plainFields[field] {
			unknown = append(unknown, field+" ("+place+")")
		}
	}
	slices.Sort(unknown)
	if len(unknown) > 0 {
		t.Errorf(`modules read %d fields of events that nobody sorted, so a name in them could reach a cloud model:
%s

Can the field hold the name of a person, account, computer or resource? Then add it to nameKinds in internal/core/alert_names.go.
If not, add it to internal/builtin/testdata/plain_fields.txt.`, len(unknown), strings.Join(unknown, "\n"))
	}
	for field := range plainFields {
		if kind := core.NameKind(field); kind != "" {
			t.Errorf("%s is in plain_fields.txt, but core.NameKind says %s", field, kind)
		}
	}
}

var fieldName = regexp.MustCompile(`^[A-Za-z_][\w.-]*$`)

// fieldsInCode finds the fields with text that the modules read from events:
// event.Details["x"] and the calls of functions such as getStringDetail, also with
// the name from a list that a loop goes through.
func fieldsInCode(t *testing.T) map[string]string {
	t.Helper()
	files, err := filepath.Glob("../modules/*/*.go")
	if err != nil {
		t.Fatal(err)
	}
	fields, set := map[string]string{}, token.NewFileSet()
	parsed, named := map[string]*ast.File{}, map[string][]ast.Expr{} // var keys = []string{"a", "b"}
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(set, name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		parsed[name] = file
		ast.Inspect(file, func(n ast.Node) bool {
			if of, ok := n.(*ast.ValueSpec); ok {
				for i, value := range of.Values {
					if list, ok := value.(*ast.CompositeLit); ok {
						named[filepath.Dir(name)+of.Names[i].Name] = list.Elts
					}
				}
			}
			return true
		})
	}
	for name, file := range parsed {
		lists := map[string][]ast.Expr{} // for _, key := range []string{"a", "b"}
		var note func(ast.Expr)
		note = func(e ast.Expr) {
			if name, ok := e.(*ast.Ident); ok {
				for _, one := range lists[name.Name] {
					note(one)
				}
			}
			if lit, ok := e.(*ast.BasicLit); ok && lit.Kind == token.STRING {
				if field, _ := strconv.Unquote(lit.Value); fieldName.MatchString(field) {
					at := set.Position(lit.Pos())
					fields[field] = filepath.Base(at.Filename) + ":" + strconv.Itoa(at.Line)
				}
			}
		}
		ast.Inspect(file, func(n ast.Node) bool {
			switch n := n.(type) {
			case *ast.RangeStmt:
				key, ok := n.Value.(*ast.Ident)
				if !ok {
					break
				}
				delete(lists, key.Name)
				switch from := n.X.(type) {
				case *ast.CompositeLit:
					lists[key.Name] = from.Elts
				case *ast.Ident:
					lists[key.Name] = named[filepath.Dir(name)+from.Name]
				}
			case *ast.IndexExpr:
				if of, ok := n.X.(*ast.SelectorExpr); ok && of.Sel.Name == "Details" {
					note(n.Index)
				}
			case *ast.CallExpr:
				function := ""
				switch f := n.Fun.(type) {
				case *ast.Ident:
					function = f.Name
				case *ast.SelectorExpr:
					function = f.Sel.Name
				}
				if strings.Contains(function, "Detail") && !strings.Contains(function, "Int") && !strings.Contains(function, "Float") {
					for _, argument := range n.Args[min(1, len(n.Args)):] {
						note(argument)
					}
					if last, ok := n.Args[max(0, len(n.Args)-1)].(*ast.Ident); ok && n.Ellipsis.IsValid() { // keys...
						for _, one := range named[filepath.Dir(name)+last.Name] {
							note(one)
						}
					}
				}
			}
			return true
		})
	}
	if len(fields) < 300 {
		t.Fatalf("found only %d fields in the code", len(fields))
	}
	return fields
}
