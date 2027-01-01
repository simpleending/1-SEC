package api

import (
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
)

// registeredPaths are the paths that server.go hands to the mux. One that is
// put together from parts is found by its parts.
func registeredPaths(t *testing.T) []string {
	t.Helper()
	named := map[string]string{"linesPath": linesPath, "chatCheckPath": chatCheckPath, "liteLLMPath": liteLLMPath, "askPath": askPath, "openAPIPath": openAPIPath,
		"exceptionsPath": exceptionsPath, "incidentsPath": incidentsPath, "agentCallPath": agentCallPath, "prometheusPath": prometheusPath, "blockListPath": blockListPath, "blockPath": blockPath, "exposurePath": exposurePath}
	file, err := parser.ParseFile(token.NewFileSet(), "server.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	var paths []string
	ast.Inspect(file, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok || len(call.Args) != 2 {
			return true
		}
		if f, ok := call.Fun.(*ast.SelectorExpr); !ok || f.Sel.Name != "HandleFunc" {
			return true
		}
		path := ""
		ast.Inspect(call.Args[0], func(n ast.Node) bool {
			switch n := n.(type) {
			case *ast.BasicLit:
				text, _ := strconv.Unquote(n.Value)
				path += text
			case *ast.Ident:
				if named[n.Name] == "" && n.Name != "k" { // k is a part below exposurePath
					t.Errorf("name the constant %s in this test", n.Name)
				}
				path += named[n.Name]
			}
			return true
		})
		paths = append(paths, path)
		return true
	})
	return paths
}

func TestOpenAPINamesEveryRoute(t *testing.T) {
	registered := registeredPaths(t)
	if len(registered) < 60 {
		t.Fatal("only", len(registered), "routes were found")
	}
	for _, path := range registered {
		found := false
		for _, route := range apiRoutes {
			found = found || route.path == path || strings.HasSuffix(path, "/") && strings.HasPrefix(route.path, path+"{")
		}
		if !found && path != "/" {
			t.Errorf("%s is not in apiRoutes", path)
		}
	}
	// And the other way round: each call reaches a handler that knows its method.
	s := newTestServer(testEngine())
	seen := map[string]bool{}
	for i, route := range apiRoutes {
		name := route.method + " " + route.path
		if seen[name] {
			t.Errorf("%s is there twice", name)
		}
		seen[name] = true
		path := pathPart.ReplaceAllString(route.path, "x")
		_, known := requiredPermission(path, route.method)
		if open := route.path == "/live" || route.path == "/health"; known == open {
			t.Errorf("%s: permission known is %v", name, known)
		}
		if route.path == "/api/v1/shutdown" || route.path == "/api/v1/config/reload" {
			continue // they would do it
		}
		w, r := httptest.NewRecorder(), authedReq(httptest.NewRequest(route.method, path, strings.NewReader("")))
		r.RemoteAddr = fmt.Sprintf("127.0.1.%d:1", i+1) // the limit counts for each address
		s.server.Handler.ServeHTTP(w, r)
		if w.Code == 405 || w.Code == 404 && strings.HasPrefix(w.Body.String(), "404 page not found") {
			t.Errorf("%s: %d %s", name, w.Code, w.Body)
		}
	}
}

func TestOpenAPIDocument(t *testing.T) {
	s := newTestServer(testEngine())
	w := httptest.NewRecorder()
	s.server.Handler.ServeHTTP(w, authedReq(httptest.NewRequest("GET", openAPIPath, nil)))
	var doc struct {
		OpenAPI string
		Paths   map[string]map[string]struct {
			OperationID string `json:"operationId"`
			Permission  string `json:"x-1sec-permission"`
			Description string
			Security    []any
			Parameters  []struct{ Name, In string }
			Responses   map[string]any
			RequestBody struct {
				Content map[string]struct {
					Schema struct {
						Required   []string
						Properties map[string]struct{ Type string }
					}
				}
			} `json:"requestBody"`
		}
	}
	if err := json.Unmarshal(w.Body.Bytes(), &doc); err != nil || w.Code != 200 || doc.OpenAPI != "3.1.0" {
		t.Fatalf("%d %v %s", w.Code, err, doc.OpenAPI)
	}
	ids := map[string]bool{}
	for path, calls := range doc.Paths {
		for method, call := range calls {
			if call.OperationID == "" || ids[call.OperationID] {
				t.Errorf("%s %s: the name %q is empty or used twice", method, path, call.OperationID)
			}
			ids[call.OperationID] = true
		}
	}
	change := doc.Paths["/api/v1/alerts/{id}"]["patch"]
	body := change.RequestBody.Content["application/json"].Schema
	if change.Permission != "alerts.triage" || !strings.Contains(change.Description, "not enough") || len(change.Parameters) != 1 || change.Parameters[0].In != "path" ||
		len(body.Required) != 1 || body.Required[0] != "status" || body.Properties["note"].Type != "string" {
		t.Errorf("%+v", change)
	}
	if list := doc.Paths["/api/v1/alerts"]["get"]; list.Permission != "read" || !strings.Contains(list.Description, "is enough") || len(list.Parameters) != 10 {
		t.Errorf("%+v", list)
	}
	if answers := doc.Paths["/api/v1/access/check"]["post"].Responses; answers["403"] == nil || answers["2XX"] == nil || answers["default"] == nil {
		t.Errorf("a refusal by the policy is no error: %+v", answers)
	}
	if live := doc.Paths["/live"]["get"]; live.Security == nil || len(live.Security) != 0 {
		t.Errorf("/live needs no key: %+v", live)
	}
}
