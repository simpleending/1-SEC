package api

import (
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// Five CLI commands once asked for pages the engine never had.
func TestEveryPageTheCLIAsksForExists(t *testing.T) {
	files, err := filepath.Glob("../../cmd/1sec/*.go")
	if err != nil || len(files) == 0 {
		t.Fatal("no CLI source", err)
	}
	server := newTestServer(testEngine())
	page := regexp.MustCompile(`"(?:%s)?(/api/v1/[a-z0-9/_-]*)`)
	seen := map[string]bool{}
	for _, file := range files {
		if strings.HasSuffix(file, "_test.go") {
			continue
		}
		source, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range page.FindAllStringSubmatch(string(source), -1) {
			// Two places build the rest of the address from a name.
			if path := m[1]; !seen[path] && path != "/api/v1/" && path != "/api/v1/enforce/" {
				seen[path] = true
				w := httptest.NewRecorder()
				server.server.Handler.ServeHTTP(w, authedReq(httptest.NewRequest("GET", path, nil)))
				if strings.HasPrefix(w.Body.String(), "404 page not found") {
					t.Errorf("%s asks for %s, which the engine does not have", filepath.Base(file), path)
				}
			}
		}
	}
	if len(seen) < 20 {
		t.Fatalf("only %d pages found", len(seen))
	}
}
