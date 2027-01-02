package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

func TestAPITestCommand(t *testing.T) {
	var asked atomic.Int32 // the command runs in another process
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked.Add(1)
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/good" && r.Header.Get("X-Key") != "key-of-ann" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		fmt.Fprint(w, `{"a":1}`)
	}))
	defer server.Close()
	write := func(paths string) string {
		file := filepath.Join(t.TempDir(), "openapi.yaml")
		text := "openapi: 3.0.3\nsecurity: [{k: []}]\ncomponents: {securitySchemes: {k: {type: apiKey, in: header, name: X-Key}}}\npaths: {" + paths + "}\n"
		if err := os.WriteFile(file, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		return file
	}
	const route = "%s: {get: {responses: {'200': {description: a}}}}"
	good, bad := write(fmt.Sprintf(route, "/good")), write(fmt.Sprintf(route, "/bad"))
	env := []string{"ONESEC_API_TEST_TOKEN=key-of-ann"}

	if out, _, code := runCommand(t, env, "api", "test", bad, "--url", server.URL, "--dry-run"); code != 0 || asked.Load() != 0 || !strings.Contains(out, "Would be asked") {
		t.Errorf("dry run: %d, %d requests: %s", code, asked.Load(), out)
	}
	if out, _, code := runCommand(t, env, "api", "test", bad, "--url", server.URL, "--rate", "10"); code != 1 || !strings.Contains(out, "GET /bad") || strings.Contains(out, "key-of-ann") {
		t.Errorf("fault: %d: %s", code, out)
	}
	if out, _, code := runCommand(t, env, "api", "test", "--json", good, "--url", server.URL, "--rate", "10"); code != 0 || !strings.Contains(out, `"findings": []`) || strings.Contains(out, "key-of-ann") {
		t.Errorf("good: %d: %s", code, out)
	}
	open := write("'/good/{id}': {get: {parameters: [{name: id, in: path, required: true}], responses: {}}}")
	if out, _, code := runCommand(t, env, "api", "test", open, "--url", server.URL); code != 3 || !strings.Contains(out, "Not tested") {
		t.Errorf("not tested: %d: %s", code, out)
	}
	for _, args := range [][]string{{good}, {"--url", server.URL}, {good, "--url", "x"}, {good, "--url", server.URL, "--rate", "0"}, {good, "--url", server.URL, "--rate", "NaN"}, {good, "--url", server.URL, "--value", "id"},
		{good, "--url", server.URL, "--value", "id=1", "--record", "id=1"}, {good, "--url", server.URL, "--max-time", "2h"}, {good + "x", "--url", server.URL}} {
		if _, stderr, code := runCommand(t, env, append([]string{"api", "test"}, args...)...); code != 2 || stderr == "" {
			t.Errorf("%v: %d %s", args, code, stderr)
		}
	}
}
