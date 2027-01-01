package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

func TestAPICheckCommand(t *testing.T) {
	path := filepath.Join(t.TempDir(), "openapi.yaml")
	text := "openapi: 3.0.3\ninfo: {title: a, version: '1'}\npaths: {/users: {post: {responses: {'201': {description: ok}}}}}\n"
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	out, _, code := runCommand(t, nil, "api", "check", path)
	if code != 0 || !strings.Contains(out, "POST /users") || !strings.Contains(out, "1 findings") {
		t.Errorf("%d: %s", code, out)
	}
	if out, _, code = runCommand(t, nil, "api", "check", path, "--strict", "--json"); code != 1 || !strings.Contains(out, `"level": "high"`) {
		t.Errorf("strict: %d: %s", code, out)
	}
	for _, args := range [][]string{{}, {"check"}, {"check", path + "x"}, {"lists"}, {"list", "more"}} {
		if _, errors, code := runCommand(t, nil, append([]string{"api"}, args...)...); code != 1 || errors == "" {
			t.Errorf("%v: %d", args, code)
		}
	}
}

func TestAPIListAndExceptionsView(t *testing.T) {
	now := time.Now()
	var out bytes.Buffer
	renderRoutes(&out, core.APIRouteList{Since: now, Full: true, Routes: []core.APIRoute{
		{Method: "GET", Path: "/a\x1b[31m", Group: "not compared", Calls: 3, SignIn: "none", PersonalData: []string{"mail addresses"}, Fields: []string{"a", "b", "c", "d", "e", "f", "g"}, LastSeen: now},
	}})
	for _, want := range []string{"GET", "none", "mail addresses", "and 1 more", "The list is full", "Nothing was compared"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("%q is missing in\n%s", want, out.String())
		}
	}
	if strings.Contains(out.String(), "\x1b[31m") {
		t.Error("a path may not change the colours of the terminal")
	}
	out.Reset()
	renderWebExceptions(&out, map[string][]core.WebExceptionStatus{"injection_shield": {{Path: "/posts/*", Parameter: "content", Rules: []string{"xss"}, Until: "2027-03-01", State: "active", Hits: 4, LastHit: &now, Reason: "editor"}}})
	if !strings.Contains(out.String(), "/posts/*") || !strings.Contains(out.String(), "editor") {
		t.Error(out.String())
	}
	for _, empty := range []func(){func() { renderRoutes(&out, core.APIRouteList{}) }, func() { renderWebExceptions(&out, nil) }} {
		out.Reset()
		if empty(); !strings.HasPrefix(out.String(), "No ") {
			t.Error(out.String())
		}
	}
}
