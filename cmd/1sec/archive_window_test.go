package main

import (
	"bytes"
	"compress/gzip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWindowGateMarkerAccounting(t *testing.T) {
	dir := t.TempDir()
	file := func(name, s string) string {
		t.Helper()
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(s), 0600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	plan := file("plan.json", `{"from":"2026-12-20T00:00:00Z","until":"2026-12-21T00:00:00Z","source":"collector:demo","preset":"safe","modules":["one"],"paths":["/a","/b"]}`)
	valid := `{"status":"running","bus_connected":true,"version":"fixture","enforcement":{"enabled":true,"dry_run":true,"preset":"safe"},"modules_total":1,"modules":[{"name":"one","enabled":true,"description":"fixture"}],"alerts_total":0,"timestamp":"2026-12-20T10:00:00Z"}`
	status := file("status.json", valid)
	first := `{"type":"event","ts":"2026-12-20T09:05:00Z","data":{"type":"http_request","source":"collector:demo","id":"1","timestamp":"2026-12-20T09:04:00Z","details":{"path":"/a"}}}` + "\n"
	second := strings.ReplaceAll(strings.ReplaceAll(first, "/a", "/b"), `"id":"1"`, `"id":"2"`)
	name := "1sec-archive-20261220T000000Z.ndjson.gz"
	for _, tc := range []struct {
		events, status string
		ok             bool
	}{
		{first + second, valid, true},
		{first, valid, false},
		{first + second + second, valid, false},
		{first + second, strings.Replace(valid, "safe", "lax", 1), false},
		{first + second, strings.Replace(valid, `"dry_run":true`, `"dry_run":false`, 1), false},
		{first + second, strings.Replace(valid, "one", "two", 1), false},
		{first + second, strings.Replace(valid, "2026-12-20", "2026-12-18", 1), false},
		{first + strings.ReplaceAll(second, "demo", "other"), valid, false},
		{first + strings.TrimSpace(second), valid, false}} {
		var b bytes.Buffer
		gz := gzip.NewWriter(&b)
		gz.Write([]byte(tc.events))
		if err := gz.Close(); err != nil {
			t.Fatal(err)
		}
		file(name, b.String())
		file("status.json", tc.status)
		n, err := checkWindow(plan, status, dir)
		if (err == nil) != tc.ok || tc.ok && n != 2 {
			t.Fatalf("gate expected %t, got %d %v", tc.ok, n, err)
		}
	}
}
