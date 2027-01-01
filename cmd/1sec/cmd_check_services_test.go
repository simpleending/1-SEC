package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/1sec-project/1sec/internal/servicecheck"
)

func TestCheckServicesOutput(t *testing.T) {
	t.Setenv("NO_COLOR", "1")
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "etc"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "etc", "redis.conf"), []byte("bind 0.0.0.0\nrequirepass x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	results, notes, err := servicecheck.Run(context.Background(), root)
	if err != nil || len(results) != 3 {
		t.Fatal(results, err)
	}
	if s := serviceCounts(results); s.Fail != 1 || s.Pass != 2 {
		t.Errorf("%+v", s)
	}
	for format, wants := range map[string][]string{
		"table": {"Redis or Valkey /etc/redis.conf", "redis_tls", "FAIL", "To change redis_tls", "2 pass, 1 fail"},
		"json":  {`"id": "redis_tls"`, `"service": "Redis or Valkey"`, `"fail": 1`},
		"csv":   {"redis_tls", "/etc/redis.conf"},
		"html":  {"<!doctype html>", "redis_tls"},
	} {
		var out bytes.Buffer
		if err := writeServices(&out, format, "/", results, notes); err != nil {
			t.Fatal(err)
		}
		for _, want := range wants {
			if !strings.Contains(out.String(), want) {
				t.Errorf("%s has no %q:\n%s", format, want, out.String())
			}
		}
		if format == "json" && !json.Valid(out.Bytes()) {
			t.Error("no JSON")
		}
	}
	var out bytes.Buffer
	if err := writeServices(&out, "table", "/", nil, nil); err != nil || !strings.Contains(out.String(), "were found in the usual places") {
		t.Error(out.String(), err)
	}
}
