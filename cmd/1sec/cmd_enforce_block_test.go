package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestBlockCommand(t *testing.T) {
	var asked []string
	answer, status := `{"target":"203.0.113.0/24","addresses":256,"ends":"2027-01-02T10:00:00Z","effect":"rule_present"}`, http.StatusOK
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		asked = append(asked, r.Method+" "+r.URL.Path+" "+string(body))
		w.WriteHeader(status)
		_, _ = io.WriteString(w, answer)
	}))
	defer server.Close()
	var out bytes.Buffer
	if err := blockByHand(server.URL, "k", "203.0.113.0/24", "2h", netip.Addr{}, &out); err != nil || !strings.Contains(out.String(), "203.0.113.0/24 (256 addresses) is blocked until") {
		t.Fatal(out.String(), err)
	}
	if !slices.Equal(asked, []string{`POST /api/v1/enforce/block {"duration":"2h","target":"203.0.113.0/24"}`}) {
		t.Fatal(asked)
	}
	out.Reset()
	answer = `{"target":"203.0.113.0/24","ends":"2027-01-02T10:00:00Z","dry_run":true}`
	if err := blockByHand(server.URL, "k", "203.0.113.0/24", "2h", netip.Addr{}, &out); err != nil || !strings.Contains(out.String(), "Nothing is blocked") {
		t.Fatal(out.String(), err)
	}
	answer, status = `{"error":"not blocked: too wide"}`, http.StatusBadRequest
	if err := blockByHand(server.URL, "k", "203.0.0.0/8", "2h", netip.Addr{}, io.Discard); err == nil || !strings.Contains(err.Error(), "too wide") {
		t.Fatal(err)
	}
	count := len(asked)
	seat := netip.MustParseAddr("203.0.113.77")
	for _, word := range []string{"203.0.113.0/24", "203.0.113.77", "::ffff:203.0.113.77", "somewhere", ""} {
		if err := blockByHand(server.URL, "k", word, "1h", seat, io.Discard); err == nil {
			t.Errorf("%q was accepted", word)
		}
	}
	if len(asked) != count {
		t.Error("the engine was asked for a block that cuts the person off")
	}
}

// One address can be blocked alone and with its range. All of it must end.
func TestUndoEndsTheRangeToo(t *testing.T) {
	var asked []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			var records []any
			for i, target := range []string{"203.0.113.0/24", "203.0.113.5", "203.0.113.6", "203.0.113.5"} { // newest first
				records = append(records, map[string]any{"id": fmt.Sprint("r", i), "action": "block_ip", "status": "SUCCESS", "target": target})
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"records": records})
			return
		}
		asked = append(asked, strings.TrimPrefix(r.URL.Path, "/api/v1/enforce/rollback/"))
		w.WriteHeader(http.StatusAccepted)
		_, _ = io.WriteString(w, `{"target":"198.51.100.0/24"}`)
	}))
	defer server.Close()
	for word, want := range map[string]struct {
		asked []string
		text  string
	}{
		"203.0.113.5":    {[]string{"r0", "r1"}, "It was blocked with 203.0.113.0/24"},
		"203.0.113.0/24": {[]string{"r0"}, "203.0.113.0/24 is removed"},
		"203.0.113.6":    {[]string{"r0", "r2"}, "203.0.113.6 is removed"},
		"198.51.100.3":   {[]string{"198.51.100.3"}, "It was blocked with 198.51.100.0/24"},
	} {
		asked = nil
		var out bytes.Buffer
		if err := undoBlock(server.URL, "k", word, &out); err != nil || !slices.Equal(asked, want.asked) || !strings.Contains(out.String(), want.text) {
			t.Errorf("%s: %v %q %v", word, asked, out.String(), err)
		}
	}
}

func TestSeatIsFoundBehindSudo(t *testing.T) {
	proc := t.TempDir()
	process := func(pid, parent int, name, environ string) {
		folder := filepath.Join(proc, fmt.Sprint(pid))
		if err := os.Mkdir(folder, 0o700); err != nil {
			t.Fatal(err)
		}
		for file, data := range map[string]string{"environ": environ, "stat": fmt.Sprintf("%d (%s) S %d 1 1 0", pid, name, parent)} {
			if err := os.WriteFile(filepath.Join(folder, file), []byte(data), 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	process(40, 30, "sudo", "HOME=/root\x00")
	process(30, 20, "odd) S 1 (name", "A=b\x00SSH_CONNECTION=198.51.100.7 50022 203.0.113.1 22\x00")
	process(20, 1, "sshd", "")
	process(50, 51, "loop", "")
	process(51, 50, "loop", "")
	process(60, 1, "login", "TERM=linux\x00")
	none := func(string) string { return "" }
	for parent, want := range map[int]string{40: "198.51.100.7", 30: "198.51.100.7", 20: "invalid IP", 50: "invalid IP", 60: "invalid IP", 999: "invalid IP", 0: "invalid IP"} {
		if got := seatFrom(none, proc, parent).String(); got != want {
			t.Errorf("%d: %s, want %s", parent, got, want)
		}
	}
	here := func(string) string { return "::ffff:192.0.2.8 1 2 3" }
	if got := seatFrom(here, proc, 60).String(); got != "192.0.2.8" {
		t.Error(got)
	}
}
