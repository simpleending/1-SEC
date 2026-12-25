package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// alertEngine answers like the engine: it cuts the list first, newest first.
func alertEngine(t *testing.T, alerts []map[string]any) (flags []string, changed map[string]string) {
	changed = map[string]string{}
	slow := true
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPatch {
			if slow = !slow; slow { // every second change comes too fast
				w.WriteHeader(http.StatusTooManyRequests)
				return
			}
			var body struct{ Status string }
			_ = json.NewDecoder(r.Body).Decode(&body)
			id := filepath.Base(r.URL.Path)
			if id == "gone" {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			changed[id] = body.Status
			_, _ = io.WriteString(w, "{}")
			return
		}
		limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
		cut := alerts[:min(limit, len(alerts))]
		_ = json.NewEncoder(w).Encode(map[string]any{"alerts": cut, "total": len(cut)})
	}))
	t.Cleanup(server.Close)
	at, _ := url.Parse(server.URL)
	t.Setenv("NO_COLOR", "1")
	t.Setenv("ONESEC_API_KEY", "")
	return []string{"--config", filepath.Join(t.TempDir(), "none.yaml"), "--host", at.Hostname(), "--port", at.Port()}, changed
}

func testAlert(id, severity, title, status, source string) map[string]any {
	return map[string]any{"id": id, "severity": severity, "module": "m", "type": "t", "title": title, "status": status,
		"timestamp": "2026-12-25T10:00:00Z", "metadata": map[string]any{"source_ip": source}}
}

func alertOutput(t *testing.T, args ...string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "out")
	cmdAlerts(append(args, "--output", path))
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestAnOldOpenAlertIsFoundBehindClosedOnes(t *testing.T) {
	var alerts []map[string]any
	for i := range 50 {
		alerts = append(alerts, testAlert(fmt.Sprint("closed", i), "HIGH", "Handled", "RESOLVED", fmt.Sprint(i)))
	}
	alerts = append(alerts, testAlert("old-open", "CRITICAL", "Files are being encrypted", "OPEN", "10.0.0.1"))
	flags, _ := alertEngine(t, alerts)
	for _, args := range [][]string{{"--status", "OPEN"}, {"--status", "OPEN", "--json"}, {"--status", "OPEN", "--group", "--json"}} {
		if out := alertOutput(t, append(args, flags...)...); !strings.Contains(out, "old-open") || strings.Contains(out, "closed") {
			t.Errorf("%v:\n%s", args, out)
		}
	}
	// Without a filter, the list says that something serious is not shown.
	if out := alertOutput(t, flags...); !strings.Contains(out, "31 more rows are not shown, with 1 CRITICAL and 30 HIGH. To see them: --limit 51") {
		t.Errorf("the hidden alert is not mentioned:\n%s", out)
	}
}

func TestRepeatsAreOneRow(t *testing.T) {
	var alerts []map[string]any
	for i := range 300 {
		alerts = append(alerts, testAlert(fmt.Sprint("flood", i), "HIGH", "Brute force", "OPEN", "203.0.113.7"))
	}
	alerts = append(alerts, testAlert("other-address", "HIGH", "Brute force", "OPEN", "203.0.113.8"),
		testAlert("closed", "HIGH", "Brute force", "RESOLVED", "203.0.113.7"), testAlert("rare", "CRITICAL", "Rare", "OPEN", ""), testAlert("gone", "HIGH", "Brute force", "OPEN", "203.0.113.7"))
	flags, changed := alertEngine(t, alerts)
	out := alertOutput(t, flags...)
	for _, want := range []string{"Alerts (304)", "Brute force (301 times)", "flood0", "other-address", "rare", "--same"} {
		if !strings.Contains(out, want) {
			t.Errorf("%q is missing in\n%s", want, out)
		}
	}
	if strings.Contains(out, "flood1") || strings.Contains(out, "not shown") {
		t.Errorf("repeats have their own rows:\n%s", out)
	}
	var reply struct {
		Alerts []struct {
			ID      string
			Repeats int
		}
		Total, Ungrouped int
	}
	if err := json.Unmarshal([]byte(alertOutput(t, append(flags, "--json", "--group")...)), &reply); err != nil || len(reply.Alerts) != 4 || reply.Alerts[0].Repeats != 301 || reply.Total != 4 {
		t.Errorf("%+v, %v", reply, err)
	}
	// Without --group, the machine formats list every alert as before.
	if out := alertOutput(t, append(flags, "--json", "--limit", "500")...); strings.Count(out, `"id"`) != 304 || strings.Contains(out, "repeats") {
		t.Error("the JSON output changed")
	}

	cmdAlerts(append([]string{"resolve", "flood5", "--same"}, flags...))
	if len(changed) != 300 || changed["flood299"] != "RESOLVED" || changed["other-address"] != "" || changed["rare"] != "" {
		t.Errorf("%d alerts were changed", len(changed))
	}
}

func TestDifferentFilesAreDifferentAlerts(t *testing.T) {
	file := func(id, path, description string) any {
		return map[string]any{"id": id, "module": "m", "type": "t", "severity": "CRITICAL", "title": "File changed", "status": "OPEN",
			"timestamp": "2026-12-25T10:00:00Z", "description": description, "metadata": map[string]any{"affected_path": path}}
	}
	alerts := []any{file("passwd", "/etc/passwd", "a"), file("shadow", "/etc/shadow", "b"), file("again", "/etc/passwd", "c"),
		file("text", "", "a"), file("other text", "", "b")}
	if n := len(groupAlerts(alerts)); n != 4 {
		t.Errorf("%d groups, want 4", n)
	}
	if ids, err := sameAlerts(alerts, "passwd"); err != nil || len(ids) != 1 || ids[0] != "again" {
		t.Error(ids, err)
	}
	if ids, err := sameAlerts(alerts, "text"); err != nil || len(ids) != 0 {
		t.Error(ids, err)
	}
}
