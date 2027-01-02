package injection

import (
	"slices"
	"strings"
	"testing"

	"github.com/rs/zerolog"

	"github.com/1sec-project/1sec/internal/core"
)

// Marking each ../ makes long rows of them cheap. It must find the same.
func TestManyClimbsAreFoundAsBefore(t *testing.T) {
	s := &Shield{patterns: compilePatterns()}
	row := strings.Repeat("../a", 200)
	for text, want := range map[string]string{
		row + "/../var/log/x": "path_climb_to_log", "..\\..\\x/" + row + "/../app/site.conf": "path_climb_to_log", "../../a/\x01b/etc/x": "path_climb_to_log", "a=../\x01x.conf&b=c": "path_climb_to_log",
		"../" + strings.Repeat("a", 90) + "/etc/": "path_climb_to_log", row + "/shell.jsp": "", row + "/x.conf../": "!path_climb_to_log", row + "/x y/etc/": "!path_climb_to_log", "../" + strings.Repeat("a", 120) + "/etc/": "!path_climb_to_log",
	} {
		var names []string
		for _, d := range s.AnalyzeInput(text, "query") {
			names = append(names, d.PatternName)
		}
		name, not := strings.CutPrefix(want, "!")
		if want == "" {
			if len(names) == 0 {
				t.Errorf("%.40q: nothing found", text)
			}
		} else if slices.Contains(names, name) == not {
			t.Errorf("%.40q…%.20q: %v", text, text[max(0, len(text)-20):], names)
		}
	}
}

// The door may have to answer before the end, so the order decides what it sees.
func TestJudgeReadsTheAddressLineFirst(t *testing.T) {
	s := &Shield{patterns: compilePatterns()}
	var fields []string
	s.JudgeWeb(&core.SecurityEvent{Type: "http_request", Details: map[string]any{
		"path": "/a", "query": "q=1' UNION SELECT a,b FROM users--", "body": "1' UNION SELECT a,b FROM users--" + strings.Repeat(" a", 2000),
		"headers": map[string]any{"User-Agent": "1' UNION SELECT a,b FROM users--", "Cookie": "a=1' UNION SELECT a,b FROM users--" + strings.Repeat(" b", 200)},
	}}, func(f core.WebFinding) {
		if !slices.Contains(fields, f.Field) {
			fields = append(fields, f.Field)
		}
	})
	if got := strings.Join(fields, ","); got != "query,header user-agent,header cookie,body" {
		t.Error(got)
	}
}

func TestJudgeIsSureAboutOrdinaryUploads(t *testing.T) {
	s := &Shield{patterns: compilePatterns()}
	judge := func(body string) bool {
		return s.JudgeWeb(&core.SecurityEvent{Type: "http_request", Details: map[string]any{"path": "/a", "content_type": "multipart/form-data; boundary=x", "body": body}}, func(core.WebFinding) {})
	}
	file := "--x\r\nContent-Disposition: form-data; name=\"photo\"; filename=\"me.png\"\r\nContent-Type: image/png\r\n\r\n\x89PNG\r\n\x1a\n\x00\x01\r\n"
	if judge(file + "--x--\r\n") {
		t.Error("unsure about a photo")
	}
	if !judge(file) || !judge(file+"--x\r\nContent-Disposition: form-data; name=\"note\"\r\nContent-Transfer-Encoding: base64\r\n\r\nYQ==\r\n--x--\r\n") {
		t.Error("sure about a cut form or a packed field")
	}
}

// The door shortens a huge request. What it found there still raises an alert.
func TestAlertForAShortenedRequestOfTheDoor(t *testing.T) {
	s, alerts := &Shield{patterns: compilePatterns()}, core.NewAlertPipeline(zerolog.Nop(), 10)
	s.pipeline = alerts
	event := core.NewSecurityEvent("web_door", "http_request", core.SeverityInfo, "Request at the web door")
	event.SourceIP, event.RequestID = "203.0.113.9", "00ff"
	event.Details = map[string]any{"path": "/a", core.WebDoorMark: "late", core.RecordCut: true,
		core.WebDoorFound: []any{map[string]any{"rule": "sqli_union", "group": "sqli", "severity": "HIGH", "field": "header referer"}, map[string]any{"rule": "graphql_depth", "group": "api", "severity": "HIGH"}}}
	s.analyzeEvent(event, nil)
	got := alerts.GetAlerts(core.SeverityInfo, 10)
	if len(got) != 1 || got[0].Severity != core.SeverityHigh || got[0].Metadata["request_id"] != "00ff" || !strings.Contains(got[0].Description, "may have reached the application") {
		t.Errorf("%+v", got)
	}
	event.Details[core.WebDoorMark] = nil // nobody else may claim findings
	s.analyzeEvent(event, nil)
	if n := len(alerts.GetAlerts(core.SeverityInfo, 10)); n != 1 {
		t.Errorf("%d alerts", n)
	}
}
