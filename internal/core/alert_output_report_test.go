package core

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/rs/zerolog"
)

func TestReportTimes(t *testing.T) {
	zone := time.FixedZone("x", 7*3600)
	at := func(day, hour, minute int) time.Time { return time.Date(2027, 1, day, hour, minute, 0, 0, zone) } // the 1st is a Friday
	for _, c := range []struct {
		weekly      bool
		after, want time.Time
	}{
		{false, at(1, 7, 59), at(1, 8, 0)}, {false, at(1, 8, 0), at(2, 8, 0)}, {false, at(31, 9, 0), at(32, 8, 0)},
		{true, at(1, 7, 0), at(4, 8, 0)}, {true, at(4, 8, 0), at(11, 8, 0)}, {true, at(4, 7, 0), at(4, 8, 0)},
	} {
		if got := (reportPlan{weekly: c.weekly, hour: 8}).next(c.after); !got.Equal(c.want) {
			t.Errorf("weekly %v after %s: %s, want %s", c.weekly, c.after, got, c.want)
		}
	}
}

func TestReportByMail(t *testing.T) {
	quickOutputs(t)
	server := startSMTP(t, &smtpServer{})
	o := emailOutput(server, "")
	o.Report, o.ReportHour = "daily", new(int) // at midnight
	all := startOutputs(t, zerolog.Nop(), "", o)
	e := &Engine{Config: DefaultConfig(), Logger: zerolog.Nop(), AlertOutputs: all, Pipeline: NewAlertPipeline(zerolog.Nop(), 100)}
	start := time.Now().Add(-72 * time.Hour)
	add := func(title string, severity Severity, age time.Duration, excepted string) {
		a := testAlert(title)
		a.Severity, a.Timestamp, a.ExceptedBy = severity, time.Now().Add(-age), excepted
		e.Pipeline.alerts = append(e.Pipeline.alerts, a)
	}
	add("Before the period", SeverityCritical, 80*time.Hour, "")
	add("Password guessing\r\nBcc: x@example.test", SeverityHigh, 3*time.Hour, "")
	add("Password guessing\r\nBcc: x@example.test", SeverityHigh, 2*time.Hour, "")
	add("New program", SeverityLow, time.Hour, "")
	add("A known false alarm", SeverityHigh, time.Hour, "ex-1")

	path, last := filepath.Join(t.TempDir(), reportFile), map[string]time.Time{}
	plans := []reportPlan{{output: all.list[0]}}
	e.dueReports(plans, last, path, start) // the first look only starts the period
	e.dueReports(plans, last, path, time.Now())
	e.dueReports(plans, last, path, time.Now()) // not again on the same day
	got := server.wait(t, 1)
	header, subject, body := readMail(t, got[0].data)
	if header.Get("Bcc") != "" || !strings.Contains(subject, "3 alerts, highest HIGH") {
		t.Fatal(subject, header)
	}
	for _, want := range []string{"HIGH      2", "LOW       1", "- HIGH Password guessing Bcc: x@example.test: 2 times", "2 HIGH or CRITICAL alerts are still open", "1 more alerts were kept quiet"} {
		if !strings.Contains(body, want) {
			t.Errorf("%q is missing in\n%s", want, body)
		}
	}
	for _, wrong := range []string{"Before the period", "A known false alarm", "203.0.113.9", "ALERT_ID"} {
		if strings.Contains(body, wrong) {
			t.Errorf("%q is in\n%s", wrong, body)
		}
	}
	if data, err := os.ReadFile(path); err != nil || !strings.Contains(string(data), `"mail"`) {
		t.Fatal(err, string(data))
	}
	time.Sleep(50 * time.Millisecond)
	if n := len(server.received()); n != 1 {
		t.Fatalf("%d messages", n)
	}
	// A quiet day is reported too.
	e.Pipeline.alerts = nil
	e.dueReports(plans, last, path, time.Now().Add(25*time.Hour))
	if _, subject, body := readMail(t, server.wait(t, 2)[1].data); !strings.Contains(subject, "0 alerts") || !strings.Contains(body, "it is running") {
		t.Fatal(subject, body)
	}
}

func TestReportSettings(t *testing.T) {
	late := 24
	for name, change := range map[string]func(*OutputConfig){
		"unknown word": func(o *OutputConfig) { o.Report = "monthly" },
		"hour":         func(o *OutputConfig) { o.Report, o.ReportHour = "daily", &late },
		"hour alone":   func(o *OutputConfig) { o.ReportHour = new(int) },
		"syslog": func(o *OutputConfig) {
			*o = OutputConfig{Name: "x", Type: "syslog", Address: "127.0.0.1:1", Protocol: "udp", Report: "daily"}
		},
	} {
		o := emailOutput(&smtpServer{address: "127.0.0.1:25"}, "")
		if change(&o); o.check() == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}

// A report says that 1-SEC did not run the whole time, and never makes an
// alert wait.
func TestReportAfterAStop(t *testing.T) {
	now := time.Now()
	r := NewAlertPipeline(zerolog.Nop(), 100).report(now.Add(-24*time.Hour), now)
	text := func() string {
		var b strings.Builder
		r.write(func(f string, v ...any) { fmt.Fprintf(&b, f+"\n", v...) })
		return b.String()
	}
	if strings.Contains(text(), "was started") {
		t.Error(text())
	}
	r.Started = &now
	if !strings.Contains(text(), "1-SEC was started on "+now.Format("2006-01-02 15:04")) {
		t.Error(text())
	}

	sent := 0
	g := newMailGroup(OutputConfig{MaxPerHour: 1}, func(map[string]interface{}) { sent++ })
	defer g.stop()
	g.sendReport(r)
	g.add(testAlert("ransomware"))
	if sent != 2 {
		t.Errorf("%d messages; the report took the place of the alert", sent)
	}
}
