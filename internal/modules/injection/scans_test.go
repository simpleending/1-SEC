package injection

import (
	"fmt"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/rs/zerolog"

	"github.com/1sec-project/1sec/internal/core"
)

func TestAScanDoesNotFlood(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		alerts := core.NewAlertPipeline(zerolog.Nop(), 5000)
		s := startedShieldWithPipeline(t, alerts)
		defer s.Stop()
		send := func(from, query string, status int) int {
			before := alerts.Count()
			e := core.NewSecurityEvent("web", "http_request", core.SeverityInfo, "request")
			e.SourceIP = from
			e.Details = map[string]any{"method": "GET", "path": "/shop", "query": query, "status_code": status}
			_ = s.HandleEvent(e)
			return alerts.Count() - before
		}
		sql := func(n int) string { return fmt.Sprintf("id=%d' UNION SELECT user, password FROM users--", n) }
		const scanner, office = "93.184.20.9", "10.0.0.9"
		told := 0
		for n := range 500 {
			told += send(scanner, sql(n), 404)
			time.Sleep(time.Second)
		}
		if told != scanAlerts {
			t.Errorf("%d alerts for 500 attacks of one kind", told)
		}
		if last := alerts.GetAlerts(core.SeverityInfo, 1)[0]; !strings.Contains(last.Description, "many attacks") {
			t.Errorf("the last alert does not say that fewer follow: %s", last.Description)
		}
		if send(scanner, sql(9000), 200) != 1 || send(scanner, sql(9001), 200) != 0 {
			t.Error("the first answered attack must be told, and once")
		}
		if send(scanner, "q=<script>alert(1)</script>", 404) != 1 {
			t.Error("another kind of attack must be told")
		}
		if send("93.184.20.10", sql(1), 404) != 1 {
			t.Error("another address must be told")
		}
		time.Sleep(scanPause + time.Second)
		if send(scanner, sql(1), 404) != 1 || send(scanner, sql(1), 404) != 0 {
			t.Error("after a pause the attack is new, and the same request is told once")
		}
		told = 0
		for n := range 30 {
			told += send(office, sql(n), 404)
		}
		if told != 30 {
			t.Errorf("an inside address can be a proxy for everybody, and got %d alerts", told)
		}
	})
}

func TestOneAlertForAFileInAForm(t *testing.T) {
	for what, c := range map[string]struct{ name, media, data, title, want string }{
		"script":         {"me.php", "image/png", "<?php system($_GET['c']); ?>", "My picture", "web_shell_upload"},
		"script inside":  {"me.png", "image/png", pictureHead + "<?php system($_POST[1]); ?>", "My picture", "malicious_file_upload"},
		"attack besides": {"me.php", "image/png", "<?php system($_GET['c']); ?>", "1' UNION SELECT user, password FROM users--", "injection_detected web_shell_upload"},
	} {
		alerts := core.NewAlertPipeline(zerolog.Nop(), 100)
		s := startedShieldWithPipeline(t, alerts)
		e := core.NewSecurityEvent("gateway", "http_request", core.SeverityInfo, "request")
		e.SourceIP = "93.184.20.9"
		e.Details = map[string]any{"method": "POST", "path": "/profile", "headers": map[string]any{"Content-Type": "multipart/form-data; boundary=xYx"},
			"body": "--xYx\r\nContent-Disposition: form-data; name=\"title\"\r\n\r\n" + c.title + "\r\n--xYx\r\nContent-Disposition: form-data; name=\"f\"; filename=\"" + c.name + "\"\r\nContent-Type: " + c.media + "\r\n\r\n" + c.data + "\r\n--xYx--\r\n"}
		_ = s.HandleEvent(e)
		var got []string
		for _, a := range alerts.GetAlerts(core.SeverityInfo, 20) {
			got = append(got, a.Type)
		}
		if strings.Join(got, " ") != c.want {
			t.Errorf("%s: %v, want %s", what, got, c.want)
		}
	}
}

func TestDoorSeesAWebShell(t *testing.T) {
	s := startedShieldWithPipeline(t, core.NewAlertPipeline(zerolog.Nop(), 100))
	judge := func(path, query string) (rules []string) {
		e := core.NewSecurityEvent("web_door", "http_request", core.SeverityInfo, "request")
		e.SourceIP = "93.184.20.9"
		e.Details = map[string]any{"method": "GET", "path": path, "query": query}
		s.JudgeWeb(e, func(f core.WebFinding) { rules = append(rules, f.Rule+" "+f.Severity.String()) })
		return rules
	}
	if got := judge("/uploads/me.php", "cmd=id"); len(got) != 1 || got[0] != "web_shell_command CRITICAL" {
		t.Error(got)
	}
	for _, ordinary := range [][2]string{{"/uploads/me.jpg", "cmd=id"}, {"/index.php", "c=shoes"}, {"/list.php", "e=ls-200"}} {
		if got := judge(ordinary[0], ordinary[1]); len(got) != 0 {
			t.Error(ordinary, got)
		}
	}
}
