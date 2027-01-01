package core

import (
	"fmt"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/rs/zerolog"
)

func TestPersonRisk(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		pipeline := NewAlertPipeline(zerolog.Nop(), 100)
		risk := newPersonRisk(map[string]bool{"boss": true}, pipeline.settled)
		pipeline.AddHandler(risk.add)
		alert := func(severity Severity, kind string, details map[string]any) *Alert {
			e := NewSecurityEvent("auth_fortress", kind, severity, "x")
			e.Details = details
			a := NewAlert(NewDerivedEvent(e, "auth_fortress", kind, severity, "x"), "Title of "+kind, "text")
			pipeline.Process(a)
			return a
		}
		who := func(id, name string) map[string]any { return map[string]any{"user_id": id, "username": name} }
		show := func() string {
			people, _, _ := risk.PeopleToReview(100)
			var lines []string
			for _, p := range people {
				lines = append(lines, fmt.Sprintf("%s %s %d %s %d", p.Kind, p.Name, p.Score, p.Level, len(p.Reasons)))
			}
			return strings.Join(lines, "\n")
		}
		if show() != "" {
			t.Fatal(show())
		}
		first := alert(SeverityHigh, "mfa_removed", who("u1", "ana"))
		alert(SeverityMedium, "distant_login", who("u1", "ana"))
		for range 50 { // one noisy rule counts once a day
			alert(SeverityLow, "new_sign_in_place", who("u2", "bo"))
		}
		alert(SeverityHigh, "mfa_removed", who("u3", "boss"))
		alert(SeverityHigh, "mfa_removed", map[string]any{"username": "ana"})                               // no ID: nobody
		alert(SeverityMedium, "x", map[string]any{"username": "ana", "host_id": "web1"})                    // another ana, perhaps
		alert(SeverityInfo, "note", who("u9", "zoe"))                                                       // no points
		alert(SeverityCritical, "privilege_escalation", map[string]any{"account_id": "svc", "user": "svc"}) // now an administrator
		for _, typed := range []string{"Tom", "TOM"} {                                                      // one account of Windows, two of Linux
			alert(SeverityLow, "y", map[string]any{"username": typed, "host_id": "pc1", "windows_event_id": "4624"})
			alert(SeverityLow, "y", map[string]any{"username": typed, "host_id": "web1"})
		}
		want := "account svc 90 high 1\nuser boss 60 high 1\nuser ana 50 medium 2\nhost_user ana 20 low 1\nhost_user TOM 5 low 1\nhost_user Tom 5 low 1\nuser bo 5 low 1\nhost_user tom 5 low 1"
		if got := show(); got != want {
			t.Errorf("got\n%s", got)
		}
		people, total, _ := risk.PeopleToReview(2)
		if len(people) != 2 || total != 8 || people[0].Reasons[0].Title != "Title of privilege_escalation" || people[0].Reasons[0].Points != 90 {
			t.Errorf("%+v %d", people, total)
		}

		pipeline.UpdateAlertStatus(first.ID, AlertStatusFalsePositive)
		if got := show(); !strings.Contains(got, "user ana 20 low 1") {
			t.Errorf("a false alert still counts:\n%s", got)
		}
		time.Sleep(84 * time.Hour)
		if got := show(); !strings.Contains(got, "user boss 30 medium 1") {
			t.Errorf("old reasons do not fade:\n%s", got)
		}
		time.Sleep(85 * time.Hour)
		if got := show(); got != "" {
			t.Errorf("after a week:\n%s", got)
		}
		alert(SeverityHigh, "mfa_removed", who("u1", "ana"))
		pipeline.ClearAlerts()
		if got := show(); got != "" {
			t.Errorf("after the alerts were cleared:\n%s", got)
		}
	})
}

func TestComputerRisk(t *testing.T) {
	pipeline := NewAlertPipeline(zerolog.Nop(), 100)
	risk := newComputerRisk(pipeline.settled)
	pipeline.AddHandler(risk.add)
	for kind, details := range map[string]map[string]any{
		"new_start_entry":      {"host_id": "WEB1", "username": "ana"},
		"privilege_escalation": {"hostname": "web1."}, // no administrator: a computer has none
		"failed_login":         {"syslog_hostname": "web1.corp.example"},
		"web_attack":           {"username": "ana"}, // names no computer
	} {
		e := NewSecurityEvent("runtime_watcher", kind, SeverityHigh, "x")
		e.Details = details
		pipeline.Process(NewAlert(NewDerivedEvent(e, "runtime_watcher", kind, SeverityHigh, "x"), kind, "text"))
	}
	computers, total, _ := risk.PeopleToReview(10)
	if total != 2 || computers[0].ID != "web1" || computers[0].Score != 60 || computers[0].Admin || computers[0].Kind != "computer" ||
		computers[1].ID != "web1.corp.example" || computers[1].Score != 40 {
		t.Errorf("%d %+v", total, computers)
	}
}

func TestPersonRiskIsBounded(t *testing.T) {
	pipeline := NewAlertPipeline(zerolog.Nop(), 10)
	risk := newPersonRisk(nil, pipeline.settled)
	pipeline.AddHandler(risk.add)
	for i := range riskPeople + 5 {
		e := NewSecurityEvent("m", "t", SeverityLow, "x")
		e.Details = map[string]any{"user_id": fmt.Sprint(i)}
		pipeline.Process(NewAlert(e, "x", "x"))
	}
	for i := range riskReasons + 20 {
		e := NewSecurityEvent("m", fmt.Sprint("t", i), SeverityMedium, "x")
		e.Details = map[string]any{"user_id": "one"}
		pipeline.Process(NewAlert(e, "x", "x"))
	}
	people, total, evicted := risk.PeopleToReview(1)
	if total != riskPeople || evicted != 6 || len(people[0].Reasons) != riskReasons || people[0].Score > 100 {
		t.Errorf("%d people, %d dropped, %d reasons", total, evicted, len(people[0].Reasons))
	}
}
