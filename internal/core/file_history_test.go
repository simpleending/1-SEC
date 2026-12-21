package core

import (
	"encoding/json"
	"github.com/rs/zerolog"
	"strings"
	"testing"
	"time"
)

func TestFileReturnEvidence(t *testing.T) {
	now := time.Now().UTC()
	for _, tc := range []struct {
		mode, want string
		returns    int
	}{
		{"same", "same", 1}, {"changed", "different", 1}, {"no digest", "unknown", 1}, {"late", "none", 0}, {"gap", "none", 0}, {"other host", "none", 0}, {"unattributed", "same", 1},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			c := NewThreatCorrelator(zerolog.Nop(), nil, nil)
			for i, kind := range []string{"file_created", "file_deleted", "file_created"} {
				e := activityFixture(kind)
				e.Timestamp = now.Add(time.Duration(i) * time.Second)
				e.Details["path"] = "/private/notes"
				e.Details["new_hash"] = strings.Repeat("a", 64)
				e.Details["old_hash"] = strings.Repeat("a", 64)
				if tc.mode == "unattributed" {
					delete(e.Details, "process_id")
				}
				if i == 2 {
					if tc.mode != "unattributed" {
						e.Details["process_id"] = "42"
					}
					switch tc.mode {
					case "changed":
						e.Details["new_hash"] = strings.Repeat("b", 64)
					case "no digest":
						delete(e.Details, "new_hash")
					case "late":
						e.Timestamp = now
					case "gap":
						e.Details["dropped_events"] = float64(2)
					case "other host":
						e.Details["host_id"] = "other"
					}
				}
				c.Observe(e)
			}
			f := c.Status().Activity.Files
			if f.Reappeared != tc.returns || f.Recent[0].Comparison != tc.want {
				t.Fatalf("%+v", f)
			}
			if tc.mode == "unattributed" && f.WithProcess != 0 {
				t.Fatal("guessed actor")
			}
			if tc.mode == "same" && f.Recent[0].WriterChanges != 1 {
				t.Fatal("missing writer change")
			}
			if (tc.mode == "late" || tc.mode == "gap") && f.Uncertain != 1 {
				t.Fatal("loss hidden")
			}
			b, _ := json.Marshal(f)
			if strings.Contains(string(b), "private") || strings.Contains(string(b), "aaaaaa") {
				t.Fatal("file detail leaked")
			}
		})
	}
}
func TestLocalFileHookSeparatesReaders(t *testing.T) {
	p := NewAlertPipeline(zerolog.Nop(), 100)
	c := NewThreatCorrelator(zerolog.Nop(), p, nil)
	p.activity = c
	p.AddHandler(c.submit)
	for i, src := range []string{"polling", "realtime", "polling"} {
		e := NewSecurityEvent("runtime_watcher", "file_integrity_violation", SeverityMedium, "sample")
		e.Timestamp = time.Unix(int64(i+1), 0)
		e.Details["path"] = "private-notes"
		e.Details["change_type"] = "created"
		if i == 0 {
			e.Details["change_type"] = "deleted"
		}
		p.ObserveLocalFile(e, src)
		p.Process(NewAlert(e, "sample", ""))
		if i == 1 && c.Status().Activity.Files.Reappeared != 0 {
			t.Fatal("mixed readers")
		}
	}
	s := c.Status().Activity
	if s.Files.Paths != 2 || s.Files.Reappeared != 1 || s.Files.WithProcess != 0 || s.Files.Recent[0].AlertID == "" {
		t.Fatal(s)
	}
	if len(p.GetAlerts(SeverityInfo, 10)) != 3 {
		t.Fatal("additional actions")
	}
}
