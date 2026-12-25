package identity

import (
	"fmt"
	"testing"
	"testing/synctest"
	"time"
)

func TestSelfGrantNeedsANameAndMoreRights(t *testing.T) {
	pm := NewPrivilegeMonitor()
	for _, c := range []struct {
		user, by, from, to string
		want               bool
	}{
		{"bob", "bob", "viewer", "admin", true},
		{"bob", "BOB", "viewer", "editor", true},
		{"bob", "bob", "admin", "viewer", false},
		{"bob", "bob", "viewer", "", false},
		{"", "", "user", "admin", false},
		{"bob", "ann", "viewer", "admin", false},
	} {
		if got := pm.Analyze(c.user, c.from, c.to, "", c.by).SelfGrant; got != c.want {
			t.Errorf("%+v: %v", c, got)
		}
	}
}

func TestNewServiceAccountAddressIsReportedDaily(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		sm := NewServiceAccountMonitor()
		sm.RecordAndAnalyze("deploy", "read", "", "10.0.0.7")
		time.Sleep(25 * time.Hour)
		reports := 0
		for range 24 * 14 {
			if a := sm.RecordAndAnalyze("deploy", "read", "", "10.0.0.8"); a.ReportIP {
				reports++
			}
			time.Sleep(time.Hour)
		}
		if reports != 7 {
			t.Fatalf("%d reports in two weeks for one new address, want one a day for a week", reports)
		}
	})
}

func TestBranchWithFewFailedChecksIsQuiet(t *testing.T) {
	branch, farm := newFailedChecks(), newFailedChecks()
	reports := 0
	for i := range 200 {
		person := fmt.Sprint("p", i)
		if i%20 == 19 {
			if branch.record("192.0.2.1", person) {
				t.Fatal("a branch where most people pass was reported")
			}
		} else {
			branch.passed("192.0.2.1", person)
		}
		if farm.record("192.0.2.2", person) {
			reports++
		}
	}
	if reports != 1 {
		t.Fatalf("a farm was reported %d times", reports)
	}
}
