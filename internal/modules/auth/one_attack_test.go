package auth

import (
	"fmt"
	"testing"
	"time"
)

// One attack must not fill the alert list and push other alerts out.
func TestOneAttackIsNotOneAlertPerPassword(t *testing.T) {
	lt := NewLoginTracker(10, 5, time.Hour)
	var failures, users []int
	try := func(n int, user func(int) string) {
		for i := range n {
			r := lt.RecordFailure("203.0.113.7", user(i))
			if r.tellBruteForce {
				failures = append(failures, r.FailureCount)
			}
			if r.tellStuffing {
				users = append(users, r.UniqueUsers)
			}
			if r.FailureCount >= 10 && !r.BruteForce {
				t.Fatal("the attack is no longer seen as one")
			}
		}
	}
	try(5000, func(i int) string { return fmt.Sprint("user", i) })
	if fmt.Sprint(failures, users) != "[10 100 1000] [5 50]" {
		t.Errorf("alerts at %v failures and %v users", failures, users)
	}
	// It goes on after the minute: it is told again, so a failed block is retried.
	rec, _ := lt.failures.Get("203.0.113.7")
	rec.window = rec.window.Add(-2 * time.Minute)
	failures, users = nil, nil
	try(50, func(int) string { return "root" })
	if fmt.Sprint(failures, users) != "[10] []" {
		t.Errorf("next minute: alerts at %v failures and %v users", failures, users)
	}
}
