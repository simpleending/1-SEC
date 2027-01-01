package auth

import (
	"fmt"
	"testing"
	"testing/synctest"
	"time"
)

// The running counts must equal a fresh count of what is in the window.
func TestSprayCountsMatchTheWindow(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ps := NewPasswordSprayDetector()
		for i := range 25000 {
			ps.RecordFailure(fmt.Sprint("ip", i*i%700), fmt.Sprint("user", i*7%90))
			if i%3 == 0 {
				time.Sleep(200 * time.Millisecond)
			}
			if i%997 != 0 {
				continue
			}
			ps.Check()
			users, pairs := map[string]int{}, map[string]map[string]int{}
			for _, a := range ps.attempts[""] {
				if time.Since(a.time) >= sprayWindow {
					t.Fatal("an old failure was kept")
				}
				users[a.username]++
				if pairs[a.ip] == nil {
					pairs[a.ip] = map[string]int{}
				}
				pairs[a.ip][a.username]++
			}
			if fmt.Sprint(users) != fmt.Sprint(ps.users) || fmt.Sprint(pairs) != fmt.Sprint(ps.byIP) {
				t.Fatalf("counts differ after %d failures", i)
			}
			for ip, tried := range pairs {
				if (len(tried) >= sprayUsers) != ps.wide[ip] {
					t.Fatalf("%s has %d accounts, wide %v", ip, len(tried), ps.wide[ip])
				}
			}
		}
		if ps.kept > sprayRecords || len(ps.attempts[""]) != ps.kept {
			t.Error("too many failures kept")
		}
		time.Sleep(sprayWindow)
		if ps.Check(); ps.kept+len(ps.attempts)+len(ps.users)+len(ps.byIP)+len(ps.wide) != 0 {
			t.Error("old failures stay in memory")
		}
	})
}

func BenchmarkSprayFlood(b *testing.B) {
	ps := NewPasswordSprayDetector()
	for i := range b.N {
		ps.RecordFailure(fmt.Sprint("ip", i%5000), fmt.Sprint("user", i%300))
		ps.Check()
	}
}
