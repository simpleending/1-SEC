package auth

import (
	"fmt"
	"testing"
	"testing/synctest"
	"time"
)

func TestSprayNamesOnlyTheAddressThatDidIt(t *testing.T) {
	d := NewPasswordSprayDetector()
	for i := range 30 {
		d.RecordFailure("192.0.2.9", fmt.Sprint("user", i))
	}
	d.RecordFailure("198.51.100.7", "ann")
	if d.fromOne("192.0.2.9") != 30 || d.fromOne("198.51.100.7") != 0 {
		t.Fatal("the wrong address is blamed")
	}
	if d.spread().Detected {
		t.Fatal("two addresses are not an attack from many")
	}
}

func TestSpreadSprayWithSeveralTriesPerAddress(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		d := NewPasswordSprayDetector()
		reports := 0
		for i := range 400 {
			d.RecordFailure(fmt.Sprint("ip", i/4), fmt.Sprint("user", i))
			for range 5 { // noise on one account
				d.RecordFailure("ip-noise", "root")
			}
			if d.spread().Detected {
				reports++
			}
			time.Sleep(time.Second)
		}
		if reports != 1 {
			t.Fatalf("%d reports, want 1", reports)
		}
	})
}

func TestGuesserIsNotForgivenWhenTheOwnerSignsIn(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w := newAccountWatch()
		w.signedIn("ann", "192.0.2.1", "", spot{})
		slow, spread := 0, 0
		for i := range 60 {
			if i%9 == 0 {
				w.signedIn("ann", "192.0.2.1", "", spot{})
			}
			s, m := w.failed("ann", fmt.Sprint("198.51.100.", i%30))
			if s {
				slow++
			}
			if m {
				spread++
			}
			time.Sleep(20 * time.Minute)
		}
		if slow != 1 || spread != 1 {
			t.Fatalf("slow guessing reported %d times, many addresses %d times", slow, spread)
		}
	})
	w := newAccountWatch()
	for range slowFailures - 1 {
		w.failed("ben", "192.0.2.2")
	}
	w.signedIn("ben", "192.0.2.2", "", spot{})
	if slow, _ := w.failed("ben", "192.0.2.3"); slow {
		t.Fatal("the owner's own mistakes were counted")
	}
}

func TestMFAFailuresExpire(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		lt := NewLoginTracker(10, 50, time.Minute)
		for range 10 {
			if n := lt.RecordMFAFailure("192.0.2.1"); n != 1 {
				t.Fatalf("old failures still count: %d", n)
			}
			time.Sleep(61 * time.Minute)
		}
	})
}
