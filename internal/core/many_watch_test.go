package core

import (
	"testing"
	"testing/synctest"
	"time"
)

func TestManyWatch(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w := NewManyWatch(3, time.Hour, true)
		add := func(want bool, items ...string) {
			t.Helper()
			for i, item := range items {
				if got := w.Add("a", item); got != (want && i == len(items)-1) {
					t.Fatalf("Add(%q) = %v", item, got)
				}
			}
		}
		add(false, "1", "1", "2", "2") // the same thing again is not another thing
		if w.Full("a") {
			t.Fatal("full too early")
		}
		add(true, "3")
		add(false, "4", "5")
		if !w.Full("a") || w.Full("b") {
			t.Fatal("wrong caller is full")
		}
		time.Sleep(61 * time.Minute)
		if w.Full("a") {
			t.Fatal("full after the window")
		}
		add(false, "1", "2", "3") // known by now
		time.Sleep(31 * 24 * time.Hour)
		add(true, "1", "2", "3") // a month without it: new again
		if w.Add("", "1") || w.Add("b", "") {
			t.Fatal("empty names count")
		}
	})
}

func TestAddressKey(t *testing.T) {
	for in, want := range map[string]string{
		"2001:db8:1:2:aaaa::1": AddressKey("2001:db8:1:2:bbbb::9"),
		"203.0.113.7":          "203.0.113.7",
		"::ffff:203.0.113.7":   AddressKey("203.0.113.7"),
		"not an address":       "not an address",
	} {
		if got := AddressKey(in); got != want {
			t.Errorf("AddressKey(%q) = %q, want %q", in, got, want)
		}
	}
	if AddressKey("2001:db8:1:2::1") == AddressKey("2001:db8:1:3::1") {
		t.Error("two networks share a key")
	}
}
