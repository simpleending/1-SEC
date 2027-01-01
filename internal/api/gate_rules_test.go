package api

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

func TestDoorRefusesBlockedAddresses(t *testing.T) {
	d := openDoor(t, core.WebDoorConfig{RefuseAddresses: []string{"blocked", "198.51.100.0/24", "2001:db8:9::/48"}, TimeLimitMS: 5000}, nil)
	d.enforcement = &core.EnforcementConfig{GlobalAllowList: []string{"198.51.100.7", "203.0.113.50"}}
	list, wrong := []string{"203.0.113.9", "2001:db8:1:2::/64", "203.0.113.50"}, error(nil)
	d.blockedNow = func() ([]string, error) { return list, wrong }
	try := func(want map[string]int) {
		t.Helper()
		for visitor, code := range want {
			if got := d.post(visitor, "/a", ""); got != code {
				t.Errorf("%s: %d, want %d", visitor, got, code)
			}
		}
		d.work.Wait()
	}
	try(map[string]int{"203.0.113.9": 403, "203.0.113.10": 200, "2001:db8:1:2:3::4": 403, "2001:db8:1:3::4": 200, "::ffff:203.0.113.9": 403, "198.51.100.200": 403, "198.51.100.7": 200, "203.0.113.50": 200, "2001:db8:9:1::1": 403, "127.0.0.1": 200})
	if d.byAddress.Load() != 5 || d.refused.Load() != 5 || len(d.events) != 4 {
		t.Errorf("%d refused, %d events", d.byAddress.Load(), len(d.events))
	}
	// An error keeps the last list, and the end of a block is seen soon.
	wrong, d.rules.read = errors.New("not known"), time.Time{}
	try(map[string]int{"203.0.113.9": 403})
	wrong, list, d.rules.read = nil, nil, time.Time{}
	try(map[string]int{"203.0.113.9": 200, "198.51.100.200": 403})

	off := openDoor(t, core.WebDoorConfig{TimeLimitMS: 5000}, nil)
	if off.blockedNow != nil || off.post("203.0.113.9", "/a", "") != 200 {
		t.Error("the door refuses addresses that nobody named")
	}
}

func TestDoorCountsTheRequestsOfEachVisitor(t *testing.T) {
	limits := []core.WebDoorLimit{{Path: "/login", Requests: 3, Per: "1m"}, {Path: "/api/*", Requests: 5, Per: "1h"}}
	d := openDoor(t, core.WebDoorConfig{Limits: limits, TimeLimitMS: 5000}, nil)
	var alerts []*core.Alert
	d.alert = func(a *core.Alert) { d.mu.Lock(); alerts = append(alerts, a); d.mu.Unlock() }
	passed := func(n int, ask func(i int) int) (count int) {
		for i := range n {
			if ask(i) == 200 {
				count++
			}
		}
		d.work.Wait()
		return count
	}
	for _, c := range []struct {
		name, visitor, page string
		want                int
	}{
		{"one page", "203.0.113.1", "/login", 3}, {"other spellings", "203.0.113.2", "", 3}, {"another page", "203.0.113.1", "/", 10}, {"a folder", "203.0.113.1", "/api/%d", 5},
		{"another visitor", "203.0.113.3", "/login", 3}, {"one IPv6 network", "2001:db8::%x", "/login", 3}, {"many IPv6 networks", "2001:db8:0:%x::1", "/login", 10}, {"nobody knows who", "", "/login", 10},
	} {
		if got := passed(10, func(i int) int {
			page, visitor := c.page, c.visitor
			if page == "" {
				page = []string{"/login", "/LOGIN", "/login/", "/login?a=1", "/./login", "//login", "/login.php", "/login;a", "/%6cogin", "/login/x"}[i]
			}
			if strings.Contains(page, "%d") {
				page = fmt.Sprintf(page, i)
			}
			if strings.Contains(visitor, "%x") {
				visitor = fmt.Sprintf(visitor, i+1)
			}
			return d.post(visitor, page, "")
		}); got != c.want {
			t.Errorf("%s: %d passed, want %d", c.name, got, c.want)
		}
	}
	if len(alerts) != 5 || len(d.events) != 5 || alerts[0].Type != limitExceeded || alerts[0].Metadata["request_id"] != d.events[0].RequestID {
		t.Errorf("%d alerts, %d events, want one for each visitor and limit", len(alerts), len(d.events))
	}
	for _, v := range d.rules.visits { // a minute later
		v.until = time.Now().Add(-time.Second)
	}
	if got := passed(5, func(int) int { return d.post("203.0.113.1", "/login", "") }); got != 3 || len(alerts) != 5 {
		t.Errorf("afterwards %d passed and there are %d alerts", got, len(alerts))
	}
	// More visitors than fit are let in and counted.
	for _, v := range d.rules.visits {
		v.until = time.Now().Add(time.Hour)
	}
	for i := len(d.rules.visits); i < maxCounted; i++ {
		d.rules.visits[fmt.Sprint(i)] = &visits{until: time.Now().Add(time.Hour)}
	}
	if got := passed(5, func(int) int { return d.post("203.0.113.77", "/login", "") }); got != 5 || d.uncounted.Load() != 5 {
		t.Errorf("%d passed, %d uncounted", got, d.uncounted.Load())
	}

	d = openDoor(t, core.WebDoorConfig{Limits: limits, TimeLimitMS: 5000}, nil)
	alerts, d.alert = nil, func(a *core.Alert) { d.mu.Lock(); alerts = append(alerts, a); d.mu.Unlock() }
	d.dryRun = func() bool { return true }
	if got := passed(10, func(int) int { return d.post("203.0.113.1", "/login", "") }); got != 10 || d.heldBack.Load() != 7 || d.byLimit.Load() != 0 || len(alerts) != 1 || !strings.Contains(alerts[0].Description, "only reports") {
		t.Errorf("dry_run: %d passed, %d held back, %d alerts", got, d.heldBack.Load(), len(alerts))
	}
	d.dryRun, d.enforcement = func() bool { return false }, &core.EnforcementConfig{GlobalAllowList: []string{"203.0.113.0/24"}}
	if got := passed(5, func(int) int { return d.post("203.0.113.1", "/login", "") }); got != 5 {
		t.Errorf("allow list: %d passed", got)
	}
}

func TestDoorFollowsTheOwnersRules(t *testing.T) {
	d := openDoor(t, core.WebDoorConfig{TimeLimitMS: 5000, Deny: []core.WebDoorDeny{
		{Path: "/internal/*"}, {Path: "/*", Methods: []string{"trace", "DELETE"}}, {Path: "/shop/*", UserAgent: "oldbot"}, {Path: "/a", Header: "X-Debug"}, {Path: "/b", Methods: []string{"POST"}, Header: "X-Mode: test"},
	}}, nil)
	for _, c := range []struct {
		page  string
		heads []string
		want  int
	}{
		{"/internal/x", nil, 403}, {"/INTERNAL", nil, 403}, {"/x/../internal/x", nil, 403}, {"/", []string{"X-Original-Url", "/internal/x"}, 403}, {"/internals", nil, 200}, {"/", nil, 200},
		{"/", []string{"X-Http-Method-Override", "DELETE"}, 403}, {"/", []string{"X-Http-Method-Override", "PUT"}, 200},
		{"/shop/a", []string{"User-Agent", "Mozilla OldBot/1"}, 403}, {"/shop/a", []string{"User-Agent", "Mozilla"}, 200}, {"/c", []string{"User-Agent", "OldBot"}, 200},
		{"/a", []string{"X-Debug", ""}, 403}, {"/a", nil, 200}, {"/b", []string{"X-Mode", "a Test"}, 403}, {"/b", []string{"X-Mode", "live"}, 200},
	} {
		if got := d.post("203.0.113.9", c.page, "", c.heads...); got != c.want {
			t.Errorf("%s %v: %d, want %d", c.page, c.heads, got, c.want)
		}
	}
	d.work.Wait()
	if len(d.events) != 5 || !slices.ContainsFunc(d.events, func(e *core.SecurityEvent) bool { return e.Details["reason"] == "entry 5 of web_door.deny" }) {
		t.Errorf("%d events", len(d.events))
	}
}
