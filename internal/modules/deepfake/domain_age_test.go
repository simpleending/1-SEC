package deepfake

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/1sec-project/1sec/internal/maildomain"
	"github.com/rs/zerolog"
)

// agesInTest knows the age of some domains in days and notes every question.
type agesInTest struct {
	days  map[string]int
	asked []string
}

func (a *agesInTest) Registered(_ context.Context, host string) (string, time.Time, error) {
	name := maildomain.Registered(host)
	a.asked = append(a.asked, name)
	days, ok := a.days[name]
	if !ok {
		return name, time.Time{}, errors.New("unknown")
	}
	return name, time.Now().Add(-time.Duration(days)*24*time.Hour - time.Hour), nil
}

func (a *agesInTest) Stats() maildomain.AgeStats {
	return maildomain.AgeStats{Asked: int64(len(a.asked))}
}

// judgedByAge plays one message with and without answers from a registry.
func judgedByAge(t *testing.T, ages domainAges, event *core.SecurityEvent) map[string]*core.Alert {
	t.Helper()
	got := map[string]*core.Alert{}
	pipeline := core.NewAlertPipeline(zerolog.Nop(), 1000)
	pipeline.AddHandler(func(a *core.Alert) { got[a.Type] = a })
	s := New()
	cfg := core.DefaultConfig()
	cfg.Modules[ModuleName] = core.ModuleConfig{Enabled: true}
	if err := s.Start(t.Context(), nil, pipeline, cfg); err != nil {
		t.Fatal(err)
	}
	defer s.Stop()
	s.ages, s.mail.newDays = ages, usualNewDays
	if err := s.HandleEvent(event); err != nil {
		t.Fatal(err)
	}
	return got
}

func TestYoungDomainSharpensAFinding(t *testing.T) {
	pay := "Our bank account has changed. Please pay the open invoice to our new bank account from today. IBAN DE00 1234 5678."
	for name, mail := range map[string]*core.SecurityEvent{
		"sender":            letter("Bill <bill@newshop.example>", passes("newshop.example"), "Invoice", pay),
		"host below":        letter("Bill <bill@mail.newshop.example>", passes("mail.newshop.example"), "Invoice", pay),
		"link":              letter("Bill <bill@oldshop.example>", passes("oldshop.example"), "Invoice", pay+" https://pay.newshop.example/x"),
		"link after others": letter("Bill <bill@oldshop.example>", "", "Invoice", pay+" https://a.oldshop.example https://newshop.example"),
		"forged sender":     letter("Bill <bill@oldshop.example>", "spf=fail; dmarc=fail", "Invoice", pay+" http://newshop.example"),
	} {
		before := judgedByAge(t, nil, mail)["payment_redirect"]
		ages := &agesInTest{days: map[string]int{"newshop.example": 4, "oldshop.example": 4000}}
		after := judgedByAge(t, ages, mail)["payment_redirect"]
		if before == nil || after == nil {
			t.Fatalf("%s: no finding at all: %v %v", name, before, after)
		}
		if strings.Contains(before.Description, "is new") || !strings.Contains(after.Description, `"newshop.example" is new`) || after.Severity < core.SeverityHigh || after.Severity < before.Severity {
			t.Errorf("%s: %v %q", name, after.Severity, after.Description)
		}
	}
}

func TestAgeAloneIsNoFinding(t *testing.T) {
	ages := &agesInTest{days: map[string]int{"newshop.example": 0}}
	for i, body := range []string{
		"The minutes of the meeting are on the intranet.", "Hello, we opened last week. Our shop is at https://newshop.example", "Thank you for your order.",
		"Lunch on Friday?", "Here are the pictures from the party: https://pics.newshop.example/1", "The parcel arrives on Monday.",
		"Our opening hours changed.", "Please find the agenda for Tuesday below.", "We are hiring. See https://jobs.newshop.example", "Happy new year to all of you.",
	} {
		if got := judgedByAge(t, ages, letter("Ann <ann@newshop.example>", passes("newshop.example"), "News", body)); len(got) != 0 {
			t.Errorf("%d: %v", i, slices.Collect(maps.Keys(got)))
		}
	}
	if len(ages.asked) != 0 {
		t.Errorf("a registry was asked about honest mail: %v", ages.asked)
	}
}

func TestAgeAsksAsLittleAsPossible(t *testing.T) {
	pay := "Our bank account has changed. Please pay the invoice to our new bank account. IBAN DE00 1234 5678."
	ages := &agesInTest{}
	judgedByAge(t, ages, letter("Bill <bill@gmail.com>", passes("gmail.com"), "Invoice", pay+" https://www.paypal.com/x https://files.harborline.example/y"))
	if len(ages.asked) != 0 {
		t.Errorf("known names were asked about: %v", ages.asked)
	}
	var many strings.Builder
	for i := range 15 {
		fmt.Fprintf(&many, " https://n%d.example/", i)
	}
	got := judgedByAge(t, ages, letter("Bill <bill@strange.example>", passes("strange.example"), "Invoice", pay+many.String()))["payment_redirect"]
	if got == nil || strings.Contains(got.Description, "is new") {
		t.Errorf("an unknown age changed the alert: %+v", got)
	}
	if want := agedLinks + 1; len(slices.Compact(slices.Sorted(slices.Values(ages.asked)))) != want {
		t.Errorf("%v, want %d names", ages.asked, want)
	}
}

func TestDomainAgeSettings(t *testing.T) {
	read := func(value any) (int, error) {
		m, err := readMailSettings(map[string]any{"mail": map[string]any{"domain_age": value}})
		return m.newDays, err
	}
	for _, tc := range []struct {
		value any
		want  int
	}{
		{map[string]any{"enabled": true}, usualNewDays}, {map[string]any{"enabled": true, "new_days": 7}, 7},
		{map[string]any{"enabled": false}, 0}, {map[string]any{"enabled": false, "new_days": 7}, 0},
	} {
		if got, err := read(tc.value); err != nil || got != tc.want {
			t.Errorf("%v: %d %v", tc.value, got, err)
		}
	}
	for _, wrong := range []any{true, nil, 30, map[string]any{}, map[string]any{"enabled": "yes"}, map[string]any{"enabled": true, "new_days": 0},
		map[string]any{"enabled": true, "new_days": 366}, map[string]any{"enabled": true, "new_days": "30"}, map[string]any{"enabled": true, "days": 30}} {
		if got, err := read(wrong); err == nil || !strings.Contains(err.Error(), "domain_age") {
			t.Errorf("%v: %d %v", wrong, got, err)
		}
	}
	j, err := NewJudge(map[string]any{"mail": map[string]any{"domain_age": map[string]any{"enabled": true}}})
	if err != nil {
		t.Fatal(err)
	}
	defer j.Close()
	if j.shield.ages != nil {
		t.Error("a check of saved mail would ask registries")
	}
}
