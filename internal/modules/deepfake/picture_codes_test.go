package deepfake

import (
	"strings"
	"testing"

	"github.com/1sec-project/1sec/internal/core"
)

func withCodes(event *core.SecurityEvent, codes ...any) *core.SecurityEvent {
	event.Details["picture_codes"] = codes
	return event
}

func TestCodesInPicturesAreLinks(t *testing.T) {
	warn := "Your mailbox will be closed today. Scan the picture below and sign in to keep your account."
	for name, event := range map[string]*core.SecurityEvent{
		"added word":      withCodes(letter("IT <it@helpers.example>", "", "Password", "Verify your password."), "https://harborline-login.example/"),
		"capitals":        withCodes(letter("IT <it@helpers.example>", "", "Password", "Verify your password."), "HTTPS://HARBORLINE-LOGIN.EXAMPLE/"),
		"no scheme":       withCodes(letter("IT <it@helpers.example>", "", "Password", "Verify your password."), "harborline-login.example/a"),
		"second code":     withCodes(letter("IT <it@helpers.example>", "", "Password", "Verify your password."), "WIFI:S:guest;;", "https://harborline-login.example/"),
		"after all links": withCodes(letter("IT <it@helpers.example>", "", "Password", "Verify your password."+strings.Repeat(" https://a.helpers.example/x", 40)), "https://harborline-login.example/"),
		"a brand":         withCodes(letter("IT <it@helpers.example>", "", "Password", "Verify your password."), "https://micros0ft.com/login"),
	} {
		if got, _ := judgedWith(t, nil, event); got["look_alike_link"] < core.SeverityMedium {
			t.Errorf("%s: %v", name, got)
		}
	}
	if got, _ := judgedWith(t, nil, withCodes(letter("IT <it@helpers.example>", "", "Mailbox", warn), "https://elsewhere.example/")); got["credential_lure"] < core.SeverityMedium {
		t.Errorf("a warning with a picture: %v", got)
	}
}

func TestOrdinaryCodesStayQuiet(t *testing.T) {
	for name, event := range map[string]*core.SecurityEvent{
		"ticket":        withCodes(letter("Rail <tickets@rail.example>", passes("rail.example"), "Your ticket", "Show this code to the staff."), "0123456789012345"),
		"payment slip":  withCodes(letter("Shop <bill@shop.example>", passes("shop.example"), "Your order", "Thank you for your order."), "BCD\n002\n1\nSCT\n\nShop\nDE00123456780000000000\nEUR12.00"),
		"own shop":      withCodes(letter("Shop <news@shop.example>", passes("shop.example"), "News", "Our new shoes are here."), "https://www.shop.example/shoes"),
		"app":           withCodes(letter("Gym <hello@gym.example>", passes("gym.example"), "Our app", "Scan to get the app."), "https://apps.apple.com/app/id1"),
		"guest network": withCodes(letter("Hotel <desk@hotel.example>", passes("hotel.example"), "Your stay", "The code connects you to our network."), "WIFI:T:WPA;S:guest;P:welcome;;"),
		"contact card":  withCodes(letter("Li <li@works.example>", passes("works.example"), "Hello", "Here is my card."), "BEGIN:VCARD\nFN:Li\nEND:VCARD"),
		"own office":    withCodes(letter("Tom <tom@harborline.example>", passes("harborline.example"), "Poster", "The poster for the summer party."), "https://harborline.example/party"),
		"event":         withCodes(letter("Fair <info@fair.example>", passes("fair.example"), "Your badge", "Please bring this badge."), "https://fair.example/b/1", "FAIR-1"),
		"menu":          withCodes(letter("Cafe <hi@cafe.example>", passes("cafe.example"), "Menu", "The menu of this week."), "cafe.example/menu"),
		"position":      withCodes(letter("Anna <anna@walks.example>", passes("walks.example"), "Walk", "We meet here on Sunday."), "geo:52.5,13.4"),
		"wrong kinds":   withCodes(letter("Li <li@works.example>", passes("works.example"), "Hello", "Hello."), 7, nil, map[string]any{}, ""),
	} {
		if got, _ := judgedWith(t, nil, event); strongest(got) >= core.SeverityMedium {
			t.Errorf("%s: %v", name, got)
		}
	}
}

func TestPicturesAreCounted(t *testing.T) {
	s := New()
	if err := s.Start(t.Context(), nil, nil, core.DefaultConfig()); err != nil {
		t.Fatal(err)
	}
	defer s.Stop()
	for _, unread := range []any{2, 3.0, -1, "x", nil} {
		e := withCodes(letter("Li <li@works.example>", "", "Hello", "Hello."), "one", "two")
		e.Details["pictures_not_read"] = unread
		_ = s.HandleEvent(e)
	}
	if got := s.mailStats(); got.CodesRead != 10 || got.CodesUnread != 5 {
		t.Errorf("%+v", got)
	}
}
