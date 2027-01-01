package accounts

import (
	"strings"
	"testing"
	"time"
)

func TestReview(t *testing.T) {
	now := time.Now()
	ago := func(days int) *time.Time { return At(now.AddDate(0, 0, -days)) }
	for name, tc := range map[string]struct {
		a    Account
		want string
	}{
		"nothing known":          {Account{}, NoOwner},
		"used yesterday":         {Account{Name: "Ana", LastUsed: ago(1), Used: Yes(), SecondFactor: Yes(), Admin: No()}, ""},
		"found by the address":   {Account{Name: "x", Email: "ANA@corp.example"}, ""},
		"unused":                 {Account{Name: "ana", LastUsed: ago(91)}, Unused},
		"never used":             {Account{Name: "ana", Used: No(), Created: ago(40)}, NeverUsed},
		"made last week":         {Account{Name: "ana", Used: No(), Created: ago(7)}, ""},
		"no second factor":       {Account{Name: "ana", SecondFactor: No()}, NoSecondFactor},
		"old password and key":   {Account{Name: "ana", PasswordChanged: ago(366), KeyChanged: ago(366)}, OldPassword + " " + OldKey},
		"password never expires": {Account{Name: "ana", PasswordExpires: No()}, ""},
		"and is administrator":   {Account{Name: "ana", PasswordExpires: No(), Admin: Yes()}, Administrator + " " + PasswordForever},
		"switched off":           {Account{Name: "gone", Enabled: No(), Admin: Yes(), LastUsed: ago(900)}, ""},
	} {
		list := []Account{tc.a}
		Review(list, map[string]string{"ana": "Ana B", "ana@corp.example": "Ana B"}, now)
		if got := strings.Join(list[0].Questions, " "); got != tc.want {
			t.Errorf("%s: %q, want %q", name, got, tc.want)
		}
	}
}

func TestReadStaff(t *testing.T) {
	staff, err := ReadStaff(strings.NewReader("\ufeffPerson,email,Linux\nAna B,Ana@corp.example, ana \n,x@corp.example,\nBo C,bo@corp.example\n"))
	if err != nil || len(staff) != 3 || staff["ana"] != "Ana B" || staff["bo@corp.example"] != "Bo C" {
		t.Errorf("%v %v", staff, err)
	}
	for _, bad := range []string{"", "name,email\nx,y\n", "person\nana\n", "person,email\n\"ana,x\n"} {
		if _, err := ReadStaff(strings.NewReader(bad)); err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
}
