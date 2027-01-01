package awsfindings

import (
	"regexp"
	"slices"
	"strings"
	"testing"
)

func TestEveryFindingIsComplete(t *testing.T) {
	ids, types := map[string]bool{}, map[string]bool{}
	reading := regexp.MustCompile(`^aws [a-z0-9]+ [a-z0-9-]+ ?`)
	for _, f := range list {
		if ids[f.ID] || types[f.AlertType] || f.ID == "" || f.AlertType == "" {
			t.Errorf("%s: the ID or alert type is empty or used twice", f.ID)
		}
		ids[f.ID], types[f.AlertType] = true, true
		if f.Title == "" || len(f.Why) < 40 || len(f.Warning) < 20 || !slices.Contains([]string{"LOW", "MEDIUM", "HIGH", "CRITICAL"}, f.Highest) {
			t.Errorf("%s: a text or the severity is missing", f.ID)
		}
		if strings.Contains(f.Why+f.Warning, "CIS") {
			t.Errorf("%s: names a benchmark", f.ID)
		}
		commands := f.Commands(Place{Account: "123456789012", Region: "eu-west-1", Name: "name-1"})
		if len(commands) == 0 || len(commands) > 3 { // an e-mail shows four steps, one is the warning
			t.Errorf("%s: %d commands", f.ID, len(commands))
		}
		for _, command := range commands {
			if !reading.MatchString(command) || strings.ContainsAny(command, "<>|;&$`\n") {
				t.Errorf("%s: unsafe to paste: %s", f.ID, command)
			}
		}
	}
	if len(list) < 35 {
		t.Errorf("only %d findings", len(list))
	}
}

// A name in the account must not become a second command in somebody's shell.
func TestHostileNamesBecomePlaceholders(t *testing.T) {
	for _, hostile := range []string{"a; rm -rf ~", "$(id)", "a b", "--profile", "a\nb", "`id`", "a'b", "a|b", "ä", strings.Repeat("a", 300), ""} {
		for _, f := range list {
			for _, place := range []Place{{Account: hostile, Region: hostile, Name: hostile, Part: hostile}, {Name: "role/" + hostile, Part: hostile}} {
				for _, command := range f.Commands(place) {
					if hostile != "" && strings.Contains(command, " "+hostile) || strings.ContainsAny(command, ";$`\n'|") {
						t.Fatalf("%s: %s", f.ID, command)
					}
				}
			}
		}
	}
	f, _ := Lookup("admin_policy_custom")
	if got := f.Commands(Place{Name: "role/build", Part: "all"})[0]; got != "aws iam put-role-policy --role-name build --policy-name all --policy-document file://YOUR_NARROW_POLICY.json" {
		t.Error(got)
	}
	if got := f.Commands(Place{Account: "123456789012", Name: "policy/team/all"})[0]; !strings.Contains(got, "arn:aws:iam::123456789012:policy/team/all ") {
		t.Error(got)
	}
	f, _ = Lookup("public_function_policy")
	for name, want := range map[string]string{"mail": "mail --statement-id all", "mail:live": "mail --statement-id all --qualifier live", "mail:$(id)": "mail --statement-id all --qualifier YOUR_ALIAS_OR_VERSION"} {
		if got := f.Commands(Place{Region: "eu-west-1", Name: name, Part: "all"})[0]; got != "aws lambda remove-permission --region eu-west-1 --function-name "+want {
			t.Error(got)
		}
	}
	if _, ok := Lookup("made_up"); ok || len(IDs()) != len(list) {
		t.Error("lookup is wrong")
	}
}
