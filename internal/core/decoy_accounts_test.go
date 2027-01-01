package core

import (
	"strings"
	"testing"
)

func TestDecoyAccounts(t *testing.T) {
	cfg := DefaultConfig()
	read := func(value any) (DecoyAccounts, error) {
		cfg.Modules["auth_fortress"] = ModuleConfig{Enabled: true, Settings: map[string]any{"decoy_accounts": value}}
		return ReadDecoyAccounts(cfg)
	}
	d, err := read([]any{"svc-Old", "payroll@corp.example", `CORP\scan`, "MSSQLSvc/sql9.corp.example"})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		user, domain string
		linux        bool
		want         string
	}{
		{"svc-Old", "", false, "svc-Old"},
		{"SVC-OLD", "CORP", false, "svc-Old"},
		{`corp\svc-old`, "", false, "svc-Old"},
		{"svc-old@CORP.EXAMPLE", "", false, "svc-Old"},
		{"svc-old", "", true, "svc-Old"},
		{"svc-Old", "", true, "svc-Old"},
		{"SVC-old", "", true, ""},
		{"Payroll@Corp.Example", "", false, "payroll@corp.example"},
		{"payroll", "corp.example", false, "payroll@corp.example"},
		{"payroll", "", false, ""},
		{"payroll@other.example", "", false, ""},
		{"payroll", "other.example", false, ""},
		{"scan", "corp", false, `CORP\scan`},
		{`OTHER\scan`, "CORP", false, ""},
		{"mssqlsvc/sql9.corp.example@CORP.EXAMPLE", "", false, "MSSQLSvc/sql9.corp.example"},
		{"svc-older", "", false, ""},
		{"my-svc-old", "", false, ""},
		{"", "", false, ""},
		{"@", "", false, ""},
		{strings.Repeat("a", 600), "", false, ""},
	} {
		if got := d.Match(c.user, c.domain, c.linux); got != c.want {
			t.Errorf("%q in %q: %q, want %q", c.user, c.domain, got, c.want)
		}
	}
	if DecoyAccounts(nil).Match("ana", "", false) != "" {
		t.Error("no decoys, but one was found")
	}
	for name, value := range map[string]any{
		"a text": "svc-old", "a number": []any{7}, "an empty name": []any{" "}, "too many": make([]any, maxDecoyAccounts+1),
		"a long name": []any{strings.Repeat("a", 257)}, "a line break": []any{"a\nb"}, "everybody": []any{"*"}, "a yes or no": true,
	} {
		if _, err := read(value); err == nil {
			t.Errorf("%s is accepted", name)
		}
	}
	if d, err := ReadDecoyAccounts(DefaultConfig()); d != nil || err != nil {
		t.Errorf("without the setting: %v %v", d, err)
	}
}
