package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/directorycheck"
)

const smallExport = `dn: DC=corp,DC=example
objectClass: domainDNS
objectSid:: AQQAAAAAAAUVAAAAAQAAAAIAAAADAAAA
ms-DS-MachineAccountQuota: 10

dn: CN==cmd,CN=Users,DC=corp,DC=example
objectClass: user
sAMAccountName: =cmd
userAccountControl: 4194816

`

func TestCheckDirectoryOutput(t *testing.T) {
	t.Setenv("NO_COLOR", "1")
	d, err := directorycheck.ReadExport(writeMail(t, "out.ldf", smallExport))
	if err != nil {
		t.Fatal(err)
	}
	results := d.Run(time.Now())
	if s := directoryCounts(results); s.Fail != 2 || s.Pass+s.Fail+s.Unknown != len(results) {
		t.Errorf("%+v", s)
	}
	for format, wants := range map[string][]string{
		"table": {"machine_account_quota", "FAIL", "What to change", "Unknown is not a pass"},
		"json":  {`"id": "machine_account_quota"`, `"accounts_total": 1`, `"directory": "DC=corp,DC=example"`},
		"csv":   {"fail,,machine_account_quota", "unknown,,anonymous_read"},
		"html":  {"<!doctype html>", "machine_account_quota", "To change"},
	} {
		var out bytes.Buffer
		if err := writeDirectory(&out, format, d, results); err != nil {
			t.Fatal(err)
		}
		for _, want := range wants {
			if !strings.Contains(out.String(), want) {
				t.Errorf("%s has no %q:\n%s", format, want, out.String())
			}
		}
		if format == "json" && !json.Valid(out.Bytes()) {
			t.Error("no JSON")
		}
	}
}

func TestReadPassword(t *testing.T) {
	for typed, want := range map[string]string{"abc\r": "abc", "abx\x7fc\n": "abc", "p\u00e4\x08\x08q w\n": "q w", "\x7fa\nrest": "a"} {
		if got, err := readPassword(strings.NewReader(typed)); err != nil || got != want {
			t.Errorf("%q gives %q, %v", typed, got, err)
		}
	}
	for _, typed := range []string{"", "abc", "\n", "ab\x03c\n", "\x1b", strings.Repeat("a", 2000) + "\n"} {
		if got, err := readPassword(strings.NewReader(typed)); err == nil {
			t.Errorf("%q gives %q", typed, got)
		}
	}
}
