package main

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/accounts"
)

func TestAccountReviewOutput(t *testing.T) {
	list := []accounts.Account{
		{Source: "aws:1", Name: "=cmd|x", Used: accounts.No()},
		{Source: "aws:1", Name: "ana\x1b[2J", Enabled: accounts.Yes(), LastUsed: accounts.At(time.Date(2020, 1, 2, 0, 0, 0, 0, time.UTC))},
	}
	accounts.Review(list, map[string]string{}, time.Now())
	review := accountReview{Accounts: list, Total: 2, Open: 2, Notes: []string{"a note"}, Failed: []string{"okta: refused"}}
	var table, sheet, machine bytes.Buffer
	writeAccountReview(&table, FormatTable, review)
	for _, want := range []string{"2020-01-02", "never", "unused 90 days", "no owner in staff list", "Note: a note", "okta: refused", "unknown"} {
		if !strings.Contains(table.String(), want) {
			t.Errorf("the table does not hold %q", want)
		}
	}
	if strings.Contains(table.String(), "\x1b[2J") {
		t.Error("a name can clear the screen")
	}
	writeAccountReview(&sheet, FormatCSV, review)
	rows, err := csv.NewReader(&sheet).ReadAll()
	if err != nil || len(rows) != 3 || strings.HasPrefix(rows[1][1], "=") || strings.HasPrefix(rows[2][1], "=") {
		t.Errorf("%v %v", rows, err)
	}
	writeAccountReview(&machine, FormatJSON, review)
	var back accountReview
	if err := json.Unmarshal(machine.Bytes(), &back); err != nil || len(back.Accounts) != 2 || !strings.Contains(machine.String(), `"enabled": null`) {
		t.Errorf("%s %v", machine.String(), err)
	}
}

func TestCheckAccountsCommand(t *testing.T) {
	dir := t.TempDir()
	config := filepath.Join(dir, "c.yaml")
	if err := os.WriteFile(config, []byte("collectors:\n  enabled: true\n  sources:\n    - {type: keycloak, log_path: \"https://sso.example.com/realms/corp\"}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	staff := filepath.Join(dir, "staff.csv")
	if err := os.WriteFile(staff, []byte("person,account\nAna,ana\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// No secrets are set, so the service is not asked and named as not read.
	out, _, code := runCommand(t, []string{"KEYCLOAK_CLIENT_ID=", "KEYCLOAK_CLIENT_SECRET="}, "check", "--accounts", "--json", "--config", config, "--staff", staff)
	var review accountReview
	if err := json.Unmarshal([]byte(out), &review); err != nil || code != 1 || len(review.Failed) != 1 || !strings.Contains(review.Failed[0], "KEYCLOAK_CLIENT_ID") || review.Total == 0 {
		t.Fatalf("%d %v %+v", code, err, review.Failed)
	}
	for _, args := range [][]string{{"--staff", staff}, {"--accounts", "--host"}, {"--accounts", "--format", "html"}, {"--accounts", "--staff", config}, {"--accounts", "--staff", filepath.Join(dir, "none")}} {
		if _, _, code := runCommand(t, nil, append([]string{"check"}, args...)...); code == 0 {
			t.Errorf("%v was accepted", args)
		}
	}
}
