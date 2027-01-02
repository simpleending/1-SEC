package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/1sec-project/1sec/internal/accounts"
	"github.com/1sec-project/1sec/internal/collect"
	"github.com/1sec-project/1sec/internal/core"
	"github.com/1sec-project/1sec/internal/hostcheck"
)

type accountReview struct {
	Accounts []accounts.Account `json:"accounts"`
	Total    int                `json:"total"`
	Open     int                `json:"with_questions"`
	Notes    []string           `json:"notes"`
	Failed   []string           `json:"failed_sources"`
}

// cmdCheckAccounts lists the accounts of this computer and of the sign-in
// services and clouds in the configuration. It changes nothing.
func cmdCheckAccounts(configPath, staffPath string, outFmt OutputFormat) {
	var staff map[string]string
	if staffPath != "" {
		f, err := os.Open(staffPath)
		if err != nil {
			errorf("staff list: %v", err)
		}
		staff, err = accounts.ReadStaff(io.LimitReader(f, 64<<20))
		_ = f.Close()
		if err != nil {
			errorf("%v", err)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()
	review := accountReview{Accounts: []accounts.Account{}, Notes: []string{}, Failed: []string{}}
	add := func(source string, list []accounts.Account, notes []string, err error) {
		if err != nil {
			review.Failed = append(review.Failed, source+": "+err.Error())
			return
		}
		review.Accounts = append(review.Accounts, list...)
		for _, note := range notes {
			review.Notes = append(review.Notes, source+": "+note)
		}
	}
	list, notes, err := hostcheck.Accounts(ctx, hostcheck.System(), func(group string) bool { return core.LinuxAdminGroup(group) > core.NoAdmin })
	add("this computer", list, notes, err)

	cfg, err := core.LoadConfig(configPath)
	if err != nil {
		review.Notes = append(review.Notes, fmt.Sprintf("%s cannot be read, so only this computer was checked: %v", configPath, err))
	} else if cfg.Collectors.Enabled {
		for _, source := range cfg.Collectors.Sources {
			for _, one := range source.EachAccount() {
				name := one.Type + " " + one.LogPath
				if len(one.Roles) > 0 {
					name += ", account " + one.Roles[0].Account()
				}
				if list, notes, ok, err := collect.RemoteAccounts(ctx, one); ok {
					add(name, list, notes, err)
				}
			}
		}
	}
	accounts.Review(review.Accounts, staff, time.Now())
	review.Total = len(review.Accounts)
	for _, a := range review.Accounts {
		if len(a.Questions) > 0 {
			review.Open++
		}
	}
	writeAccountReview(os.Stdout, outFmt, review)
	if outFmt == FormatCSV { // nothing but rows may go into the file
		for _, line := range append(review.Failed, review.Notes...) {
			fmt.Fprintln(os.Stderr, oneLine(line))
		}
	}
	if len(review.Failed) > 0 {
		os.Exit(1)
	}
}

func writeAccountReview(w io.Writer, outFmt OutputFormat, review accountReview) {
	if outFmt == FormatJSON {
		data, _ := json.MarshalIndent(review, "", "  ")
		fmt.Fprintln(w, string(data))
		return
	}
	yesNo := func(b *bool) string {
		switch {
		case b == nil:
			return "unknown"
		case *b:
			return "yes"
		}
		return "no"
	}
	date := func(t *time.Time) string {
		if t == nil {
			return "unknown"
		}
		return t.Format(time.DateOnly)
	}
	headers := []string{"SOURCE", "ACCOUNT", "ENABLED", "ADMIN", "2ND FACTOR", "LAST USED", "PASSWORD SET", "KEY SET", "OWNER", "QUESTIONS"}
	var rows [][]string
	for _, a := range review.Accounts {
		used := date(a.LastUsed)
		if a.Used != nil && !*a.Used {
			used = "never"
		}
		rows = append(rows, []string{a.Source, a.Name, yesNo(a.Enabled), yesNo(a.Admin), yesNo(a.SecondFactor), used,
			date(a.PasswordChanged), date(a.KeyChanged), a.Owner, strings.ReplaceAll(strings.Join(a.Questions, ", "), "_", " ")})
	}
	if outFmt == FormatCSV {
		writeCSV(w, headers, rows)
		return
	}
	fmt.Fprintf(w, "%s Accounts to review (nothing is changed)\n\n", bold("🔍"))
	tbl := NewTable(w, headers...)
	for _, row := range rows {
		tbl.AddRow(row...)
	}
	tbl.Render()
	fmt.Fprintf(w, "\n%d accounts, %d with a question. Unknown means that the source does not tell.\n", review.Total, review.Open)
	for _, line := range review.Failed {
		fmt.Fprintf(w, "%s %s\n", red("Not read:"), oneLine(line))
	}
	for _, line := range review.Notes {
		fmt.Fprintf(w, "Note: %s\n", oneLine(line))
	}
	fmt.Fprintln(w, "Each question is for the owner of the account. It is not proof that something is wrong.")
}
