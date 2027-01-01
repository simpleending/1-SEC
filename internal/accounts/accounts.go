// Package accounts holds the account review: one record for each account of a
// computer, a cloud or a sign-in service, and the questions to ask about it.
// What a source does not tell stays unknown.
package accounts

import (
	"cmp"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"
)

// Account is one account. A nil field is unknown.
type Account struct {
	Source          string     `json:"source"`
	Name            string     `json:"name"`
	Email           string     `json:"email,omitempty"`
	Enabled         *bool      `json:"enabled"`
	Admin           *bool      `json:"admin"`
	SecondFactor    *bool      `json:"second_factor"`
	Used            *bool      `json:"used"` // false only when the source says never
	LastUsed        *time.Time `json:"last_used"`
	Created         *time.Time `json:"created"`
	PasswordChanged *time.Time `json:"password_changed"`
	PasswordExpires *bool      `json:"password_expires"`
	KeyChanged      *time.Time `json:"key_changed"` // the oldest active key
	Owner           string     `json:"owner,omitempty"`
	Questions       []string   `json:"questions"`
}

// The questions.
const (
	Unused          = "unused_90_days"
	NeverUsed       = "never_used"
	Administrator   = "administrator"
	NoSecondFactor  = "no_second_factor"
	OldPassword     = "password_older_than_a_year"
	OldKey          = "key_older_than_a_year"
	PasswordForever = "administrator_password_never_expires"
	NoOwner         = "no_owner_in_staff_list"
)

const (
	day      = 24 * time.Hour
	newborn  = 30 * day // a new account may wait for its first use
	maxStaff = 100000
)

// Yes and No are for the fields that can be unknown.
func Yes() *bool { return Is(true) }
func No() *bool  { return Is(false) }

func Is(b bool) *bool { return &b }

// At returns nil for the zero time.
func At(t time.Time) *time.Time {
	if t.IsZero() || t.Unix() <= 0 {
		return nil
	}
	t = t.UTC()
	return &t
}

func is(b *bool, want bool) bool { return b != nil && *b == want }

func older(t *time.Time, now time.Time, age time.Duration) bool { return t != nil && now.Sub(*t) > age }

// Review fills the owner and the questions, and puts the accounts with the most
// questions first. staff may be nil.
func Review(list []Account, staff map[string]string, now time.Time) {
	for i := range list {
		a := &list[i]
		a.Questions = []string{}
		if staff != nil {
			a.Owner = cmp.Or(staff[key(a.Name)], staff[key(a.Email)])
		}
		if is(a.Enabled, false) {
			continue
		}
		ask := func(yes bool, question string) {
			if yes {
				a.Questions = append(a.Questions, question)
			}
		}
		young := a.Created != nil && !older(a.Created, now, newborn) || a.PasswordChanged != nil && !older(a.PasswordChanged, now, newborn)
		ask(is(a.Admin, true), Administrator)
		ask(older(a.LastUsed, now, 90*day), Unused)
		ask(is(a.Used, false) && !young, NeverUsed)
		ask(is(a.SecondFactor, false), NoSecondFactor)
		ask(older(a.PasswordChanged, now, 365*day), OldPassword)
		ask(older(a.KeyChanged, now, 365*day), OldKey)
		ask(is(a.Admin, true) && is(a.PasswordExpires, false), PasswordForever)
		ask(staff != nil && a.Owner == "", NoOwner)
	}
	slices.SortStableFunc(list, func(a, b Account) int {
		return cmp.Or(cmp.Compare(len(b.Questions), len(a.Questions)), cmp.Compare(a.Source, b.Source), cmp.Compare(a.Name, b.Name))
	})
}

func key(name string) string { return strings.ToLower(strings.TrimSpace(name)) }

// ReadStaff reads a CSV file with titles. The column "person" is the owner. Each
// other cell of the line is an account name or address of that person.
func ReadStaff(r io.Reader) (map[string]string, error) {
	rows := csv.NewReader(r)
	rows.FieldsPerRecord = -1
	titles, err := rows.Read()
	if err != nil {
		return nil, errors.New("the staff list is empty or not a CSV file")
	}
	titles[0] = strings.TrimPrefix(titles[0], "\ufeff")
	person := slices.IndexFunc(titles, func(s string) bool { return key(s) == "person" })
	if person < 0 || len(titles) < 2 {
		return nil, errors.New(`the staff list needs a first line with the title "person" and at least one more column with account names`)
	}
	staff := map[string]string{}
	for {
		row, err := rows.Read()
		if errors.Is(err, io.EOF) {
			return staff, nil
		}
		if err != nil {
			return nil, fmt.Errorf("the staff list is not a CSV file: %w", err)
		}
		if person >= len(row) || key(row[person]) == "" {
			continue
		}
		for i, cell := range row {
			if name := key(cell); i != person && name != "" {
				staff[name] = strings.TrimSpace(row[person])
			}
		}
		if len(staff) > maxStaff {
			return nil, fmt.Errorf("the staff list has more than %d accounts", maxStaff)
		}
	}
}
