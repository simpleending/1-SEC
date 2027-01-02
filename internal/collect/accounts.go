package collect

import (
	"bytes"
	"cmp"
	"context"
	"encoding/base64"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/1sec-project/1sec/internal/accounts"
	"github.com/1sec-project/1sec/internal/core"
)

const (
	maxReviewed     = 20000 // accounts of one source
	maxReviewDetail = 1000  // accounts that get their own questions to the service
)

// RemoteAccounts reads the accounts of one configured source for the account
// review. ok is false for a source that has none. It only reads.
// A source with several AWS accounts is asked once for each, see EachAccount.
func RemoteAccounts(ctx context.Context, source core.CollectorConfig) (list []accounts.Account, notes []string, ok bool, err error) {
	target := source.LogPath
	switch source.Type {
	case "keycloak":
		client, err := newKeycloakClient(target, os.Getenv("KEYCLOAK_CLIENT_ID"), os.Getenv("KEYCLOAK_CLIENT_SECRET"))
		if err != nil {
			return nil, nil, true, err
		}
		list, notes, err = client.accounts(ctx)
		return list, notes, true, err
	case "okta":
		c := NewOktaCollector(target, "")
		if err := c.useToken(); err != nil {
			return nil, nil, true, err
		}
		list, notes, err = c.accounts(ctx)
		return list, notes, true, err
	case "aws_posture":
		made := awsPostures(source, core.CollectorsConfig{})
		if several, ok := made.(*awsAccounts); ok {
			made = several.all[0]
		}
		c := made.(*AWSPostureCollector)
		if err := c.useKeys(); err != nil {
			return nil, nil, true, err
		}
		list, err = c.accounts(ctx)
		return list, nil, true, err
	case "entra":
		c := NewEntraCollector(target, "")
		if err := c.useApp("ENTRA_CLIENT_ID", "ENTRA_CLIENT_SECRET"); err != nil {
			return nil, nil, true, err
		}
		list, notes, err = c.accounts(ctx)
		return list, notes, true, err
	}
	return nil, nil, false, nil
}

func (k *keycloakClient) accounts(ctx context.Context) (list []accounts.Account, notes []string, err error) {
	type user struct {
		ID      string `json:"id"`
		Created int64  `json:"createdTimestamp"`
		TOTP    *bool  `json:"totp"`
		keycloakUser
	}
	var users []user
	for first := 0; ; first += keycloakPage {
		var page []user
		query := url.Values{"first": {strconv.Itoa(first)}, "max": {strconv.Itoa(keycloakPage)}}
		if err := k.get(ctx, "/users", query, &page); err != nil {
			return nil, nil, err
		}
		users = append(users, page...)
		if len(page) < keycloakPage {
			break
		}
		if len(users) >= maxReviewed {
			notes = append(notes, fmt.Sprintf("only the first %d users were read", len(users)))
			break
		}
	}
	if len(users) > maxReviewDetail {
		notes = append(notes, fmt.Sprintf("only the first %d users were asked for their roles, password date and last sign-in", maxReviewDetail))
	}
	shown, err := k.showsRoles(ctx)
	if err != nil {
		return nil, nil, err
	}
	groups := map[string]string{}
	failed := 0
	for i, u := range users {
		a := accounts.Account{Source: "keycloak:" + k.tenant, Name: u.Name, Email: u.Email, Enabled: u.Enabled, Created: accounts.At(time.UnixMilli(u.Created))}
		if u.TOTP != nil && *u.TOTP {
			a.SecondFactor = accounts.Yes()
		}
		if i < maxReviewDetail {
			if err := k.detail(ctx, u.ID, &a, groups); err != nil {
				if ctx.Err() != nil {
					return nil, nil, ctx.Err()
				}
				failed++
			}
		}
		list = append(list, a)
	}
	// Every person has the realm's default role. If nobody seems to have one, it is hidden.
	if !shown || !k.realmRoles {
		notes = append(notes, "Keycloak does not show every role to this client, so it is unknown who is no administrator; add the roles view-clients and view-realm of realm-management")
		for i := range list {
			if list[i].Admin != nil && !*list[i].Admin {
				list[i].Admin = nil
			}
		}
	}
	if failed > 0 {
		notes = append(notes, fmt.Sprintf("Keycloak did not answer every question about %d users, so some facts are unknown", failed))
	}
	return list, append(notes, "Keycloak knows the last sign-in only as long as it keeps its events; an older one is unknown"), nil
}

func (k *keycloakClient) detail(ctx context.Context, id string, a *accounts.Account, groups map[string]string) error {
	path := "/users/" + url.PathEscape(id)
	var credentials []struct {
		Type    string `json:"type"`
		Created int64  `json:"createdDate"`
	}
	err := k.get(ctx, path+"/credentials", nil, &credentials)
	if err == nil {
		second := false
		for _, c := range credentials {
			if c.Type == "password" {
				a.PasswordChanged = accounts.At(time.UnixMilli(c.Created))
			} else if c.Type != "recovery-authn-codes" {
				second = true
			}
		}
		a.SecondFactor = accounts.Is(second)
	}
	var logins []keycloakRow
	loginErr := k.get(ctx, "/events", url.Values{"type": {"LOGIN"}, "user": {id}, "max": {"1"}}, &logins)
	if len(logins) > 0 {
		a.LastUsed, a.Used = accounts.At(time.UnixMilli(logins[0].Time)), accounts.Yes()
	}
	roles, roleErr := k.roles(ctx, path+"/role-mappings")
	var member []struct {
		ID string `json:"id"`
	}
	groupErr := k.get(ctx, path+"/groups", nil, &member)
	for _, g := range member {
		names, known := groups[g.ID]
		if !known {
			if names, groupErr = k.roles(ctx, "/groups/"+url.PathEscape(g.ID)+"/role-mappings"); groupErr != nil {
				break
			}
			groups[g.ID] = names
		}
		roles += "," + names
	}
	if core.AdminRole(roles) > core.NoAdmin {
		a.Admin = accounts.Yes()
	} else if roleErr == nil && groupErr == nil {
		a.Admin = accounts.No()
	}
	return cmp.Or(err, loginErr, roleErr, groupErr)
}

func (c *OktaCollector) accounts(ctx context.Context) (list []accounts.Account, notes []string, err error) {
	type user struct {
		ID              string    `json:"id"`
		Status          string    `json:"status"`
		Created         time.Time `json:"created"`
		LastLogin       time.Time `json:"lastLogin"`
		PasswordChanged time.Time `json:"passwordChanged"`
		Profile         struct {
			Login string `json:"login"`
			Email string `json:"email"`
		} `json:"profile"`
	}
	admins, adminErr := c.admins(ctx)
	if adminErr != nil {
		notes = append(notes, "Okta does not give the list of administrators ("+adminErr.Error()+"), so they are unknown")
	}
	var ids []string
	const usersPath = "/api/v1/users"
	for next := c.baseURL + usersPath + "?limit=200"; next != ""; {
		page, err := c.fetchPage(ctx, next)
		if err != nil {
			return nil, nil, err
		}
		for _, raw := range page.entries {
			var u user
			if json.Unmarshal(raw, &u) != nil || u.ID == "" {
				return nil, nil, errors.New("Okta gave a user that cannot be read")
			}
			list = append(list, accounts.Account{Source: "okta:" + c.host, Name: u.Profile.Login, Email: u.Profile.Email,
				Enabled: accounts.Is(!slices.Contains([]string{"SUSPENDED", "DEPROVISIONED", "STAGED"}, u.Status)),
				Created: accounts.At(u.Created), LastUsed: accounts.At(u.LastLogin), Used: accounts.Is(!u.LastLogin.IsZero()),
				PasswordChanged: accounts.At(u.PasswordChanged)})
			if adminErr == nil {
				list[len(list)-1].Admin = accounts.Is(admins[u.ID])
			}
			ids = append(ids, u.ID)
		}
		if next = page.nextLink; next != "" {
			if next = c.trustedLink(next, usersPath); next == "" {
				return nil, nil, errors.New("Okta gave a next page on another address")
			}
			if len(list) >= maxReviewed {
				notes = append(notes, fmt.Sprintf("only the first %d users were read", len(list)))
				break
			}
		}
		if !page.waitUntil.IsZero() && next != "" {
			notes = append(notes, "Okta allows no more questions for now, so the list stops early")
			return list, notes, nil
		}
	}
	for i, id := range ids {
		if *list[i].Enabled {
			if i >= maxReviewDetail {
				notes = append(notes, fmt.Sprintf("only the first %d users were asked for their second factor", maxReviewDetail))
				break
			}
			page, err := c.fetchPage(ctx, c.baseURL+usersPath+"/"+url.PathEscape(id)+"/factors")
			if err != nil {
				notes = append(notes, fmt.Sprintf("the second factor is unknown from user %d on: %v", i+1, err))
				break
			}
			active := 0
			for _, raw := range page.entries {
				var factor struct {
					Status string `json:"status"`
				}
				if json.Unmarshal(raw, &factor) == nil && factor.Status == "ACTIVE" {
					active++
				}
			}
			list[i].SecondFactor = accounts.Is(active > 0)
		}
	}
	return list, notes, nil
}

// admins lists the IDs of users with any administrator role.
func (c *OktaCollector) admins(ctx context.Context) (map[string]bool, error) {
	const path = "/api/v1/iam/assignees/users"
	admins := map[string]bool{}
	for next, n := c.baseURL+path+"?limit=100", 0; next != ""; n++ {
		if n == oktaMaxPages*10 {
			return nil, errors.New("too many pages")
		}
		var page struct {
			Value []struct {
				ID string `json:"id"`
			} `json:"value"`
			Links struct {
				Next struct {
					Href string `json:"href"`
				} `json:"next"`
			} `json:"_links"`
		}
		body, _, err := c.fetch(ctx, next)
		if err != nil {
			return nil, err
		}
		if json.Unmarshal(body, &page) != nil {
			return nil, errors.New("the answer cannot be read")
		}
		for _, user := range page.Value {
			admins[user.ID] = true
		}
		if next = page.Links.Next.Href; next != "" {
			if next = c.trustedLink(next, path); next == "" {
				return nil, errors.New("the next page is on another address")
			}
		}
	}
	return admins, nil
}

// accounts reads the credential report of IAM.
func (c *AWSPostureCollector) accounts(ctx context.Context) ([]accounts.Account, error) {
	account, err := c.identity(ctx)
	if err != nil {
		return nil, err
	}
	for try := 0; ; try++ {
		var made struct {
			State string `xml:"GenerateCredentialReportResult>State"`
		}
		if err := c.get(ctx, callMakeReport, awsGlobal, "", nil, &made); err != nil {
			return nil, err
		}
		if made.State == awsReportStateComplete {
			break
		}
		if try == 20 {
			return nil, errors.New("AWS did not finish the credential report in a minute; try again")
		}
		if err := c.pause(ctx, 3*time.Second); err != nil {
			return nil, err
		}
	}
	var answer struct {
		Content string `xml:"GetCredentialReportResult>Content"`
	}
	if err := c.get(ctx, callReport, awsGlobal, "", nil, &answer); err != nil {
		return nil, err
	}
	report, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(answer.Content), ""))
	if err != nil {
		return nil, errors.New("the credential report of AWS cannot be read")
	}
	return awsAccountList("aws:"+account, report)
}

// awsAccountList reads the same report as parseCredentialReport, with root and
// with every user, also where a field is missing.
func awsAccountList(source string, report []byte) ([]accounts.Account, error) {
	rows, err := csv.NewReader(bytes.NewReader(report)).ReadAll()
	if err != nil || len(rows) < 2 {
		return nil, errors.New("the credential report of AWS is not the expected CSV")
	}
	column := map[string]int{}
	for i, title := range rows[0] {
		column[title] = i
	}
	for _, needed := range []string{"user", "user_creation_time", "password_enabled", "password_last_used", "password_last_changed", "mfa_active",
		"access_key_1_active", "access_key_1_last_rotated", "access_key_1_last_used_date", "access_key_2_active", "access_key_2_last_rotated", "access_key_2_last_used_date"} {
		if _, ok := column[needed]; !ok {
			return nil, fmt.Errorf("the credential report of AWS has no column %s", needed)
		}
	}
	more, hasMore := column["additional_credentials_info"]
	var list []accounts.Account
	for _, row := range rows[1:] {
		text := func(name string) string { return row[column[name]] }
		date := func(name string) time.Time {
			at, _ := time.Parse(time.RFC3339, text(name))
			return at
		}
		a := accounts.Account{Source: source, Name: text("user"), Created: accounts.At(date("user_creation_time"))}
		root := a.Name == "<root_account>"
		if root {
			a.Admin = accounts.Yes()
		}
		password := text("password_enabled") == "true" || root
		last, key := date("password_last_used"), time.Time{}
		keys := 0
		for _, n := range []string{"1", "2"} {
			if text("access_key_"+n+"_active") != "true" {
				continue
			}
			keys++
			if used := date("access_key_" + n + "_last_used_date"); used.After(last) {
				last = used
			}
			if made := date("access_key_" + n + "_last_rotated"); key.IsZero() || made.Before(key) {
				key = made
			}
		}
		a.Enabled = accounts.Is(password || keys > 0)
		a.LastUsed, a.KeyChanged = accounts.At(last), accounts.At(key)
		// "no_information" also stands for a use before October 2014.
		a.Used = accounts.Is(a.LastUsed != nil)
		if password {
			a.SecondFactor = accounts.Is(text("mfa_active") == "true")
			a.PasswordChanged = accounts.At(date("password_last_changed"))
		}
		if hasMore && !slices.Contains([]string{"", "N/A", "no_information", "not_supported"}, row[more]) {
			// The report does not show all keys of this user.
			if a.KeyChanged = nil; keys == 0 && !password {
				a.Enabled = nil
			}
			if a.LastUsed == nil {
				a.Used = nil
			}
		}
		list = append(list, a)
	}
	return list, nil
}
