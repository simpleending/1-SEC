package hostcheck

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/1sec-project/1sec/internal/accounts"
)

// AccountDetail is a local account of Windows with what the system knows of it.
type AccountDetail struct {
	Account
	Admin, NeverExpires bool
	PasswordAge         time.Duration
	LastLogon           time.Time // zero: unknown
	Logons              uint32    // ^0: unknown
}

// Accounts lists the local accounts that a person or a program can sign in to.
// notes says in plain words what could not be read. adminGroup judges a group of
// Linux.
func Accounts(ctx context.Context, env *Env, adminGroup func(name string) bool) (list []accounts.Account, notes []string, err error) {
	h := &host{Env: env, ctx: ctx}
	switch env.OS {
	case "linux":
		return h.linuxAccounts(adminGroup)
	case "darwin":
		return h.macAccounts()
	case "windows":
		return h.windowsAccounts(time.Now())
	}
	return nil, nil, fmt.Errorf("the accounts of %s cannot be listed; Linux, macOS and Windows can", env.OS)
}

const localSource = "this computer"

func (h *host) linuxAccounts(adminGroup func(string) bool) (list []accounts.Account, notes []string, err error) {
	passwd, err := passwdLines(h, "/etc/passwd")
	if err != nil {
		return nil, nil, fmt.Errorf("/etc/passwd: %w", err)
	}
	note := func(format string, a ...any) { notes = append(notes, fmt.Sprintf(format, a...)) }
	secret := map[string][]string{}
	shadow, err := passwdLines(h, "/etc/shadow")
	if err != nil {
		note("/etc/shadow cannot be read, so passwords and locks are unknown; run as root")
	}
	for _, f := range shadow {
		secret[f[0]] = f
	}

	groupAdmin, groupKnown := map[string]bool{}, true
	adminGID := map[string]bool{}
	if groups, err := passwdLines(h, "/etc/group"); err != nil {
		groupKnown = false
	} else {
		for _, f := range groups {
			if !adminGroup(f[0]) {
				continue
			}
			adminGID[f[2]] = true
			if len(f) > 3 {
				for _, name := range strings.Split(f[3], ",") {
					groupAdmin[name] = true
				}
			}
		}
	}
	sudo, sudoKnown := h.sudoUsers()
	if !sudoKnown {
		note("the sudo rules cannot be read, so some administrators may be missing; run as root")
	}
	last, seen := h.lastLogins()
	if last == nil {
		note("no record of the last sign-ins was found (lastlog or lastlog2), so the last use is unknown")
	}

	for _, f := range passwd {
		if len(f) < 7 {
			continue
		}
		uid, err := strconv.Atoi(f[2])
		person := err == nil && (uid == 0 || uid >= 1000 && uid < 65534)
		canSignIn := !slices.Contains([]string{"nologin", "false", "sync", "shutdown", "halt", "true"}, f[6][strings.LastIndexByte(f[6], '/')+1:])
		if !person && !canSignIn {
			continue // an account of a service, without a shell
		}
		a := accounts.Account{Source: localSource, Name: f[0]}
		switch {
		case uid == 0 || groupAdmin[f[0]] || adminGID[f[3]] || sudo[f[0]]:
			a.Admin = accounts.Yes()
		case groupKnown && sudoKnown:
			a.Admin = accounts.No()
		}
		if !canSignIn {
			a.Enabled = accounts.No()
		}
		if s := secret[f[0]]; len(s) > 1 {
			field := func(i int) int {
				if i < len(s) {
					if n, err := strconv.Atoi(s[i]); err == nil {
						return n
					}
				}
				return -1
			}
			date := func(days int) time.Time { return time.Unix(int64(days)*86400, 0) }
			if days := field(7); days >= 0 && time.Now().After(date(days)) {
				a.Enabled = accounts.No()
			}
			// A locked password leaves keys working, so that stays unknown.
			if usable := s[1] != "" && s[1][0] != '!' && s[1][0] != '*'; usable {
				if a.Enabled == nil {
					a.Enabled = accounts.Yes()
				}
				if days := field(2); days > 0 {
					a.PasswordChanged = accounts.At(date(days))
				}
				most := field(4)
				a.PasswordExpires = accounts.Is(most >= 0 && most < 99999)
			}
		}
		if at, ok := last[f[0]]; ok {
			a.LastUsed = accounts.At(at)
			a.Used = accounts.Is(a.LastUsed != nil)
			if a.LastUsed == nil && !seen {
				a.Used = nil
			}
		}
		list = append(list, a)
	}
	if last != nil && !seen {
		note("the record of the last sign-ins is empty, so the last use is unknown")
	}
	return list, notes, nil
}

var lastPrograms = []string{"/usr/bin/lastlog2", "/usr/bin/lastlog", "/usr/sbin/lastlog"}

// lastLogins asks lastlog. A zero time is "never". seen is false when nobody
// ever signed in, which means that nothing is recorded.
func (h *host) lastLogins() (last map[string]time.Time, seen bool) {
	out, exit, err := h.run(lastPrograms)
	if err != nil || exit != 0 {
		return nil, false
	}
	last = map[string]time.Time{}
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		switch {
		case len(f) < 2:
		case strings.HasSuffix(strings.TrimSpace(line), "**Never logged in**"):
			last[f[0]] = time.Time{}
		case len(f) > 6:
			if at, err := time.Parse("Mon Jan 2 15:04:05 -0700 2006", strings.Join(f[len(f)-6:], " ")); err == nil {
				last[f[0]], seen = at, true
			}
		}
	}
	if len(last) == 0 {
		return nil, false
	}
	return last, seen
}

// sudoUsers finds the names that have their own sudo rule.
func (h *host) sudoUsers() (names map[string]bool, known bool) {
	names = map[string]bool{}
	if !h.exists("/etc/sudoers") {
		return names, true
	}
	files, err := h.Glob("/etc/sudoers.d/*")
	if err != nil {
		return names, false
	}
	known = len(files) <= maxFiles
	for _, name := range append([]string{"/etc/sudoers"}, files[:min(len(files), maxFiles)]...) {
		data, err := h.Read(name)
		if err != nil {
			known = false
			continue
		}
		for _, line := range strings.Split(string(data), "\n") {
			if f := strings.Fields(line); len(f) > 1 && strings.Contains(line, "=") && f[0][0] != '#' && f[0][0] != '%' {
				names[f[0]] = true
				if f[0] == "User_Alias" {
					known = false // who is in it is not worked out here
				}
			}
		}
	}
	return names, known
}

func (h *host) macAccounts() (list []accounts.Account, notes []string, err error) {
	dscl := []string{"/usr/bin/dscl"}
	out, exit, err := h.run(dscl, ".", "-list", "/Users", "UniqueID")
	if err != nil || exit != 0 {
		return nil, nil, errors.New("dscl gives no list of accounts")
	}
	admins, adminExit, adminErr := h.run(dscl, ".", "-read", "/Groups/admin", "GroupMembership")
	members := strings.Fields(admins)
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) != 2 || strings.HasPrefix(f[0], "_") {
			continue
		}
		uid, err := strconv.Atoi(f[1])
		if err != nil || uid != 0 && uid < 500 {
			continue // accounts of the system
		}
		a := accounts.Account{Source: localSource, Name: f[0]}
		switch {
		case uid == 0 || slices.Contains(members, f[0]):
			a.Admin = accounts.Yes()
		case adminErr == nil && adminExit == 0:
			a.Admin = accounts.No()
		}
		list = append(list, a)
	}
	return list, []string{"macOS gives only the names and the administrators here; the last use and the passwords are unknown"}, nil
}

func (h *host) windowsAccounts(now time.Time) (list []accounts.Account, notes []string, err error) {
	if h.AccountDetails == nil {
		return nil, nil, errors.New("the list of accounts is not available")
	}
	details, err := h.AccountDetails()
	if err != nil {
		return nil, nil, fmt.Errorf("the list of accounts: %w", err)
	}
	for _, d := range details {
		a := accounts.Account{Source: localSource, Name: d.Name, Enabled: accounts.Is(!d.Disabled), Admin: accounts.Is(d.Admin),
			LastUsed: accounts.At(d.LastLogon), PasswordExpires: accounts.Is(!d.NeverExpires)}
		if a.LastUsed != nil {
			a.Used = accounts.Yes()
		} else if d.Logons == 0 {
			a.Used = accounts.No()
		}
		if d.PasswordAge > 0 {
			a.PasswordChanged = accounts.At(now.Add(-d.PasswordAge))
		}
		list = append(list, a)
	}
	return list, []string{"Windows counts sign-ins on this computer only; accounts of a domain or of Entra ID are not in the list"}, nil
}
